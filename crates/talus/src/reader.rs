//! Reading a database that another program may be writing (DESIGN.md 9.1).
//!
//! The manifest says which data files are live and, per shard, where in the
//! log the rows that are in none of them begin. A writer changes both in one
//! record, writes that record only after the data file is complete, and
//! deletes files and releases log segments only after the record. So a
//! reader that takes one state of the manifest, those files, and those parts
//! of the logs has every row exactly once, and if a file or a segment is
//! gone, the manifest has moved on: read it again and start over.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use talus_env::{Env, RealEnv};
use talus_wal::{Lsn, RECORD_HEADER_LEN, Tail};

use crate::agg::{AggStats, Aggregate, Aggregator};
use crate::arena::{Arena, Chunk, Copies};
use crate::batch;
use crate::datafile::{self, DataFile};
use crate::db::{DamagedFile, Health, Options, Source, Stats, lock, shard_dir};
use crate::error::{Error, Result};
use crate::handles::Handles;
use crate::manifest::{Follower, State};
use crate::ql::TextQuery;
use crate::scan::{Query, Row, ScanStats, Scanner};

/// How often a refresh starts over because the writer deleted something it
/// was about to read. Each time there is less left to read.
const ATTEMPTS: usize = 100;

/// Log bytes read between looks at how far there is to go.
const STEP: usize = 4 << 20;

/// Settings of a [`Reader`].
#[derive(Debug, Clone, Copy)]
pub struct ReadOptions {
    /// Data files kept open at once (default 128). Files that are open stay
    /// readable when the writer deletes them. With more files than this, the
    /// smaller ones, which are merged and deleted soonest, stay open; a query
    /// that needs another one that is gone fails with [`Error::Stale`].
    pub max_open_files: usize,
    /// What to do about damaged data files: see [`Options::skip_damaged`].
    pub skip_damaged: bool,
}

impl Default for ReadOptions {
    fn default() -> Self {
        let o = Options::default();
        Self { max_open_files: o.max_open_files, skip_damaged: o.skip_damaged }
    }
}

/// A database opened for reading only, also while another program has it open
/// and writes to it, or after that program crashed.
///
/// It changes nothing: it creates, writes, renames and deletes no file, takes
/// no lock, and never makes the writer wait. Read permission on the folder
/// is enough. Any number of readers can be open at once.
///
/// Queries see the database as it was at the last [`Reader::refresh`] (or
/// the open), however long ago that was, so several queries in a row agree
/// with each other. A refresh shows every row written before it began with
/// [`Durability::Written`] (the default) or [`Durability::Synced`], and never
/// part of a batch. Rows written with [`Durability::Buffered`] show up once
/// the writer passes them on to the system.
///
/// Rows not yet in data files are held in memory, about as many as the
/// writer itself holds. Data files the writer deletes take up disk space
/// until the next refresh, so refresh now and then, or drop the reader.
///
/// [`Durability::Written`]: crate::Durability::Written
/// [`Durability::Synced`]: crate::Durability::Synced
/// [`Durability::Buffered`]: crate::Durability::Buffered
///
/// ```
/// # fn main() -> talus::Result<()> {
/// # let dir = std::env::temp_dir().join(format!("talus-doc-reader-{}", std::process::id()));
/// use talus::{Query, Reader, Talus, WriteBatch};
/// let db = Talus::open(&dir)?; // often in another program
/// let mut batch = WriteBatch::new();
/// batch.push(1_000, b"api-1", 5, b"started")?;
/// db.write(&batch)?;
///
/// let reader = Reader::open(&dir)?;
/// let mut scanner = reader.scanner();
/// assert_eq!(reader.scan(&Query::all(), &mut scanner, |_| true)?.rows, 1);
///
/// db.write(&batch)?;
/// assert!(reader.refresh()?); // there is something new
/// assert_eq!(reader.scan(&Query::all(), &mut scanner, |_| true)?.rows, 2);
/// # db.close()?;
/// # drop(reader);
/// # std::fs::remove_dir_all(&dir).ok();
/// # Ok(()) }
/// ```
pub struct Reader<E: Env = RealEnv> {
    /// What queries see. Locked only to copy or replace the pointer.
    view: Mutex<Arc<View<E>>>,
    loader: Mutex<Loader<E>>,
}

impl<E: Env> fmt::Debug for Reader<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader").field("stats", &self.stats()).finish_non_exhaustive()
    }
}

impl Reader<RealEnv> {
    /// Opens the database in `dir` for reading, with default options.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(RealEnv::new(), dir.as_ref(), ReadOptions::default())
    }
}

impl<E: Env + Clone> Reader<E> {
    /// Opens the database in `dir` for reading. If there is none, or its
    /// creation is not finished, this fails with [`ErrorKind::NotFound`].
    pub fn open_with(env: E, dir: &Path, opts: ReadOptions) -> Result<Self> {
        if opts.max_open_files == 0 {
            return Err(Error::InvalidOptions("max_open_files must be at least 1"));
        }
        let mut loader = Loader::new(env, dir, opts);
        let view = loader.refresh()?.unwrap_or_else(|| Arc::new(loader.view(&State::default())));
        Ok(Self { view: Mutex::new(view), loader: Mutex::new(loader) })
    }

    /// Makes everything written so far visible to queries that start from now
    /// on, and returns whether there was anything new. Queries that are
    /// running are not affected and do not have to wait.
    ///
    /// Reads only what was added since the last refresh, except that after
    /// the writer moved rows from the log to a data file, the rest of that
    /// log (the rows it still has in memory) is read again. If this fails,
    /// queries still see what they saw before, and it can be called again.
    pub fn refresh(&self) -> Result<bool> {
        let mut loader = lock(&self.loader);
        let Some(view) = loader.refresh()? else { return Ok(false) };
        let old = core::mem::replace(&mut *lock(&self.view), view);
        // May close many files: not while queries wait for the lock.
        drop(old);
        Ok(true)
    }
}

impl<E: Env> Reader<E> {
    fn view(&self) -> Arc<View<E>> {
        Arc::clone(&lock(&self.view))
    }

    /// Creates a scanner for [`Reader::scan`].
    pub fn scanner(&self) -> Scanner<E> {
        Scanner::new()
    }

    /// Calls `f` for every row matching `q`: see [`crate::Talus::scan`].
    pub fn scan(
        &self,
        q: &Query<'_>,
        s: &mut Scanner<E>,
        f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        s.run(&*self.view(), q, f)
    }

    /// Creates an aggregator for [`Reader::aggregate`].
    pub fn aggregator(&self) -> Aggregator<E> {
        Aggregator::new()
    }

    /// Runs an aggregation: see [`crate::Talus::aggregate`].
    pub fn aggregate(&self, agg: &Aggregate<'_>, a: &mut Aggregator<E>) -> Result<AggStats> {
        a.run(&*self.view(), agg)
    }

    /// Runs a parsed query that returns rows: see [`crate::Talus::scan_text`].
    pub fn scan_text(
        &self,
        q: &TextQuery,
        s: &mut Scanner<E>,
        f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        s.run_text(&*self.view(), q, f)
    }

    /// Runs a parsed aggregation query: see [`crate::Talus::aggregate_text`].
    pub fn aggregate_text(&self, q: &TextQuery, a: &mut Aggregator<E>) -> Result<AggStats> {
        a.run_text(&*self.view(), q)
    }

    /// Files and rows as of the last refresh. What only a writer does
    /// (flushes, compactions, deletions) is 0.
    pub fn stats(&self) -> Stats {
        let v = self.view();
        Stats {
            files: v.files.len() as u64,
            file_rows: v.files.iter().map(|f| f.meta.rows).sum(),
            file_bytes: v.files.iter().map(|f| f.bytes).sum(),
            memory_rows: v.chunks.iter().map(|c| c.timestamps().len() as u64).sum(),
            ..Stats::default()
        }
    }

    /// Damaged files found by this reader.
    pub fn health(&self) -> Health {
        let v = self.view();
        let mut damaged = v.lost.clone();
        for f in &v.files {
            if let Some((error, blocks, rows)) = f.damage() {
                let path = v.data_dir.join(datafile::file_name(f.no));
                damaged.push(DamagedFile { path, error, blocks, rows: Some(rows) });
            }
        }
        Health { damaged, compaction_error: None }
    }
}

/// The database at one moment.
struct View<E: Env> {
    files: Vec<Arc<DataFile<E>>>,
    /// Rows in no data file.
    chunks: Vec<Arc<Chunk>>,
    /// Files that could not be opened.
    lost: Vec<DamagedFile>,
    data_dir: PathBuf,
    skip_damaged: bool,
}

impl<E: Env> Source<E> for View<E> {
    fn capture(
        &self,
        start: u64,
        end: u64,
        files: &mut Vec<Arc<DataFile<E>>>,
        chunks: &mut Vec<Arc<Chunk>>,
        _: &mut Copies,
    ) {
        files.extend(self.files.iter().filter(|f| f.overlaps(start, end)).cloned());
        chunks.extend(self.chunks.iter().filter(|c| c.overlaps(start, end)).cloned());
    }

    fn skip_damaged(&self) -> bool {
        self.skip_damaged
    }
}

/// Follows the writer.
struct Loader<E: Env> {
    env: E,
    dir: PathBuf,
    data_dir: PathBuf,
    opts: ReadOptions,
    handles: Arc<Handles<E>>,
    manifest: Follower<E>,
    logs: Vec<Log<E>>,
    files: BTreeMap<u64, Arc<DataFile<E>>>,
    /// Which of `files` are kept open, whatever else is.
    pinned: BTreeSet<u64>,
    lost: BTreeMap<u64, DamagedFile>,
}

impl<E: Env + Clone> Loader<E> {
    fn new(env: E, dir: &Path, opts: ReadOptions) -> Self {
        let rest = opts.max_open_files.saturating_sub(Self::pins(opts));
        Self {
            handles: Handles::new(env.clone(), rest, Error::Stale),
            manifest: Follower::new(env.clone(), &dir.join("manifest")),
            logs: Vec::new(),
            files: BTreeMap::new(),
            pinned: BTreeSet::new(),
            lost: BTreeMap::new(),
            dir: dir.to_path_buf(),
            data_dir: dir.join("data"),
            env,
            opts,
        }
    }

    /// Files to keep open for good; the others share the rest of the limit.
    fn pins(opts: ReadOptions) -> usize {
        (opts.max_open_files - opts.max_open_files / 4).max(1)
    }

    /// Catches up with the writer. `None` if nothing changed.
    fn refresh(&mut self) -> Result<Option<Arc<View<E>>>> {
        let res = self.catch_up();
        if res.is_err() {
            // Whatever was read halfway is read again from the start.
            self.manifest = Follower::new(self.env.clone(), &self.dir.join("manifest"));
            self.logs.clear();
        }
        res
    }

    fn catch_up(&mut self) -> Result<Option<Arc<View<E>>>> {
        let mut changed = self.logs.is_empty();
        for _ in 0..ATTEMPTS {
            changed |= self.manifest.update()?;
            let state = self.manifest.state.clone();
            let shards = match state.shards {
                Some(n) if (1..=256).contains(&n) => n,
                Some(_) => return Err(Error::Corrupt("shard count")),
                None => return Err(Error::Io(ErrorKind::NotFound)),
            };
            if let Some(gone) = self.open_files(&state)? {
                // Before deleting a file the writer says so in the manifest.
                changed |= self.manifest.update()?;
                if self.manifest.state.files.contains_key(&gone) {
                    let error = Error::Corrupt("data file listed in the manifest is missing");
                    self.lose(gone, error)?;
                }
                continue;
            }

            for k in self.logs.len()..shards as usize {
                self.logs.push(Log::new(self.env.clone(), &shard_dir(&self.dir, k)));
            }
            for (log, k) in self.logs.iter_mut().zip(0u32..) {
                log.want = state.replay_from.get(&k).copied().unwrap_or_default();
            }
            match self.logs.as_mut_slice() {
                [log] => log.catch_up(),
                logs => looma::for_each_mut(logs, Log::catch_up),
            }
            let mut unsure = false;
            for log in &self.logs {
                if let Some(e) = log.error {
                    return Err(e);
                }
                changed |= log.read > 0;
                unsure |= log.gap;
            }
            if unsure {
                // Before releasing part of a log the writer says so in the
                // manifest. If it has not, nothing was missed.
                changed |= self.manifest.update()?;
                let now = &self.manifest.state.replay_from;
                let moved = |(log, k): (&Log<E>, u32)| {
                    log.gap && now.get(&k).copied().unwrap_or_default() != log.want
                };
                if self.logs.iter().zip(0u32..).any(moved) {
                    continue;
                }
            }
            return Ok(changed.then(|| Arc::new(self.view(&state))));
        }
        // Not a hang, and not half an answer.
        Err(Error::Io(ErrorKind::TimedOut))
    }

    /// Opens the files of `state` that are new and lets go of the others.
    /// Returns the number of a file that is not there.
    fn open_files(&mut self, state: &State) -> Result<Option<u64>> {
        self.files.retain(|no, _| state.files.contains_key(no));
        self.pinned.retain(|no| state.files.contains_key(no));
        self.lost.retain(|no, _| state.files.contains_key(no));
        let pins = Self::pins(self.opts);
        // The newest are the first to go.
        for &no in state.files.keys().rev() {
            if self.files.contains_key(&no) || self.lost.contains_key(&no) {
                continue;
            }
            let path = self.data_dir.join(datafile::file_name(no));
            match DataFile::open(&self.handles, &path, no) {
                Ok(f) => {
                    if self.pinned.len() < pins && !self.pin(no, &f)? {
                        return Ok(Some(no));
                    }
                    self.files.insert(no, Arc::new(f));
                }
                Err(Error::Stale) => return Ok(Some(no)),
                Err(e) => self.lose(no, e)?,
            }
        }
        if self.files.len() > pins {
            let mut by_size: Vec<(u64, u64)> = self.files.values().map(|f| (f.bytes, f.no)).collect();
            by_size.sort_unstable();
            let (keep, close) = by_size.split_at(pins.min(by_size.len()));
            for (_, no) in close {
                if self.pinned.remove(no)
                    && let Some(f) = self.files.get(no)
                {
                    f.unpin();
                }
            }
            for &(_, no) in keep {
                if !self.pinned.contains(&no)
                    && let Some(f) = self.files.get(&no).cloned()
                    && !self.pin(no, &f)?
                {
                    return Ok(Some(no));
                }
            }
        }
        Ok(None)
    }

    /// Returns false if the file is not there.
    fn pin(&mut self, no: u64, f: &DataFile<E>) -> Result<bool> {
        match f.pin() {
            Ok(()) => {
                self.pinned.insert(no);
                Ok(true)
            }
            Err(Error::Stale) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// File `no` cannot be opened: goes on without it if it is damaged and
    /// [`ReadOptions::skip_damaged`] is on.
    fn lose(&mut self, no: u64, error: Error) -> Result<()> {
        if !self.opts.skip_damaged || !error.is_damage() {
            return Err(error);
        }
        let path = self.data_dir.join(datafile::file_name(no));
        self.files.remove(&no);
        self.pinned.remove(&no);
        self.lost.insert(no, DamagedFile { path, error, blocks: 0, rows: None });
        Ok(())
    }

    fn view(&self, state: &State) -> View<E> {
        let mut chunks = Vec::new();
        let mut copies = Copies::default();
        for a in self.logs.iter().flat_map(|l| &l.rows) {
            a.snapshot(0, u64::MAX, &mut chunks, &mut copies);
        }
        View {
            files: state.files.keys().filter_map(|no| self.files.get(no)).cloned().collect(),
            chunks,
            lost: self.lost.values().cloned().collect(),
            data_dir: self.data_dir.clone(),
            skip_damaged: self.opts.skip_damaged,
        }
    }
}

/// The rows of one shard's log from some position on.
struct Log<E: Env> {
    tail: Tail<E>,
    /// The position to have the rows from, and the one they are from.
    want: Lsn,
    from: Option<Lsn>,
    rows: Vec<Arena>,
    /// Records the last call read.
    read: u64,
    /// It may have missed some, if the log was released meanwhile.
    gap: bool,
    error: Option<Error>,
}

impl<E: Env> Log<E> {
    fn new(env: E, dir: &Path) -> Self {
        let tail = Tail::new(env, dir, Lsn::default());
        Self { tail, want: Lsn::default(), from: None, rows: Vec::new(), read: 0, gap: false, error: None }
    }

    fn catch_up(&mut self) {
        (self.read, self.gap, self.error) = (0, false, None);
        if self.from != Some(self.want) {
            self.rows.clear();
            self.tail.seek(self.want);
            self.from = Some(self.want);
        }
        self.error = self.read_on().err();
    }

    fn read_on(&mut self) -> Result<()> {
        // Records written from now on need not be read: a writer that is
        // faster than this must not keep it here.
        let last = self.tail.newest()?;
        loop {
            let (rows, mut err) = (&mut self.rows, None);
            let read = self.tail.read(STEP, |at, payload| {
                if err.is_none() {
                    err = add(rows, at, payload).err();
                }
            })?;
            if let Some(e) = err {
                return Err(e);
            }
            self.read += read.records;
            self.gap |= read.gap || read.skipped;
            if (read.bytes as usize) < STEP || self.tail.position().segment > last {
                return Ok(());
            }
        }
    }
}

/// Adds the rows of a log record.
fn add(rows: &mut Vec<Arena>, at: Lsn, payload: &[u8]) -> Result<()> {
    let (n, body) = batch::measure(payload)?;
    if !rows.last().is_some_and(|a| a.fits(n, body)) {
        let o = Options::default();
        rows.push(Arena::new(n.max(o.buffer_rows), (body as usize).max(o.buffer_bytes)));
    }
    let end = Lsn { segment: at.segment, offset: at.offset + (RECORD_HEADER_LEN + payload.len()) as u64 };
    match rows.last_mut() {
        Some(a) => a.insert(payload, at, end),
        None => Err(Error::Corrupt("no buffer")),
    }
}
