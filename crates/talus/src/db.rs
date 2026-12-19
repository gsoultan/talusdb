//! The database: shards, the write path, background flush and recovery.

use std::cell::Cell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use talus_env::{Env, File, OpenMode, RealEnv};
use talus_format::Codec;
use talus_wal::{Durability, Lsn, RECORD_HEADER_LEN, Wal};

use crate::arena::Arena;
use crate::batch::{self, WriteBatch};
use crate::datafile::{self, DataFile, FlushScratch};
use crate::error::{Error, Result};
use crate::manifest::{self, Record};

/// Database settings.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Independent write lanes, each with its own log and buffers. Writers
    /// are spread over shards by thread. Fixed when the database is created.
    /// Default: number of CPUs, at most 8.
    pub shards: usize,
    /// Bytes of log lines one in-memory buffer holds before it is flushed.
    /// Default 32 MiB.
    pub buffer_bytes: usize,
    /// Rows one in-memory buffer holds before it is flushed. Default 256 Ki.
    pub buffer_rows: usize,
    /// Full buffers per shard that may wait for the flusher before writers
    /// wait (backpressure). Default 1.
    pub max_pending_flushes: usize,
    /// Rows per block in data files. Default 16 Ki.
    pub block_rows: usize,
    /// Compression for log lines in data files. Default LZ4.
    pub codec: Codec,
    /// What [`Talus::write`] waits for. Default [`Durability::Written`]: the
    /// write survives a process crash; call [`Talus::sync`] or use
    /// [`Durability::Synced`] to survive power loss.
    pub durability: Durability,
    /// Write-ahead log settings. A batch must fit in one log segment.
    /// Default: 16 MiB segments, 1 kept for reuse per shard.
    pub wal: talus_wal::Options,
    /// Delete data files whose newest row is older than this (by the row
    /// timestamps, against the clock). Default: keep forever.
    pub retention: Option<Duration>,
    /// Keep data files under this many bytes: when they pass 90% of it, the
    /// oldest files are deleted until they are under 90% again. Default: no
    /// limit.
    pub max_disk_bytes: Option<u64>,
    /// How often retention runs in the background. Default 60 s.
    pub retention_interval: Duration,
}

impl Default for Options {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self {
            shards: cpus.clamp(1, 8),
            buffer_bytes: 32 << 20,
            buffer_rows: 256 << 10,
            max_pending_flushes: 1,
            block_rows: 16 << 10,
            codec: Codec::Lz4,
            durability: Durability::Written,
            wal: talus_wal::Options { segment_size: 16 << 20, recycle: 1, buffer_capacity: 1 << 20 },
            retention: None,
            max_disk_bytes: None,
            retention_interval: Duration::from_secs(60),
        }
    }
}

impl Options {
    fn validate(&self) -> Result<()> {
        if !(1..=256).contains(&self.shards) {
            return Err(Error::InvalidOptions("shards must be 1..=256"));
        }
        if !(1..=1 << 30).contains(&self.buffer_bytes) {
            return Err(Error::InvalidOptions("buffer_bytes must be 1..=1 GiB"));
        }
        if !(1..=1 << 26).contains(&self.buffer_rows) {
            return Err(Error::InvalidOptions("buffer_rows must be 1..=64 Mi"));
        }
        if !(1..=talus_format::block::MAX_ROWS).contains(&self.block_rows) {
            return Err(Error::InvalidOptions("block_rows must be 1..=1 Mi"));
        }
        if self.wal.segment_size < 4 << 10 {
            return Err(Error::InvalidOptions("wal.segment_size must be at least 4 KiB"));
        }
        if self.retention_interval.is_zero() {
            return Err(Error::InvalidOptions("retention_interval must be above zero"));
        }
        if self.max_pending_flushes == 0 {
            return Err(Error::InvalidOptions("max_pending_flushes must be at least 1"));
        }
        Ok(())
    }
}

/// Counters, for metrics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Live data files.
    pub files: u64,
    /// Rows in data files.
    pub file_rows: u64,
    /// Rows in memory, not yet in data files.
    pub memory_rows: u64,
    /// Data files written since open.
    pub flushes: u64,
    /// Bytes of live data files.
    pub file_bytes: u64,
    /// Data files deleted since open (retention and drops).
    pub removed_files: u64,
}

/// What a retention pass or drop deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DropStats {
    /// Data files deleted.
    pub files: u64,
    /// Rows in them.
    pub rows: u64,
    /// Bytes they took on disk.
    pub bytes: u64,
}

pub(crate) struct ShardState<E: Env> {
    pub active: Arc<Arena>,
    pub pending: VecDeque<Arc<Arena>>,
    pool: Vec<Arc<Arena>>,
    pub files: Vec<Arc<DataFile<E>>>,
    error: Option<Error>,
    stop: bool,
}

pub(crate) struct Shard<E: Env> {
    id: u32,
    wal: Wal<E>,
    pub state: Mutex<ShardState<E>>,
    /// Signalled when a flush finishes (writers waiting for room, `flush`).
    room: Condvar,
    /// Signalled when a buffer is queued for flushing, or on stop.
    work: Condvar,
}

pub(crate) struct Inner<E: Env> {
    env: E,
    data_dir: PathBuf,
    opts: Options,
    pub shards: Vec<Shard<E>>,
    manifest: Wal<E>,
    next_file: AtomicU64,
    flushes: AtomicU64,
    removed: AtomicU64,
    /// Serializes file deletion (background retention and user drops).
    drop_lock: Mutex<()>,
    /// Retention thread wake-up and stop flag.
    retention: (Mutex<bool>, Condvar),
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An open TalusDB database. Share it between threads with `Arc`, or by
/// reference: every method takes `&self`.
pub struct Talus<E: Env = RealEnv> {
    pub(crate) inner: Arc<Inner<E>>,
    threads: Vec<JoinHandle<()>>,
}

impl<E: Env> core::fmt::Debug for Talus<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Talus").field("dir", &self.inner.data_dir.parent()).finish_non_exhaustive()
    }
}

static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static SLOT: Cell<usize> = const { Cell::new(usize::MAX) };
}

fn thread_slot() -> usize {
    SLOT.with(|s| {
        let mut v = s.get();
        if v == usize::MAX {
            v = NEXT_SLOT.fetch_add(1, Ordering::Relaxed);
            s.set(v);
        }
        v
    })
}

fn shard_dir(dir: &Path, k: usize) -> PathBuf {
    dir.join("wal").join(format!("shard-{k:03}"))
}

impl Talus<RealEnv> {
    /// Opens (or creates) the database in `dir` with default options.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(RealEnv::new(), dir.as_ref(), Options::default())
    }
}

impl<E: Env + Clone> Talus<E> {
    /// Opens (or creates) the database in `dir`, recovering anything a crash
    /// left in the write-ahead logs.
    pub fn open_with(env: E, dir: &Path, opts: Options) -> Result<Self> {
        opts.validate()?;
        let data_dir = dir.join("data");
        let manifest_dir = dir.join("manifest");
        for d in [dir, &data_dir, &manifest_dir, &dir.join("wal")] {
            env.create_dir_all(d)?;
        }

        // 1. Manifest: replay, then rewrite as a snapshot in a new segment.
        let mut state = manifest::load(&env, &manifest_dir)?;
        let shards = state.shards.map_or(opts.shards, |s| s as usize);
        if !(1..=256).contains(&shards) {
            return Err(Error::Corrupt("shard count"));
        }
        state.shards = Some(shards as u32);
        let mwal_opts = talus_wal::Options { segment_size: 4 << 20, recycle: 0, buffer_capacity: 4 << 10 };
        let mwal = Wal::open(env.clone(), &manifest_dir, mwal_opts)?;
        manifest::append_all(&mwal, &state.snapshot())?;
        mwal.release_before(mwal.current_segment())?;

        // 2. Data files: drop leftovers of interrupted flushes, open the rest.
        let mut paths = Vec::new();
        env.list(&data_dir, &mut paths)?;
        let mut removed = false;
        for p in &paths {
            let no = p.file_name().and_then(|n| n.to_str()).and_then(datafile::parse_file_name);
            if no.is_none_or(|n| !state.files.contains_key(&n)) {
                env.remove(p)?;
                removed = true;
            }
        }
        if removed {
            env.sync_dir(&data_dir)?;
        }
        let mut per_shard: Vec<Vec<Arc<DataFile<E>>>> = (0..shards).map(|_| Vec::new()).collect();
        for (&no, &shard) in &state.files {
            let path = data_dir.join(datafile::file_name(no));
            if !env.exists(&path) {
                return Err(Error::Corrupt("data file listed in the manifest is missing"));
            }
            let f = DataFile::open(&env, &path, no)?;
            per_shard.get_mut(shard as usize).ok_or(Error::Corrupt("file shard"))?.push(Arc::new(f));
        }
        let next_file = state.next_file.max(state.files.keys().next_back().map_or(1, |n| n + 1)).max(1);

        // 3. Shards.
        let mut shard_list = Vec::with_capacity(shards);
        for (k, files) in per_shard.into_iter().enumerate() {
            let wdir = shard_dir(dir, k);
            env.create_dir_all(&wdir)?;
            let wal = Wal::open(env.clone(), &wdir, opts.wal)?;
            let mut pending = VecDeque::new();
            pending.reserve(opts.max_pending_flushes + 1);
            shard_list.push(Shard {
                id: k as u32,
                wal,
                state: Mutex::new(ShardState {
                    active: Arc::new(Arena::new(opts.buffer_rows, opts.buffer_bytes)),
                    pending,
                    pool: Vec::new(),
                    files,
                    error: None,
                    stop: false,
                }),
                room: Condvar::new(),
                work: Condvar::new(),
            });
        }
        let inner = Arc::new(Inner {
            env: env.clone(),
            data_dir,
            opts,
            shards: shard_list,
            manifest: mwal,
            next_file: AtomicU64::new(next_file),
            flushes: AtomicU64::new(0),
            removed: AtomicU64::new(0),
            drop_lock: Mutex::new(()),
            retention: (Mutex::new(false), Condvar::new()),
        });

        // 4. Replay each shard's log into memory, flushing inline when full.
        let mut scratch = FlushScratch::default();
        let mut buf = Vec::new();
        for (k, shard) in inner.shards.iter().enumerate() {
            let from = state.replay_from.get(&(k as u32)).copied().unwrap_or_default();
            let mut err = None;
            let res = talus_wal::replay(&env, &shard_dir(dir, k), from, &mut buf, |lsn, payload| {
                let end = Lsn {
                    segment: lsn.segment,
                    offset: lsn.offset + (RECORD_HEADER_LEN + payload.len()) as u64,
                };
                inner.recover_record(shard, payload, lsn, end, &mut scratch).map_err(|e| {
                    err = Some(e);
                    talus_wal::Error::Corrupt("replay")
                })
            });
            if let Err(e) = res {
                return Err(err.unwrap_or(Error::Wal(e)));
            }
        }

        // 5. Background flushers.
        let mut threads = Vec::with_capacity(inner.shards.len());
        let mut db = Talus { inner, threads: Vec::new() };
        for k in 0..db.inner.shards.len() {
            let inner = Arc::clone(&db.inner);
            let t = std::thread::Builder::new()
                .name(format!("talus-flush-{k}"))
                .spawn(move || inner.flusher(k))
                .map_err(Error::from)?;
            threads.push(t);
        }
        if db.inner.opts.retention.is_some() || db.inner.opts.max_disk_bytes.is_some() {
            let inner = Arc::clone(&db.inner);
            let t = std::thread::Builder::new()
                .name("talus-retention".into())
                .spawn(move || inner.retention_loop())
                .map_err(Error::from)?;
            threads.push(t);
        }
        db.threads = threads;
        Ok(db)
    }
}

impl<E: Env> Talus<E> {
    /// Writes a batch with the configured [`Options::durability`]. Rows are
    /// visible to scans as soon as this returns.
    pub fn write(&self, batch: &WriteBatch) -> Result<()> {
        self.write_with(batch, self.inner.opts.durability)
    }

    /// Writes a batch, waiting as `durability` says. Many threads may write
    /// at once; each thread writes to its own shard, and threads sharing a
    /// shard share log writes and syncs (group commit).
    pub fn write_with(&self, batch: &WriteBatch, durability: Durability) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let inner = &*self.inner;
        let max_record =
            inner.opts.wal.segment_size.saturating_sub((talus_wal::HEADER_LEN + RECORD_HEADER_LEN) as u64);
        if batch.size() as u64 > max_record {
            return Err(Error::BatchTooLarge);
        }
        let shard = inner.shards.get(thread_slot() % inner.shards.len()).ok_or(Error::Corrupt("shard"))?;
        {
            let mut g = lock(&shard.state);
            Inner::<E>::check(&g)?;
            if !g.active.fits(batch.len(), batch.body_bytes()) {
                if !g.active.could_fit(batch.len(), batch.body_bytes()) {
                    return Err(Error::BatchTooLarge);
                }
                g = inner.rotate(shard, g)?;
            }
            let bytes = batch.bytes();
            let at = shard.wal.append(bytes, Durability::Buffered)?;
            let end =
                Lsn { segment: at.segment, offset: at.offset + (RECORD_HEADER_LEN + bytes.len()) as u64 };
            let res = match Arc::get_mut(&mut g.active) {
                Some(a) => a.insert(bytes, at, end),
                None => Err(Error::Corrupt("active buffer is shared")),
            };
            if let Err(e) = res {
                // The log has the record but memory may hold part of it:
                // stop accepting writes; reopening replays it cleanly.
                g.error = Some(e);
                return Err(e);
            }
        }
        match durability {
            Durability::Buffered => Ok(()),
            Durability::Written => Ok(shard.wal.flush(false)?),
            Durability::Synced => Ok(shard.wal.flush(true)?),
        }
    }

    /// Makes every write so far durable (survives power loss).
    pub fn sync(&self) -> Result<()> {
        for s in &self.inner.shards {
            s.wal.flush(true)?;
        }
        Ok(())
    }

    /// Writes every in-memory row to data files and waits for it.
    pub fn flush(&self) -> Result<()> {
        let inner = &*self.inner;
        for shard in &inner.shards {
            let mut g = lock(&shard.state);
            Inner::<E>::check(&g)?;
            if !g.active.is_empty() {
                g = inner.rotate(shard, g)?;
            }
            while !g.pending.is_empty() {
                Inner::<E>::check(&g)?;
                g = shard.room.wait(g).unwrap_or_else(PoisonError::into_inner);
            }
            Inner::<E>::check(&g)?;
        }
        Ok(())
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        let mut st = Stats {
            flushes: self.inner.flushes.load(Ordering::Relaxed),
            removed_files: self.inner.removed.load(Ordering::Relaxed),
            ..Stats::default()
        };
        for shard in &self.inner.shards {
            let g = lock(&shard.state);
            st.files += g.files.len() as u64;
            st.file_rows += g.files.iter().map(|f| f.meta.rows).sum::<u64>();
            st.file_bytes += g.files.iter().map(|f| f.bytes).sum::<u64>();
            st.memory_rows += g.active.len() as u64 + g.pending.iter().map(|a| a.len() as u64).sum::<u64>();
        }
        st
    }

    /// Flushes memory to data files, syncs and closes. Dropping the database
    /// without `close` is also safe: unflushed rows are replayed from the log
    /// on the next open.
    pub fn close(mut self) -> Result<()> {
        let res = self.flush().and_then(|()| self.sync());
        self.shutdown();
        res
    }

    /// Deletes every data file whose rows are all older than `ts`. Rows
    /// older than `ts` that share a file with newer rows, or are still in
    /// memory, stay until a later drop or retention pass covers them.
    pub fn drop_before(&self, ts: u64) -> Result<DropStats> {
        self.inner.remove_files(|files| files.iter().filter(|f| f.max_ts < ts).map(|f| f.no).collect())
    }

    /// Applies [`Options::retention`] and [`Options::max_disk_bytes`] now.
    /// The background thread does this every [`Options::retention_interval`].
    pub fn apply_retention(&self) -> Result<DropStats> {
        self.inner.apply_retention()
    }

    fn shutdown(&mut self) {
        *lock(&self.inner.retention.0) = true;
        self.inner.retention.1.notify_all();
        for shard in &self.inner.shards {
            lock(&shard.state).stop = true;
            shard.work.notify_all();
            shard.room.notify_all();
        }
        for t in self.threads.drain(..) {
            // A flusher never panics (no-panic lints); ignore the impossible.
            let _ = t.join();
        }
        for shard in &self.inner.shards {
            // Best effort: write out buffered log records.
            let _ = shard.wal.flush(true);
        }
    }
}

impl<E: Env> Drop for Talus<E> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Summary of a live file, for choosing what to delete.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FileInfo {
    no: u64,
    max_ts: u64,
    bytes: u64,
}

impl<E: Env> Inner<E> {
    fn retention_loop(&self) {
        let (m, cv) = &self.retention;
        let mut stop = lock(m);
        while !*stop {
            let (g, _) =
                cv.wait_timeout(stop, self.opts.retention_interval).unwrap_or_else(PoisonError::into_inner);
            stop = g;
            if *stop {
                break;
            }
            drop(stop);
            // Errors here leave files in place; the next pass retries, and
            // a manifest failure also stops writes through the shards.
            let _ = self.apply_retention();
            stop = lock(m);
        }
    }

    fn apply_retention(&self) -> Result<DropStats> {
        let cutoff = self.opts.retention.map(|age| {
            let age = u64::try_from(age.as_nanos()).unwrap_or(u64::MAX);
            self.env.now_nanos().saturating_sub(age)
        });
        let cap = self.opts.max_disk_bytes;
        if cutoff.is_none() && cap.is_none() {
            return Ok(DropStats::default());
        }
        self.remove_files(|files| {
            let mut out: Vec<u64> = Vec::new();
            if let Some(c) = cutoff {
                out.extend(files.iter().filter(|f| f.max_ts < c).map(|f| f.no));
            }
            if let Some(cap) = cap {
                let soft = cap / 10 * 9;
                let mut total: u64 = files.iter().filter(|f| !out.contains(&f.no)).map(|f| f.bytes).sum();
                if total > soft {
                    let mut rest: Vec<&FileInfo> = files.iter().filter(|f| !out.contains(&f.no)).collect();
                    rest.sort_unstable_by_key(|f| (f.max_ts, f.no));
                    for f in rest {
                        if total <= soft {
                            break;
                        }
                        total = total.saturating_sub(f.bytes);
                        out.push(f.no);
                    }
                }
            }
            out
        })
    }

    /// Deletes the files `pick` chooses: manifest first (so a crash never
    /// brings them back), then out of the readers' view, then from disk.
    /// Scans already running keep their open handles and finish normally.
    fn remove_files(&self, pick: impl FnOnce(&[FileInfo]) -> Vec<u64>) -> Result<DropStats> {
        let _guard = lock(&self.drop_lock);
        let mut infos = Vec::new();
        for shard in &self.shards {
            let g = lock(&shard.state);
            infos.extend(g.files.iter().map(|f| FileInfo {
                no: f.no,
                max_ts: f.meta.max_ts,
                bytes: f.bytes,
            }));
        }
        let mut chosen = pick(&infos);
        chosen.sort_unstable();
        chosen.dedup();
        let mut st = DropStats::default();
        if chosen.is_empty() {
            return Ok(st);
        }
        let records: Vec<Record> = chosen.iter().map(|&no| Record::RemoveFile { no }).collect();
        let logged = manifest::append_all(&self.manifest, &records);
        // Hide the files even if logging failed: a failed (unsynced) record
        // may still be durable, so the drop may or may not survive a crash,
        // but readers never see a file that might already be deleted.
        for shard in &self.shards {
            let mut g = lock(&shard.state);
            g.files.retain(|f| {
                let gone = chosen.binary_search(&f.no).is_ok();
                if gone {
                    st.files += 1;
                    st.rows += f.meta.rows;
                    st.bytes += f.bytes;
                }
                !gone
            });
        }
        logged?;
        for &no in &chosen {
            match self.env.remove(&self.data_dir.join(datafile::file_name(no))) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.env.sync_dir(&self.data_dir)?;
        self.removed.fetch_add(st.files, Ordering::Relaxed);
        Ok(st)
    }

    fn check(g: &ShardState<E>) -> Result<()> {
        if let Some(e) = g.error {
            return Err(e);
        }
        if g.stop {
            return Err(Error::Closed);
        }
        Ok(())
    }

    /// Moves the active buffer to the flush queue, waiting for room first.
    fn rotate<'a>(
        &self,
        shard: &'a Shard<E>,
        mut g: MutexGuard<'a, ShardState<E>>,
    ) -> Result<MutexGuard<'a, ShardState<E>>> {
        while g.pending.len() >= self.opts.max_pending_flushes {
            Self::check(&g)?;
            g = shard.room.wait(g).unwrap_or_else(PoisonError::into_inner);
        }
        Self::check(&g)?;
        let fresh = match g.pool.pop() {
            Some(a) => a,
            None => Arc::new(Arena::new(self.opts.buffer_rows, self.opts.buffer_bytes)),
        };
        let full = core::mem::replace(&mut g.active, fresh);
        g.pending.push_back(full);
        shard.work.notify_one();
        Ok(g)
    }

    /// Replays one log record into memory during open.
    fn recover_record(
        &self,
        shard: &Shard<E>,
        payload: &[u8],
        at: Lsn,
        end: Lsn,
        scratch: &mut FlushScratch,
    ) -> Result<()> {
        let (rows, body) = batch::measure(payload)?;
        let mut g = lock(&shard.state);
        if !g.active.fits(rows, body) {
            if !g.active.is_empty() {
                let full = core::mem::replace(
                    &mut g.active,
                    Arc::new(Arena::new(self.opts.buffer_rows, self.opts.buffer_bytes)),
                );
                g.pending.push_back(Arc::clone(&full));
                drop(g);
                self.flush_front(shard, full, scratch)?;
                g = lock(&shard.state);
            }
            if !g.active.fits(rows, body) {
                // Written with larger buffers than now configured.
                g.active = Arc::new(Arena::new(
                    rows.max(self.opts.buffer_rows),
                    (body as usize).max(self.opts.buffer_bytes),
                ));
            }
        }
        match Arc::get_mut(&mut g.active) {
            Some(a) => a.insert(payload, at, end),
            None => Err(Error::Corrupt("active buffer is shared")),
        }
    }

    fn flusher(&self, k: usize) {
        let Some(shard) = self.shards.get(k) else { return };
        let mut scratch = FlushScratch::default();
        loop {
            let next = {
                let mut g = lock(&shard.state);
                loop {
                    if g.error.is_none() {
                        if let Some(a) = g.pending.front() {
                            break Some(Arc::clone(a));
                        }
                    }
                    if g.stop {
                        break None;
                    }
                    g = shard.work.wait(g).unwrap_or_else(PoisonError::into_inner);
                }
            };
            let Some(arena) = next else { return };
            if self.flush_front(shard, arena, &mut scratch).is_err() {
                // Error recorded in the shard; wait for stop.
                continue;
            }
        }
    }

    /// Writes `arena` (the front of the shard's queue) to a data file, makes
    /// the file live and recycles the buffer. On error the shard stops
    /// accepting writes; the rows are still in the log.
    fn flush_front(&self, shard: &Shard<E>, arena: Arc<Arena>, scratch: &mut FlushScratch) -> Result<()> {
        let res = self.write_file(shard, &arena, scratch);
        let ptr = Arc::as_ptr(&arena);
        // Drop our handle so the queue's is the last one and can be reused.
        drop(arena);
        let mut g = lock(&shard.state);
        match res {
            Ok(file) => {
                if let Some(f) = file {
                    g.files.push(Arc::new(f));
                }
                if let Some(mut done) = g.pending.pop_front() {
                    if Arc::as_ptr(&done) != ptr {
                        g.error = Some(Error::Corrupt("flush queue order"));
                    }
                    if let Some(a) = Arc::get_mut(&mut done) {
                        a.clear();
                        g.pool.push(done);
                    } else {
                        g.pool.push(Arc::new(Arena::new(self.opts.buffer_rows, self.opts.buffer_bytes)));
                    }
                }
                shard.room.notify_all();
                Ok(())
            }
            Err(e) => {
                g.error = Some(e);
                shard.room.notify_all();
                Err(e)
            }
        }
    }

    fn write_file(
        &self,
        shard: &Shard<E>,
        arena: &Arena,
        scratch: &mut FlushScratch,
    ) -> Result<Option<DataFile<E>>> {
        if arena.is_empty() {
            return Ok(None);
        }
        let no = self.next_file.fetch_add(1, Ordering::Relaxed);
        datafile::encode(arena, self.opts.codec, self.opts.block_rows, no, scratch)?;
        let path = self.data_dir.join(datafile::file_name(no));
        let tmp = path.with_extension("tmp");
        {
            let f = self.env.open(&tmp, OpenMode::CreateNew)?;
            f.write_all_at(&scratch.file, 0)?;
            f.sync_data()?;
        }
        self.env.rename(&tmp, &path)?;
        self.env.sync_dir(&self.data_dir)?;
        let replay_from = arena.end();
        manifest::append(&self.manifest, Record::AddFile { no, shard: shard.id, replay_from })?;
        let file = DataFile::open(&self.env, &path, no)?;
        self.flushes.fetch_add(1, Ordering::Relaxed);
        // Log segments wholly before the flushed rows are no longer needed. A
        // failure here only leaves extra segments behind, which the next
        // successful release (or open) removes.
        let _ = shard.wal.release_before(replay_from.segment);
        Ok(Some(file))
    }
}
