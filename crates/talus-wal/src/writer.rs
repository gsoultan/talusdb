//! The log writer and group commit.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use talus_env::{Env, File, OpenMode, is_full};

use crate::error::{Error, Result};
use crate::format::{self, HEADER_LEN, RECORD_HEADER_LEN};

/// Log settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Size each segment file is preallocated to. Default 64 MiB.
    pub segment_size: u64,
    /// How many released segments to keep for reuse instead of deleting.
    /// Default 4.
    pub recycle: usize,
    /// Initial capacity of the shared append buffer. Default 1 MiB.
    pub buffer_capacity: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self { segment_size: 64 << 20, recycle: 4, buffer_capacity: 1 << 20 }
    }
}

/// Position of a record: segment number and byte offset in that segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Lsn {
    /// Segment number.
    pub segment: u64,
    /// Offset of the record's header in the segment.
    pub offset: u64,
}

/// What [`Wal::append`] waits for before returning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Return at once; the record sits in memory until a later append,
    /// [`Wal::flush`] or rotation writes it. Lost on a process crash.
    Buffered,
    /// Return once the record is written to the operating system. Survives a
    /// process crash, not power loss.
    Written,
    /// Return once the record is on stable storage (`fdatasync`), shared with
    /// every other writer waiting at the same time.
    Synced,
}

/// Counters, for metrics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Records appended.
    pub records: u64,
    /// Payload bytes appended.
    pub bytes: u64,
    /// Positioned writes issued.
    pub writes: u64,
    /// `fdatasync` calls issued.
    pub syncs: u64,
    /// Segments started.
    pub rotations: u64,
    /// Segments started by reusing a released file.
    pub reused: u64,
}

struct Inner<F> {
    file: Arc<F>,
    segment: u64,
    buf: Vec<u8>,
    spare: Vec<u8>,
    /// Segment offset at which `buf` starts.
    buf_start: u64,
    appended: u64,
    written: u64,
    synced: u64,
    sync_wanted: u64,
    leader: bool,
    error: Option<io::ErrorKind>,
    /// The last write found the disk full; its bytes are still in `buf`.
    stalled: bool,
    closed: bool,
    free: Vec<u64>,
    next_free_id: u64,
    /// The segment before this one, until it is known to be on disk.
    previous: Option<Previous<F>>,
    stats: Stats,
}

/// A finished segment that may not have reached the disk yet. Until then the
/// next one carries a provisional name.
struct Previous<F> {
    file: Arc<F>,
    end: u64,
}

/// A segmented write-ahead log. Share it between threads with `Arc`.
pub struct Wal<E: Env> {
    env: E,
    dir: PathBuf,
    opts: Options,
    inner: Mutex<Inner<E::File>>,
    cv: Condvar,
    /// Serializes changes to the log's files outside of rotation. Taken
    /// before `inner`.
    upkeep: Mutex<()>,
    /// A segment was finished since [`Wal::wants_settle`] last said so.
    finished: AtomicBool,
}

impl<E: Env> core::fmt::Debug for Wal<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Wal").field("dir", &self.dir).field("opts", &self.opts).finish_non_exhaustive()
    }
}

/// The files of a log.
#[derive(Debug, Default)]
pub(crate) struct Found {
    /// Segment numbers, sorted.
    pub segments: Vec<u64>,
    /// The newest segment, if it was started before the one ahead of it was
    /// synced, and the offset at which that one ended.
    pub provisional: Option<(u64, u64)>,
    /// Free-file numbers, sorted.
    pub free: Vec<u64>,
}

impl Found {
    /// Every segment's number, sorted.
    pub fn all(&self) -> impl Iterator<Item = u64> {
        self.segments.iter().copied().chain(self.provisional.map(|p| p.0))
    }

    pub fn newest(&self) -> Option<u64> {
        self.all().last()
    }

    pub fn path(&self, dir: &Path, n: u64) -> PathBuf {
        match self.provisional {
            Some((p, end)) if p == n => dir.join(format::provisional_name(n, end)),
            _ => dir.join(format::segment_name(n)),
        }
    }
}

/// Lists the log's files in `dir`.
pub(crate) fn scan_dir<E: Env>(env: &E, dir: &Path) -> Result<Found> {
    let mut paths = Vec::new();
    env.list(dir, &mut paths)?;
    let mut found = Found::default();
    for p in &paths {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
        if let Some(n) = format::parse_segment_name(name) {
            found.segments.push(n);
        } else if let Some(n) = format::parse_free_name(name) {
            found.free.push(n);
        } else if let Some(p) = format::parse_provisional_name(name) {
            found.provisional = found.provisional.max(Some(p));
        }
    }
    found.segments.sort_unstable();
    found.free.sort_unstable();
    // Renamed while the folder was listed: it can show up under both names.
    if found.provisional.is_some_and(|(n, _)| found.segments.last().is_some_and(|&s| s >= n)) {
        found.provisional = None;
    }
    Ok(found)
}

/// The offset just after the last valid record of segment `n`.
pub(crate) fn segment_end<E: Env>(env: &E, dir: &Path, n: u64) -> Result<u64> {
    let file = env.open(&dir.join(format::segment_name(n)), OpenMode::Read)?;
    let mut buf = vec![0; usize::try_from(file.len()?).map_err(|_| Error::Corrupt("segment too large"))?];
    file.read_exact_at(&mut buf, 0)?;
    if format::check_header(&buf, n).is_err() {
        return Ok(0);
    }
    let mut at = HEADER_LEN;
    while let Some(p) = buf.get(at..).and_then(|rest| format::get_record(rest, n)) {
        at += RECORD_HEADER_LEN + p.len();
    }
    Ok(at as u64)
}

/// Whether `file` holds exactly `data` at `offset`.
fn holds(file: &impl File, data: &[u8], mut offset: u64) -> io::Result<bool> {
    let mut chunk = [0u8; 4096];
    for want in data.chunks(chunk.len()) {
        let got = chunk.get_mut(..want.len()).unwrap_or_default();
        match file.read_exact_at(got, offset) {
            Ok(()) if got == want => offset += want.len() as u64,
            Ok(()) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<E: Env> Wal<E> {
    /// Opens the log in `dir`, starting a new segment after the newest one
    /// found. Replay existing segments with [`crate::replay`] first; new
    /// records never go into an existing segment.
    pub fn open(env: E, dir: &Path, opts: Options) -> Result<Self> {
        let min_size = (HEADER_LEN + RECORD_HEADER_LEN + 1) as u64;
        if opts.segment_size < min_size {
            return Err(Error::BadRecordSize);
        }
        env.create_dir_all(dir)?;
        let mut found = scan_dir(&env, dir)?;
        if let Some((n, end)) = found.provisional.take() {
            Self::adopt(&env, dir, &found.segments, n, end)?;
            found.segments.push(n);
        }
        let Found { segments: segs, free, .. } = found;
        // A segment that still had its provisional name may be gone without a
        // trace after a power loss, but positions in it may be on record
        // elsewhere (what was flushed, what a hub has): skip its number.
        let first = segs.last().map_or(1, |n| n + 2);
        if let Some(&newest) = segs.last().filter(|&&n| env.exists(&dir.join(format::segment_name(n)))) {
            // A crash or I/O error while a segment was being created can
            // leave it with a bad header. Records are only written after a
            // segment's header is synced, so such a segment holds nothing:
            // remove it, or once a newer segment exists replay would have to
            // treat it as corruption.
            let path = dir.join(format::segment_name(newest));
            let f = env.open(&path, OpenMode::Read)?;
            let mut h = [0u8; HEADER_LEN];
            let ok = f.read_exact_at(&mut h, 0).is_ok() && format::check_header(&h, newest).is_ok();
            drop(f);
            if !ok {
                env.remove(&path)?;
                env.sync_dir(dir)?;
            }
        }
        let next_free_id = free.last().map_or(0, |n| n + 1);
        let dir = dir.to_path_buf();
        let path = dir.join(format::segment_name(first));
        let file = Self::create_segment(&env, &dir, &opts, first, &path, None)?;
        file.sync_data()?;
        env.sync_dir(&dir)?;
        let inner = Inner {
            file: Arc::new(file),
            segment: first,
            buf: Vec::with_capacity(opts.buffer_capacity),
            spare: Vec::with_capacity(opts.buffer_capacity),
            buf_start: HEADER_LEN as u64,
            appended: 0,
            written: 0,
            synced: 0,
            sync_wanted: 0,
            leader: false,
            error: None,
            stalled: false,
            closed: false,
            free,
            next_free_id,
            previous: None,
            stats: Stats { rotations: 1, ..Stats::default() },
        };
        Ok(Self {
            env,
            dir,
            opts,
            inner: Mutex::new(inner),
            cv: Condvar::new(),
            upkeep: Mutex::new(()),
            finished: AtomicBool::new(false),
        })
    }

    /// Decides on a segment left under its provisional name by a crash: it
    /// becomes a normal one if everything before it is there, and is deleted
    /// if a power loss cut the one before it short.
    fn adopt(env: &E, dir: &Path, segments: &[u64], n: u64, prev_end: u64) -> Result<()> {
        let from = dir.join(format::provisional_name(n, prev_end));
        let before = n.checked_sub(1).filter(|p| segments.contains(p));
        let whole = match before {
            Some(p) => segment_end(env, dir, p)? >= prev_end,
            // Released: its records are in data files.
            None => true,
        };
        if whole {
            if let Some(p) = before {
                env.open(&dir.join(format::segment_name(p)), OpenMode::ReadWrite)?.sync_data()?;
            }
            env.open(&from, OpenMode::ReadWrite)?.sync_data()?;
            env.rename(&from, &dir.join(format::segment_name(n)))?;
        } else {
            env.remove(&from)?;
        }
        Ok(env.sync_dir(dir)?)
    }

    /// Creates segment `n` at `path`. Nothing is synced.
    fn create_segment(
        env: &E,
        dir: &Path,
        opts: &Options,
        n: u64,
        path: &Path,
        reuse: Option<u64>,
    ) -> Result<E::File> {
        if env.exists(path) {
            // Left by an attempt that failed half-way. Segment `n` was never
            // written to, so it holds nothing.
            env.remove(path)?;
        }
        let file = match reuse {
            Some(id) => {
                env.rename(&dir.join(format::free_name(id)), path)?;
                env.open(path, OpenMode::ReadWrite)?
            }
            None => {
                let f = env.open(path, OpenMode::CreateNew)?;
                f.set_len(opts.segment_size)?;
                f
            }
        };
        file.write_all_at(&format::header(n), 0)?;
        Ok(file)
    }

    /// True if a segment was finished since the last call: a background
    /// thread should now call [`Wal::settle`], so that nobody has to wait
    /// for it later.
    pub fn wants_settle(&self) -> bool {
        self.finished.load(Ordering::Relaxed) && self.finished.swap(false, Ordering::Relaxed)
    }

    /// Syncs the last finished segment, if that has not been done yet.
    /// Appends go on meanwhile, up to the end of the current segment.
    pub fn settle(&self) -> Result<()> {
        let _upkeep = lock(&self.upkeep);
        let (prev, prev_end, cur, n) = {
            let g = lock(&self.inner);
            if let Some(k) = g.error {
                return Err(Error::Poisoned(k));
            }
            let Some(p) = &g.previous else { return Ok(()) };
            (Arc::clone(&p.file), p.end, Arc::clone(&g.file), g.segment)
        };
        // Its successor's header must be there before a third segment is, and
        // its successor may only take its final name once it is whole.
        let from = self.dir.join(format::provisional_name(n, prev_end));
        let to = self.dir.join(format::segment_name(n));
        let mut res = prev.sync_data().and_then(|()| cur.sync_data());
        let mut full = None;
        if res.is_ok() {
            res = self.env.rename(&from, &to);
            full = res.as_ref().err().map(io::Error::kind).filter(|&k| is_full(k));
            if res.is_ok() {
                res = self.env.sync_dir(&self.dir);
            }
        }
        let mut g = lock(&self.inner);
        match (res, full) {
            (Ok(()), _) => {
                g.previous = None;
                Ok(())
            }
            // Nothing changed: the next attempt starts over.
            (_, Some(k)) => Err(Error::Io(k)),
            (Err(e), None) => {
                g.error = Some(e.kind());
                self.cv.notify_all();
                Err(Error::Poisoned(e.kind()))
            }
        }
    }

    /// The directory holding the segments.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Number of the segment currently being written.
    pub fn current_segment(&self) -> u64 {
        lock(&self.inner).segment
    }

    /// Counters since open.
    pub fn stats(&self) -> Stats {
        lock(&self.inner).stats
    }

    fn check(g: &Inner<E::File>) -> Result<()> {
        if let Some(k) = g.error {
            return Err(Error::Poisoned(k));
        }
        if g.closed {
            return Err(Error::Closed);
        }
        Ok(())
    }

    /// Appends one record and waits as `durability` says. Returns where the
    /// record was placed. Safe to call from many threads at once.
    ///
    /// A full disk ([`talus_env::is_full`]) does not stop the log: the call
    /// fails with [`Error::Io`], the record stays buffered if it was already
    /// taken in, and a later append or flush writes it once there is space.
    /// Any other failed write or sync does ([`Error::Poisoned`]).
    pub fn append(&self, payload: &[u8], durability: Durability) -> Result<Lsn> {
        let rec_len = (RECORD_HEADER_LEN + payload.len()) as u64;
        if payload.is_empty()
            || payload.len() > u32::MAX as usize
            || rec_len > self.opts.segment_size - HEADER_LEN as u64
        {
            return Err(Error::BadRecordSize);
        }
        let mut g = lock(&self.inner);
        Self::check(&g)?;
        g = self.make_room(g, rec_len)?;
        let lsn = Lsn { segment: g.segment, offset: g.buf_start + g.buf.len() as u64 };
        let segment = g.segment;
        format::put_record(&mut g.buf, segment, payload);
        g.appended += 1;
        g.stats.records += 1;
        g.stats.bytes += payload.len() as u64;
        let ticket = g.appended;
        match durability {
            Durability::Buffered => Ok(lsn),
            Durability::Written => self.wait_for(g, ticket, false).map(|_| lsn),
            Durability::Synced => {
                g.sync_wanted = g.sync_wanted.max(ticket);
                self.wait_for(g, ticket, true).map(|_| lsn)
            }
        }
    }

    /// Writes (and, if `sync`, syncs) everything appended so far.
    pub fn flush(&self, sync: bool) -> Result<()> {
        let mut g = lock(&self.inner);
        if let Some(k) = g.error {
            return Err(Error::Poisoned(k));
        }
        let ticket = g.appended;
        if sync {
            g.sync_wanted = g.sync_wanted.max(ticket);
        }
        self.wait_for(g, ticket, sync).map(|_| ())
    }

    /// Syncs everything and refuses further appends.
    pub fn close(&self) -> Result<()> {
        self.flush(true)?;
        lock(&self.inner).closed = true;
        Ok(())
    }

    fn wait_for<'a>(
        &'a self,
        mut g: MutexGuard<'a, Inner<E::File>>,
        ticket: u64,
        sync: bool,
    ) -> Result<MutexGuard<'a, Inner<E::File>>> {
        loop {
            if let Some(k) = g.error {
                return Err(Error::Poisoned(k));
            }
            let done = if sync { g.synced >= ticket } else { g.written >= ticket };
            if done {
                return Ok(g);
            }
            if g.leader {
                g = self.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
            } else {
                let full;
                (g, full) = self.lead(g);
                let done = if sync { g.synced >= ticket } else { g.written >= ticket };
                if let Some(k) = full.filter(|_| !done) {
                    return Err(Error::Io(k));
                }
            }
        }
    }

    /// True if the last write found the disk full. Appended records wait in
    /// memory until a [`Wal::flush`] or append manages to write them.
    pub fn is_stalled(&self) -> bool {
        lock(&self.inner).stalled
    }

    /// Takes back the record placed at `at`, if it is the last one appended
    /// and still waits in memory because the disk was full. Returns whether
    /// it did; if so the record will never be replayed: what reached the disk
    /// of it is not a complete record ([`Wal::flush`] succeeds if it is).
    pub fn undo(&self, at: Lsn, payload_len: usize) -> bool {
        let mut g = lock(&self.inner);
        let len = RECORD_HEADER_LEN + payload_len;
        if g.leader || g.error.is_some() || at.segment != g.segment {
            return false;
        }
        let Some(start) = at.offset.checked_sub(g.buf_start).and_then(|n| usize::try_from(n).ok()) else {
            return false;
        };
        if start.checked_add(len) != Some(g.buf.len()) {
            return false;
        }
        g.buf.truncate(start);
        g.appended -= 1;
        g.sync_wanted = g.sync_wanted.min(g.appended);
        g.stats.records -= 1;
        g.stats.bytes -= payload_len as u64;
        true
    }

    /// Writes the shared buffer as leader, with the lock released during I/O.
    /// Returns the error if the disk was full: nothing is lost, and the same
    /// bytes are written to the same place next time.
    #[allow(clippy::type_complexity)]
    fn lead<'a>(
        &'a self,
        mut g: MutexGuard<'a, Inner<E::File>>,
    ) -> (MutexGuard<'a, Inner<E::File>>, Option<io::ErrorKind>) {
        g.leader = true;
        let spare = core::mem::take(&mut g.spare);
        let mut data = core::mem::replace(&mut g.buf, spare);
        let upto = g.appended;
        let need_sync = g.sync_wanted > g.synced;
        let offset = g.buf_start;
        g.buf_start += data.len() as u64;
        let file = Arc::clone(&g.file);
        drop(g);

        let wrote = !data.is_empty();
        let mut res = if wrote { file.write_all_at(&data, offset) } else { Ok(()) };
        // Only a failed write can be repeated. After a failed sync nobody
        // knows what reached the disk, whatever the reason.
        let mut full = res.as_ref().err().map(io::Error::kind).filter(|&k| is_full(k));
        if full.is_some() {
            // Part of the bytes may be there. If what is missing only repeats
            // what the file held before (it is preallocated with zeros), the
            // records are complete: replay would find them, so they count as
            // written and cannot be taken back.
            match holds(&*file, &data, offset) {
                Ok(false) => {}
                Ok(true) => (res, full) = (Ok(()), None),
                Err(e) => (res, full) = (Err(e), None),
            }
        }
        let mut late = None;
        if res.is_ok() && need_sync {
            // Records of the segment before this one come first.
            match self.settle() {
                Ok(()) => res = file.sync_data(),
                // The bytes are written, only not synced yet.
                Err(Error::Io(k)) => late = Some(k),
                Err(_) => {}
            }
        }
        let synced = need_sync && res.is_ok() && late.is_none();

        let mut g = lock(&self.inner);
        if full.is_some() {
            // Records appended meanwhile follow these.
            data.append(&mut g.buf);
            g.spare = core::mem::replace(&mut g.buf, data);
            g.buf_start = offset;
            g.stalled = true;
            g.leader = false;
            self.cv.notify_all();
            return (g, full);
        }
        data.clear();
        g.spare = data;
        match res {
            Ok(()) => {
                g.stalled = false;
                g.written = g.written.max(upto);
                if synced && g.error.is_none() {
                    g.synced = g.synced.max(upto);
                    g.stats.syncs += 1;
                }
                if wrote {
                    g.stats.writes += 1;
                }
            }
            Err(e) => g.error = Some(e.kind()),
        }
        g.leader = false;
        self.cv.notify_all();
        (g, late)
    }

    /// Ensures a record of `rec_len` bytes fits in the current segment,
    /// rotating to a new segment if not.
    fn make_room<'a>(
        &'a self,
        mut g: MutexGuard<'a, Inner<E::File>>,
        rec_len: u64,
    ) -> Result<MutexGuard<'a, Inner<E::File>>> {
        loop {
            Self::check(&g)?;
            if g.buf_start + g.buf.len() as u64 + rec_len <= self.opts.segment_size {
                return Ok(g);
            }
            if g.leader {
                g = self.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            if !g.buf.is_empty() {
                // Finish the current segment before starting the next.
                let full;
                (g, full) = self.lead(g);
                if let Some(k) = full {
                    return Err(Error::Io(k));
                }
                continue;
            }
            if g.previous.is_some() {
                // A whole segment filled up before the one ahead of it was
                // synced: writers are faster than the disk and wait for it.
                g.leader = true;
                drop(g);
                let res = self.settle();
                g = lock(&self.inner);
                g.leader = false;
                self.cv.notify_all();
                res?;
                continue;
            }
            // Buffer empty, no leader: rotate while holding the lock. Nothing
            // here waits for the disk; `settle` does that later.
            let n = g.segment + 1;
            let end = g.buf_start;
            let path = self.dir.join(format::provisional_name(n, end));
            let reuse = g.free.pop();
            match Self::create_segment(&self.env, &self.dir, &self.opts, n, &path, reuse) {
                Ok(f) => {
                    let file = core::mem::replace(&mut g.file, Arc::new(f));
                    g.previous = Some(Previous { file, end });
                    g.segment = n;
                    g.buf_start = HEADER_LEN as u64;
                    g.stats.rotations += 1;
                    if reuse.is_some() {
                        g.stats.reused += 1;
                    }
                    self.finished.store(true, Ordering::Relaxed);
                }
                // Nothing was appended yet: the next append tries again.
                Err(Error::Io(k)) if is_full(k) => {
                    let _ = self.env.remove(&path);
                    return Err(Error::Io(k));
                }
                Err(e) => {
                    g.error = Some(match e {
                        Error::Io(k) | Error::Poisoned(k) => k,
                        _ => io::ErrorKind::Other,
                    });
                    self.cv.notify_all();
                }
            }
        }
    }

    /// Releases every segment numbered below `segment` (their records have
    /// been flushed to data files). Up to `Options::recycle` files are kept
    /// for reuse; the rest are deleted.
    pub fn release_before(&self, segment: u64) -> Result<()> {
        // The segments kept must be there after a power loss.
        self.settle()?;
        // Appends only wait for the bookkeeping, not for the file changes.
        let _upkeep = lock(&self.upkeep);
        let limit = segment.min(lock(&self.inner).segment);
        let mut changed = false;
        for s in scan_dir(&self.env, &self.dir)?.segments.into_iter().filter(|&s| s < limit) {
            let path = self.dir.join(format::segment_name(s));
            let free = {
                let mut g = lock(&self.inner);
                let id = g.next_free_id;
                (g.free.len() < self.opts.recycle).then(|| {
                    g.next_free_id += 1;
                    id
                })
            };
            if let Some(id) = free {
                self.env.rename(&path, &self.dir.join(format::free_name(id)))?;
                lock(&self.inner).free.push(id);
            } else {
                self.env.remove(&path)?;
            }
            changed = true;
        }
        if changed {
            self.env.sync_dir(&self.dir)?;
        }
        Ok(())
    }
}
