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

use crate::arena::{Arena, Chunk, Copies};
use crate::batch::{self, WriteBatch};
use crate::compact::{self, CompactScratch, EnvWriter};
use crate::datafile::{self, DataFile, FlushScratch, WriteOpts};
use crate::error::{Error, Result};
use crate::handles::Handles;
use crate::manifest::{self, Manifest, Record};
use crate::sync::{self, SyncConfig, SyncState, SyncStats};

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
    /// Size of the files compaction builds from the small files flushes
    /// write; 0 turns compaction off. Default 256 MiB.
    pub compaction_target_bytes: u64,
    /// Merge small files before they add up to a full file once there are
    /// more than this many. At most twice as many are merged at once, and
    /// never more than 32: a merge holds a block of each in memory.
    /// Default 32.
    pub compaction_max_small_files: usize,
    /// Compression for compacted files of plain log lines. Default zstd
    /// level 1: on the Loghub samples and generated logs it is both smaller
    /// (2% on Loghub) and cheaper (about 19% less encode CPU) than level 3
    /// for blocks this size, and decodes as fast.
    pub compaction_codec: Codec,
    /// Compression for files of log templates (see `templates_after`).
    /// Template columns compress better at a higher level, and these files
    /// hold the data kept longest. Default zstd level 3.
    pub template_codec: Codec,
    /// Store log lines as templates plus one column per variable (DESIGN.md
    /// 7.5) once their newest row is older than this; compaction rewrites
    /// files as they age past it. Lines come back byte for byte. Templated
    /// files are about 30% smaller but slower to scan in full, so recent
    /// data, which most queries read, stays plain. `None` never uses
    /// templates; `Some(Duration::ZERO)` always does. Default 1 day.
    pub templates_after: Option<Duration>,
    /// Compact in a background thread after flushes. If false, compaction
    /// runs only when [`Talus::compact`] is called. Default true.
    pub background_compaction: bool,
    /// Store a token set of each block's log lines (DESIGN.md 7.4) in
    /// compacted files, so a text search skips blocks that cannot contain
    /// its words. About 1 byte per distinct word per block. Default true.
    pub token_sets: bool,
    /// Store a word index of each block's log lines (DESIGN.md 8.2.1) in
    /// compacted files: every word of 3 letters or more and the rows it is
    /// in. A search for letters only (`text("timeout")`) then reads the
    /// index instead of decompressing the lines, and finds the same rows.
    /// About 1 byte a row (4%) on generated logs. Default true.
    pub word_index: bool,
    /// Also store token sets in the small files flushes write (word indexes
    /// wait for compaction). Finding one id in a line then skips the newest
    /// files too, instead of reading up to
    /// [`Options::compaction_max_small_files`] of them, for about 5% of the
    /// peak write rate. Default true.
    pub token_sets_on_flush: bool,
    /// String fields whose values go into a set per data file (about 9 bits
    /// per distinct value, read from the file a page at a time), so a lookup
    /// like `trace_id = X` opens only the files and blocks that can hold it.
    /// Every string field also gets a value set per block, read on demand.
    /// Default `trace_id`, `span_id` and `request_id`.
    pub id_fields: &'static [&'static str],
    /// Metrics: write compacted blocks **series-ordered** (DESIGN.md
    /// 13.2.1), each block's rows grouped by source and the values of these
    /// fields (say `&["metric"]`), each group in time order. A query for one
    /// series then reads few blocks, and values of one series sit
    /// together, so they pack tighter. Files written this way
    /// cannot be read by versions before this option. Default `None`: rows
    /// in time order.
    pub series_fields: Option<&'static [&'static str]>,
    /// Data files kept open at once (default 128). There can be any number
    /// of files: the least recently read are closed, and opened again when
    /// needed. Stay well below the process's limit (`ulimit -n`).
    pub max_open_files: usize,
    /// What to do about damaged data files (failed checksums, files cut
    /// short or missing). On (the default): the database opens, and queries
    /// answer from everything that is readable and count what they left out
    /// ([`crate::ScanStats::damaged_blocks`], [`Talus::health`]). Off:
    /// opening, and every query that meets damage, fails instead. Either
    /// way damaged files are never rewritten, and stay on disk until
    /// retention or [`Talus::drop_before`] deletes them (a file whose time
    /// range cannot be read is never deleted).
    pub skip_damaged: bool,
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
            compaction_target_bytes: 256 << 20,
            compaction_max_small_files: 32,
            compaction_codec: Codec::Zstd(1),
            template_codec: Codec::Zstd(3),
            templates_after: Some(Duration::from_secs(24 * 3600)),
            background_compaction: true,
            token_sets: true,
            word_index: true,
            token_sets_on_flush: true,
            id_fields: &["trace_id", "span_id", "request_id"],
            series_fields: None,
            max_open_files: 128,
            skip_damaged: true,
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
        if self.max_open_files == 0 {
            return Err(Error::InvalidOptions("max_open_files must be at least 1"));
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

/// File in the database folder whose lock says the database is open.
const LOCK_FILE: &str = "LOCK";

/// Space set aside in the database folder. When the disk is full it is given
/// up to log deletions (which free far more) and to open the database.
const RESERVE_FILE: &str = "RESERVE";
const RESERVE_BYTES: usize = 1 << 20;

/// Pauses between attempts to flush while the disk is full.
const RETRY_MIN: Duration = Duration::from_millis(50);
const RETRY_MAX: Duration = Duration::from_secs(1);

fn set_reserve<E: Env>(env: &E, dir: &Path) {
    let path = dir.join(RESERVE_FILE);
    if env.exists(&path) {
        return;
    }
    // Written, not just sized: only written blocks hold space.
    let ok = env.open(&path, OpenMode::CreateNew).and_then(|f| {
        f.write_all_at(&vec![0u8; RESERVE_BYTES], 0)?;
        f.sync_data()
    });
    if ok.is_err() {
        let _ = env.remove(&path);
    }
}

fn free_reserve<E: Env>(env: &E, dir: &Path) {
    let _ = env.remove(&dir.join(RESERVE_FILE));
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
    /// Compactions finished since open.
    pub compactions: u64,
}

/// Problems found since open ([`Talus::health`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Health {
    /// Data files found damaged. Damage is found when something reads it.
    pub damaged: Vec<DamagedFile>,
    /// Why the last background compaction failed, if it did.
    pub compaction_error: Option<Error>,
}

/// A damaged data file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedFile {
    /// Where it is.
    pub path: PathBuf,
    /// The first problem found.
    pub error: Error,
    /// Damaged blocks found so far; 0 if the file could not be opened.
    pub blocks: u64,
    /// Rows found unreadable so far; `None` if the file could not be
    /// opened, so nothing in it can be read or counted.
    pub rows: Option<u64>,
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

pub(crate) struct ShardState {
    pub active: Arc<Arena>,
    pub pending: VecDeque<Arc<Arena>>,
    pool: Vec<Arc<Arena>>,
    error: Option<Error>,
    /// The last flush found the disk full; the flusher keeps trying.
    stalled: Option<Error>,
    /// Flushes started, and which of them was the last to find the disk full.
    attempts: u64,
    failed: u64,
    /// Asks the flusher to try again now.
    retry: bool,
    stop: bool,
}

pub(crate) struct Shard<E: Env> {
    id: u32,
    pub(crate) wal: Wal<E>,
    pub state: Mutex<ShardState>,
    /// Signalled when a flush finishes (writers waiting for room, `flush`).
    room: Condvar,
    /// Signalled when a buffer is queued for flushing, or on stop.
    work: Condvar,
}

pub(crate) struct Inner<E: Env> {
    pub(crate) env: E,
    dir: PathBuf,
    data_dir: PathBuf,
    pub(crate) opts: Options,
    pub shards: Vec<Shard<E>>,
    /// Live data files of every shard. Lock order: `files`, then a shard's
    /// `state`; a flush moves rows from a shard buffer to a file holding
    /// both, so a scan holding both sees every row exactly once.
    pub files: Mutex<Vec<Arc<DataFile<E>>>>,
    handles: Arc<Handles<E>>,
    manifest: Manifest<E>,
    next_file: AtomicU64,
    flushes: AtomicU64,
    removed: AtomicU64,
    /// Serializes changes to the file set other than flushes (retention,
    /// drops, compaction).
    pub swap_lock: Mutex<()>,
    /// Retention thread wake-up and stop flag.
    retention: (Mutex<bool>, Condvar),
    /// Log thread: (stop, work pending) and its wake-up.
    log: (Mutex<(bool, bool)>, Condvar),
    /// Compaction thread: (stop, work pending) and its wake-up.
    compaction: (Mutex<(bool, bool)>, Condvar),
    compactions: AtomicU64,
    compaction_error: Mutex<Option<Error>>,
    /// Data files in the manifest that could not be opened.
    lost: Vec<DamagedFile>,
    /// One compaction at a time (background thread or `compact`).
    compact_lock: Mutex<CompactScratch>,
    /// Hub sync, if switched on (DESIGN.md 13.5).
    sync: Option<Arc<SyncState>>,
    /// Keeps anyone else from opening the folder. Every background thread
    /// holds `Inner`, so it is released only once the last one has stopped.
    _lock: E::Lock,
}

/// What a query reads from: the open database, or a read-only view of one.
pub(crate) trait Source<E: Env> {
    /// Adds the data files and in-memory rows that may lie in `start..end`,
    /// all as of one moment: every row is in exactly one of them.
    fn capture(
        &self,
        start: u64,
        end: u64,
        files: &mut Vec<Arc<DataFile<E>>>,
        chunks: &mut Vec<Arc<Chunk>>,
        copies: &mut Copies,
    );

    /// [`Options::skip_damaged`].
    fn skip_damaged(&self) -> bool;
}

impl<E: Env> Source<E> for Inner<E> {
    fn capture(
        &self,
        start: u64,
        end: u64,
        files: &mut Vec<Arc<DataFile<E>>>,
        chunks: &mut Vec<Arc<Chunk>>,
        copies: &mut Copies,
    ) {
        // Files and buffers change only while both the file list and the
        // shard are locked, so every row is seen exactly once.
        let live = lock(&self.files);
        files.extend(live.iter().filter(|f| f.overlaps(start, end)).cloned());
        for shard in &self.shards {
            let g = lock(&shard.state);
            for a in [&g.active].into_iter().chain(&g.pending) {
                a.snapshot(start, end, chunks, copies);
            }
        }
    }

    fn skip_damaged(&self) -> bool {
        self.opts.skip_damaged
    }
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

pub(crate) fn shard_dir(dir: &Path, k: usize) -> PathBuf {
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
    ///
    /// A folder can be open only once at a time: while it is, every other
    /// open, from this process or another, fails with [`Error::Locked`].
    /// Closing or dropping the database, or the end of its process, frees it.
    /// To query a database that is open elsewhere, use [`crate::Reader`].
    ///
    /// If a `SYNC` file in `dir` or the `TALUS_HUB` and `TALUS_HUB_TOKEN`
    /// environment variables are set, the database also streams its data to
    /// that hub in the background (see [`crate::sync`]).
    pub fn open_with(env: E, dir: &Path, opts: Options) -> Result<Self> {
        let sync = match SyncConfig::detect(&env, dir)? {
            Some(cfg) => {
                let shipper = talus_ship::TcpShipper::new(&cfg.hub, &cfg.token)
                    .map_err(|_| Error::InvalidOptions("sync hub address"))?
                    .with_ca(cfg.ca.clone())
                    .with_timeout(Duration::from_secs(10));
                Some((cfg, Box::new(shipper) as Box<dyn talus_ship::Shipper>))
            }
            None => None,
        };
        Self::open_inner(env, dir, opts, sync)
    }

    /// Opens the database and streams it to a hub through `shipper`, as
    /// `config` says, whatever the `SYNC` file and environment say. For
    /// tests and for custom transports.
    pub fn open_synced(
        env: E,
        dir: &Path,
        opts: Options,
        config: SyncConfig,
        shipper: Box<dyn talus_ship::Shipper>,
    ) -> Result<Self> {
        Self::open_inner(env, dir, opts, Some((config, shipper)))
    }

    fn open_inner(
        env: E,
        dir: &Path,
        opts: Options,
        sync: Option<(SyncConfig, Box<dyn talus_ship::Shipper>)>,
    ) -> Result<Self> {
        opts.validate()?;
        let data_dir = dir.join("data");
        let manifest_dir = dir.join("manifest");
        // Before anything is read or written: opening rewrites the manifest
        // and deletes files it does not know, which would destroy a database
        // someone else is writing to.
        env.create_dir_all(dir)?;
        let lock = env.lock(&dir.join(LOCK_FILE)).map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock => Error::Locked,
            _ => Error::from(e),
        })?;
        free_reserve(&env, dir);
        for d in [&*data_dir, &manifest_dir, &dir.join("wal")] {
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
        let mut files = Vec::with_capacity(state.files.len());
        let mut lost = Vec::new();
        let handles = Handles::new(env.clone(), opts.max_open_files, Error::Corrupt("data file is missing"));
        for &no in state.files.keys() {
            let path = data_dir.join(datafile::file_name(no));
            let f = match env.exists(&path) {
                true => DataFile::open(&handles, &path, no),
                false => Err(Error::Corrupt("data file listed in the manifest is missing")),
            };
            match f {
                Ok(f) => files.push(Arc::new(f)),
                // It stays in the manifest, so it is kept and reported again.
                Err(error) if opts.skip_damaged && error.is_damage() => {
                    lost.push(DamagedFile { path, error, blocks: 0, rows: None });
                }
                Err(e) => return Err(e),
            }
        }
        let next_file = state.next_file.max(state.files.keys().next_back().map_or(1, |n| n + 1)).max(1);
        let sync = match sync {
            Some((cfg, shipper)) => {
                let s = sync::Setup::open(&env, dir, shards, cfg, shipper)?;
                for k in 0..shards {
                    s.set_flushed(k, state.replay_from.get(&(k as u32)).map_or(0, |l| l.segment));
                }
                Some(s)
            }
            None => None,
        };

        // 3. Shards.
        let mut shard_list = Vec::with_capacity(shards);
        for k in 0..shards {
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
                    error: None,
                    stalled: None,
                    attempts: 0,
                    failed: 0,
                    retry: false,
                    stop: false,
                }),
                room: Condvar::new(),
                work: Condvar::new(),
            });
        }
        let inner = Arc::new(Inner {
            env: env.clone(),
            dir: dir.to_path_buf(),
            data_dir,
            opts,
            shards: shard_list,
            files: Mutex::new(files),
            handles,
            manifest: Manifest::new(mwal),
            next_file: AtomicU64::new(next_file),
            flushes: AtomicU64::new(0),
            removed: AtomicU64::new(0),
            swap_lock: Mutex::new(()),
            retention: (Mutex::new(false), Condvar::new()),
            log: (Mutex::new((false, false)), Condvar::new()),
            compaction: (Mutex::new((false, true)), Condvar::new()),
            compactions: AtomicU64::new(0),
            compaction_error: Mutex::new(None),
            lost,
            compact_lock: Mutex::new(CompactScratch::default()),
            sync: sync.as_ref().map(|s| Arc::clone(&s.state)),
            _lock: lock,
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
        let inner = Arc::clone(&db.inner);
        let t = std::thread::Builder::new()
            .name("talus-log".into())
            .spawn(move || inner.log_loop())
            .map_err(Error::from)?;
        threads.push(t);
        if db.inner.opts.compaction_target_bytes > 0 && db.inner.opts.background_compaction {
            let inner = Arc::clone(&db.inner);
            let t = std::thread::Builder::new()
                .name("talus-compact".into())
                .spawn(move || inner.compaction_loop())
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
        if let Some(setup) = sync {
            let inner = Arc::clone(&db.inner);
            let dir = dir.to_path_buf();
            let t = std::thread::Builder::new()
                .name("talus-sync".into())
                .spawn(move || sync::run(inner, dir, setup))
                .map_err(Error::from)?;
            threads.push(t);
        }
        db.threads = threads;
        set_reserve(&db.inner.env, &db.inner.dir);
        Ok(db)
    }
}

impl<E: Env> Talus<E> {
    /// Writes a batch with the configured [`Options::durability`]. Rows are
    /// visible to scans as soon as this returns.
    ///
    /// While the disk is full, writes that need space fail with an error for
    /// which [`Error::is_disk_full`] is true, and queries keep working. Once
    /// space is freed writes work again, within about a second. Rows of a
    /// write that is refused are not stored, except for writes under way at
    /// the moment the disk fills up: those return the error, but their rows
    /// stay in memory and are kept once there is space.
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
        if shard.wal.is_stalled() {
            // The disk was full: take nothing in until the log can write
            // what it already holds.
            shard.wal.flush(false)?;
        }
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
        if shard.wal.wants_settle() {
            lock(&inner.log.0).1 = true;
            inner.log.1.notify_one();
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
            // If the disk was full, space may have been freed since: only an
            // attempt that starts from here on says it still is.
            let from = g.attempts;
            if !g.pending.is_empty() {
                g.retry = true;
                shard.work.notify_all();
                g = Self::drained(shard, g, from)?;
            }
            Inner::<E>::check(&g)?;
            if !g.active.is_empty() {
                g = inner.rotate(shard, g)?;
            }
            drop(Self::drained(shard, g, from)?);
        }
        Ok(())
    }

    /// Waits until the shard has nothing left to flush, or an attempt after
    /// number `from` found the disk full.
    fn drained<'a>(
        shard: &'a Shard<E>,
        mut g: MutexGuard<'a, ShardState>,
        from: u64,
    ) -> Result<MutexGuard<'a, ShardState>> {
        loop {
            Inner::<E>::check(&g)?;
            if g.pending.is_empty() {
                return Ok(g);
            }
            if let Some(e) = g.stalled.filter(|_| g.failed > from) {
                return Err(e);
            }
            g = shard.room.wait(g).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        let mut st = Stats {
            flushes: self.inner.flushes.load(Ordering::Relaxed),
            removed_files: self.inner.removed.load(Ordering::Relaxed),
            compactions: self.inner.compactions.load(Ordering::Relaxed),
            ..Stats::default()
        };
        {
            let files = lock(&self.inner.files);
            st.files = files.len() as u64;
            st.file_rows = files.iter().map(|f| f.meta.rows).sum::<u64>();
            st.file_bytes = files.iter().map(|f| f.bytes).sum::<u64>();
        }
        for shard in &self.inner.shards {
            let g = lock(&shard.state);
            st.memory_rows += g.active.len() as u64 + g.pending.iter().map(|a| a.len() as u64).sum::<u64>();
        }
        st
    }

    /// Problems found since open: damaged files, and a failing background
    /// compaction. Empty when all is well.
    pub fn health(&self) -> Health {
        let mut damaged = self.inner.lost.clone();
        for f in lock(&self.inner.files).iter() {
            if let Some((error, blocks, rows)) = f.damage() {
                let path = self.inner.data_dir.join(datafile::file_name(f.no));
                damaged.push(DamagedFile { path, error, blocks, rows: Some(rows) });
            }
        }
        Health { damaged, compaction_error: *lock(&self.inner.compaction_error) }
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

    /// Runs compaction until there is nothing left to merge (at most one
    /// pass per file live at the start), and returns how many compactions
    /// ran. The background thread does this on its own
    /// after flushes.
    pub fn compact(&self) -> Result<u64> {
        // Bounded: under nonstop ingest new files keep arriving, and this
        // call should finish rather than chase them.
        let limit = lock(&self.inner.files).len() as u64;
        let mut n = 0;
        while n < limit && self.inner.compact_once()? {
            n += 1;
        }
        Ok(n)
    }

    /// The options the database was opened with.
    pub fn options(&self) -> &Options {
        &self.inner.opts
    }

    /// What hub sync has done, or `None` if sync is off.
    pub fn sync_stats(&self) -> Option<SyncStats> {
        self.inner.sync.as_ref().map(|s| s.stats())
    }

    fn shutdown(&mut self) {
        if let Some(s) = &self.inner.sync {
            s.request_stop();
        }
        *lock(&self.inner.retention.0) = true;
        self.inner.retention.1.notify_all();
        lock(&self.inner.log.0).0 = true;
        self.inner.log.1.notify_all();
        lock(&self.inner.compaction.0).0 = true;
        self.inner.compaction.1.notify_all();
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
    pub no: u64,
    pub min_ts: u64,
    pub max_ts: u64,
    pub bytes: u64,
}

impl<E: Env> Inner<E> {
    fn wake_compaction(&self) {
        if self.opts.compaction_target_bytes > 0 {
            lock(&self.compaction.0).1 = true;
            self.compaction.1.notify_one();
        }
    }

    /// Syncs log segments as they fill up, so that writers do not have to
    /// wait for it.
    fn log_loop(&self) {
        let (m, cv) = &self.log;
        loop {
            {
                let mut g = lock(m);
                while !g.0 && !g.1 {
                    g = cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                }
                if g.0 {
                    return;
                }
                g.1 = false;
            }
            for shard in &self.shards {
                // An error stops the log, and the next write reports it; on
                // a full disk the next write that needs this does it.
                let _ = shard.wal.settle();
            }
        }
    }

    fn compaction_loop(&self) {
        let (m, cv) = &self.compaction;
        loop {
            {
                let mut g = lock(m);
                while !g.0 && !g.1 {
                    g = cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                }
                if g.0 {
                    return;
                }
                g.1 = false;
            }
            loop {
                if lock(m).0 {
                    return;
                }
                let res = self.compact_once();
                *lock(&self.compaction_error) = res.err();
                match res {
                    Ok(true) => {}
                    // Nothing to do, or an error: the inputs stay as they
                    // are; the next flush wakes us to try again.
                    Ok(false) | Err(_) => break,
                }
            }
        }
    }

    /// Merges one run of small files, if the policy finds one. Returns
    /// whether it did. Files that turn out to be damaged are left alone.
    fn compact_once(&self) -> Result<bool> {
        loop {
            let mut inputs = Vec::new();
            match self.compact_step(&mut inputs) {
                // Ends: each time round, fewer files are intact.
                Err(_) if inputs.iter().any(|f| !f.intact()) => {}
                r => return r,
            }
        }
    }

    fn compact_step(&self, inputs: &mut Vec<Arc<DataFile<E>>>) -> Result<bool> {
        let target = self.opts.compaction_target_bytes;
        if target == 0 {
            return Ok(false);
        }
        let mut scratch = lock(&self.compact_lock);
        // Data whose newest row is older than `templates_after` belongs to the
        // cold tier and is stored as log templates.
        let now = self.env.now_nanos();
        let cold = |f: &DataFile<E>| match self.opts.templates_after {
            None => false,
            Some(age) if age.is_zero() => true,
            Some(age) => {
                f.meta.max_ts < now.saturating_sub(u64::try_from(age.as_nanos()).unwrap_or(u64::MAX))
            }
        };
        *inputs = {
            let files = lock(&self.files);
            let infos: Vec<FileInfo> = files
                .iter()
                .filter(|f| f.intact())
                .map(|f| FileInfo { no: f.no, min_ts: f.meta.min_ts, max_ts: f.meta.max_ts, bytes: f.bytes })
                .collect();
            let chosen = compact::pick(&infos, target, self.opts.compaction_max_small_files);
            let mut inputs: Vec<Arc<DataFile<E>>> =
                chosen.iter().filter_map(|no| files.iter().find(|f| f.no == *no).cloned()).collect();
            if inputs.len() < 2 {
                // Nothing to merge: rewrite the oldest file that has aged into
                // the cold tier but was written plain. Each file is rewritten
                // this way at most once (the output is marked cold).
                inputs = files
                    .iter()
                    .filter(|f| !f.meta.cold && cold(f) && f.intact())
                    .min_by_key(|f| (f.meta.min_ts, f.no))
                    .cloned()
                    .into_iter()
                    .collect();
            }
            inputs
        };
        if inputs.is_empty() {
            return Ok(false);
        }
        let templates = inputs.iter().all(|f| cold(f));
        let mut nos: Vec<u64> = inputs.iter().map(|f| f.no).collect();
        nos.sort_unstable();
        let no = self.next_file.fetch_add(1, Ordering::Relaxed);
        let path = self.data_dir.join(datafile::file_name(no));
        let tmp = path.with_extension("tmp");
        let written = (|| -> Result<()> {
            let f = self.env.open(&tmp, OpenMode::CreateNew)?;
            let mut buf = core::mem::take(&mut scratch.write_buf);
            let o = WriteOpts {
                codec: if templates { self.opts.template_codec } else { self.opts.compaction_codec },
                block_rows: self.opts.block_rows,
                tokens: self.opts.token_sets,
                words: self.opts.word_index,
                id_fields: self.opts.id_fields,
                series: self.opts.series_fields,
            };
            let res = compact::merge(inputs, EnvWriter::new(&f, &mut buf), o, templates, no, &mut scratch);
            scratch.write_buf = buf;
            res?;
            f.sync_data()?;
            drop(f);
            self.env.rename(&tmp, &path)?;
            self.env.sync_dir(&self.data_dir)?;
            Ok(())
        })();
        if let Err(e) = written {
            let _ = self.env.remove(&tmp);
            return Err(e);
        }
        let out = DataFile::open(&self.handles, &path, no).inspect_err(|_| {
            let _ = self.env.remove(&path);
        })?;
        let rows: u64 = inputs.iter().map(|f| f.meta.rows).sum();
        if out.meta.rows != rows {
            let _ = self.env.remove(&path);
            return Err(Error::Corrupt("compaction lost rows"));
        }
        inputs.clear();
        let swapped = {
            let _g = lock(&self.swap_lock);
            match self.replace_files(&nos, out) {
                Err(e) if e.is_disk_full() => {
                    // Not logged: the output is not live, and takes space.
                    let _ = self.env.remove(&path);
                    return Err(e);
                }
                r => r?,
            }
        };
        if swapped {
            self.compactions.fetch_add(1, Ordering::Relaxed);
        } else {
            // Retention deleted an input meanwhile; the output is not live.
            let _ = self.env.remove(&path);
            let _ = self.env.sync_dir(&self.data_dir);
        }
        Ok(swapped)
    }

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
        let _guard = lock(&self.swap_lock);
        let infos: Vec<FileInfo> = lock(&self.files)
            .iter()
            .map(|f| FileInfo { no: f.no, min_ts: f.meta.min_ts, max_ts: f.meta.max_ts, bytes: f.bytes })
            .collect();
        let mut chosen = pick(&infos);
        chosen.sort_unstable();
        chosen.dedup();
        if chosen.is_empty() {
            return Ok(DropStats::default());
        }
        let records: Vec<Record> = chosen.iter().map(|&no| Record::RemoveFile { no }).collect();
        let mut logged = self.manifest.append(&records);
        if logged.is_err_and(|e| e.is_disk_full()) {
            // Deleting is how space comes back: spend the reserve on it.
            free_reserve(&self.env, &self.dir);
            logged = self.manifest.append(&records);
            if logged.is_err_and(|e| e.is_disk_full()) {
                // Not logged, so nothing may be deleted.
                logged?;
            }
        }
        // Hide the files even if logging failed: a failed (unsynced) record
        // may still be durable, so the drop may or may not survive a crash,
        // but readers never see a file that might already be deleted.
        let (st, unused) = self.retire(&chosen, None);
        logged?;
        self.unlink(&unused)?;
        set_reserve(&self.env, &self.dir);
        self.removed.fetch_add(st.files, Ordering::Relaxed);
        Ok(st)
    }

    /// Replaces files `inputs` (sorted) with `output`, which holds the same
    /// rows. Returns false, changing nothing, if an input is no longer live
    /// (retention deleted it meanwhile). Caller holds `swap_lock`.
    pub(crate) fn replace_files(&self, inputs: &[u64], output: DataFile<E>) -> Result<bool> {
        {
            let files = lock(&self.files);
            let live = inputs.iter().filter(|no| files.iter().any(|f| f.no == **no)).count();
            if live != inputs.len() {
                return Ok(false);
            }
        }
        let mut records = Vec::with_capacity(inputs.len() + 1);
        records.push(Record::AddFile { no: output.no, shard: 0, replay_from: Lsn::default() });
        records.extend(inputs.iter().map(|&no| Record::RemoveFile { no }));
        // One log record: after a crash either the output or the inputs are
        // live, never both. If logging fails nothing changes for readers:
        // both sides hold the same rows, and the next open sorts it out.
        self.manifest.append(&records)?;
        let (_, unused) = self.retire(inputs, Some(output));
        self.unlink(&unused)?;
        Ok(true)
    }

    /// Removes `nos` (sorted) from the readers' view, adding `add` in the
    /// same step. Returns the files to delete from disk now: all, except
    /// any still being read that cannot be kept open. Those are no longer in
    /// the manifest, so the next open deletes them.
    fn retire(&self, nos: &[u64], add: Option<DataFile<E>>) -> (DropStats, Vec<u64>) {
        let mut unused = Vec::with_capacity(nos.len());
        let mut st = DropStats::default();
        let mut files = lock(&self.files);
        files.retain(|f| {
            let gone = nos.binary_search(&f.no).is_ok();
            if gone {
                st.files += 1;
                st.rows += f.meta.rows;
                st.bytes += f.bytes;
                // New scans need `files`, so this one's count can only fall.
                if Arc::strong_count(f) == 1 || f.pin().is_ok() {
                    unused.push(f.no);
                }
            }
            !gone
        });
        if let Some(f) = add {
            files.push(Arc::new(f));
        }
        (st, unused)
    }

    fn unlink(&self, nos: &[u64]) -> Result<()> {
        for &no in nos {
            match self.env.remove(&self.data_dir.join(datafile::file_name(no))) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.env.sync_dir(&self.data_dir)?;
        Ok(())
    }

    fn check(g: &ShardState) -> Result<()> {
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
        mut g: MutexGuard<'a, ShardState>,
    ) -> Result<MutexGuard<'a, ShardState>> {
        while g.pending.len() >= self.opts.max_pending_flushes {
            Self::check(&g)?;
            if let Some(e) = g.stalled {
                return Err(e);
            }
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
        let mut pause = RETRY_MIN;
        loop {
            let next = {
                let mut g = lock(&shard.state);
                loop {
                    if g.error.is_none()
                        && let Some(a) = g.pending.front()
                    {
                        let a = Arc::clone(a);
                        g.attempts += 1;
                        break Some(a);
                    }
                    if g.stop {
                        break None;
                    }
                    g = shard.work.wait(g).unwrap_or_else(PoisonError::into_inner);
                }
            };
            let Some(arena) = next else { return };
            match self.flush_front(shard, arena, &mut scratch) {
                Ok(()) => pause = RETRY_MIN,
                Err(e) if e.is_disk_full() => {
                    // Old data may be due for deletion; that frees space.
                    let _ = self.apply_retention();
                    let g = lock(&shard.state);
                    let (mut g, _) = shard
                        .work
                        .wait_timeout_while(g, pause, |g| !g.stop && !g.retry)
                        .unwrap_or_else(PoisonError::into_inner);
                    if g.stop {
                        // The rows are in the log; the next open has them.
                        return;
                    }
                    g.retry = false;
                    pause = (pause * 2).min(RETRY_MAX);
                }
                // Error recorded in the shard; wait for stop.
                Err(_) => {}
            }
        }
    }

    /// Writes `arena` (the front of the shard's queue) to a data file, makes
    /// the file live and recycles the buffer. If the disk is full the buffer
    /// stays where it is, to be tried again; after any other error the shard
    /// stops accepting writes. Either way the rows are still in the log.
    fn flush_front(&self, shard: &Shard<E>, arena: Arc<Arena>, scratch: &mut FlushScratch) -> Result<()> {
        let res = self.write_file(shard, &arena, scratch);
        let ptr = Arc::as_ptr(&arena);
        // Drop our handle so the queue's is the last one and can be reused.
        drop(arena);
        // Lock order: files, then the shard. Readers see the rows either in
        // the buffer or in the file, never both or neither.
        let mut files = lock(&self.files);
        let mut g = lock(&shard.state);
        match res {
            Ok(file) => {
                if let Some(f) = file {
                    files.push(Arc::new(f));
                }
                g.stalled = None;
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
                drop(g);
                drop(files);
                self.wake_compaction();
                Ok(())
            }
            Err(e) => {
                if e.is_disk_full() {
                    g.stalled = Some(e);
                    g.failed = g.attempts;
                } else {
                    g.error = Some(e);
                }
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
        let o = WriteOpts {
            codec: self.opts.codec,
            block_rows: self.opts.block_rows,
            tokens: self.opts.token_sets && self.opts.token_sets_on_flush,
            // Costs more than it saves on files this small and short-lived.
            words: false,
            id_fields: self.opts.id_fields,
            series: None,
        };
        datafile::encode(arena, o, no, scratch)?;
        let path = self.data_dir.join(datafile::file_name(no));
        let tmp = path.with_extension("tmp");
        let replay_from = arena.end();
        let written = (|| -> Result<DataFile<E>> {
            let f = self.env.open(&tmp, OpenMode::CreateNew)?;
            f.write_all_at(&scratch.file, 0)?;
            f.sync_data()?;
            drop(f);
            self.env.rename(&tmp, &path)?;
            self.env.sync_dir(&self.data_dir)?;
            // Opened before it is logged: from then on nothing may fail, or
            // a second attempt would store the rows twice.
            let file = DataFile::open(&self.handles, &path, no)?;
            self.manifest.append(&[Record::AddFile { no, shard: shard.id, replay_from }])?;
            Ok(file)
        })();
        let file = match written {
            Ok(file) => file,
            Err(e) => {
                if e.is_disk_full() {
                    // Not logged: free what the attempt took.
                    let _ = self.env.remove(&tmp);
                    let _ = self.env.remove(&path);
                }
                return Err(e);
            }
        };
        self.flushes.fetch_add(1, Ordering::Relaxed);
        // Log segments wholly before the flushed rows are no longer needed. A
        // failure here only leaves extra segments behind, which the next
        // successful release (or open) removes.
        // With hub sync on, segments the hub has not acknowledged stay too.
        let release = match &self.sync {
            Some(s) => s.release_limit(shard.id as usize, replay_from.segment),
            None => replay_from.segment,
        };
        let _ = shard.wal.release_before(release);
        Ok(Some(file))
    }
}
