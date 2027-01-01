#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! `Reader`: querying a database while another program writes it.

use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use talus::{
    Aggregate, Durability, Env, Error, Faults, Options, Query, ReadOptions, Reader, RealEnv, SimEnv, Talus,
    WalOptions, WriteBatch, parse_query,
};
use talus_env::OpenMode;
use talus_testkit::Rng;

/// Small buffers and log segments, so everything moves all the time.
fn opts(shards: usize) -> Options {
    Options {
        shards,
        buffer_rows: 300,
        buffer_bytes: 64 << 10,
        block_rows: 64,
        wal: WalOptions { segment_size: 16 << 10, recycle: 1, buffer_capacity: 4 << 10 },
        compaction_target_bytes: 60 << 10,
        compaction_max_small_files: 3,
        ..Options::default()
    }
}

/// An environment in which nothing may be changed.
#[derive(Clone)]
struct ReadOnly<E>(E);

impl<E: Env> Env for ReadOnly<E> {
    type File = E::File;
    type Lock = E::Lock;

    fn lock(&self, path: &Path) -> io::Result<E::Lock> {
        panic!("locked {path:?}")
    }
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<E::File> {
        assert!(matches!(mode, OpenMode::Read), "opened {path:?} for writing");
        self.0.open(path, mode)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        panic!("removed {path:?}")
    }
    fn rename(&self, from: &Path, _: &Path) -> io::Result<()> {
        panic!("renamed {from:?}")
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        panic!("created {path:?}")
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        panic!("synced {dir:?}")
    }
    fn list(&self, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
        self.0.list(dir, out)
    }
    fn exists(&self, path: &Path) -> bool {
        self.0.exists(path)
    }
    fn now_nanos(&self) -> u64 {
        self.0.now_nanos()
    }
}

fn open<E: Env + Clone>(env: &E, dir: &Path) -> talus::Result<Reader<ReadOnly<E>>> {
    Reader::open_with(ReadOnly(env.clone()), dir, ReadOptions::default())
}

/// The ids (timestamps) the reader sees, each checked to be there once and
/// in order, by a scan and by an aggregation.
fn ids<E: Env>(r: &Reader<E>) -> BTreeSet<u64> {
    try_ids(r).unwrap()
}

fn try_ids<E: Env>(r: &Reader<E>) -> talus::Result<BTreeSet<u64>> {
    let mut seen = BTreeSet::new();
    let st = r.scan(&Query::all(), &mut r.scanner(), |row| {
        assert_eq!(row.body, format!("id={}", row.ts).as_bytes());
        assert!(seen.last().is_none_or(|&l| l < row.ts), "row {} twice or out of order", row.ts);
        seen.insert(row.ts)
    })?;
    assert_eq!(st.damaged_blocks, 0);
    let mut a = r.aggregator();
    r.aggregate(&Aggregate::count(Query::all()), &mut a)?;
    assert_eq!(a.buckets().map(|b| b.count).sum::<u64>(), seen.len() as u64);
    let s = r.stats();
    assert_eq!(s.file_rows + s.memory_rows, seen.len() as u64);
    assert_eq!(r.health().damaged, []);
    Ok(seen)
}

fn push(b: &mut WriteBatch, id: u64) {
    b.push(id, format!("s{}", id % 5).as_bytes(), 1, format!("id={id}").as_bytes()).unwrap();
}

#[test]
fn sees_new_rows_after_a_refresh_and_writes_nothing() {
    let env = SimEnv::new(1);
    let dir = Path::new("/db");
    let db = Talus::open_with(env.clone(), dir, opts(1)).unwrap();
    let r = open(&env, dir).unwrap();
    assert!(ids(&r).is_empty());
    assert!(!r.refresh().unwrap());

    let mut b = WriteBatch::new();
    push(&mut b, 1);
    push(&mut b, 2);
    db.write(&b).unwrap();
    assert!(ids(&r).is_empty(), "a view does not change by itself");
    assert!(r.refresh().unwrap());
    assert_eq!(ids(&r), [1, 2].into());
    assert!(!r.refresh().unwrap());

    db.flush().unwrap();
    assert_eq!((r.stats().files, r.stats().memory_rows), (0, 2));
    assert!(r.refresh().unwrap());
    assert_eq!((r.stats().files, r.stats().memory_rows), (1, 0));
    assert_eq!(ids(&r), [1, 2].into());

    // Typed queries work the same.
    let q = parse_query("source=s2").unwrap();
    assert_eq!(r.scan_text(&q, &mut r.scanner(), |_| true).unwrap().rows, 1);
    let q = parse_query("source=s2 | count").unwrap();
    let mut a = r.aggregator();
    r.aggregate_text(&q, &mut a).unwrap();
    assert_eq!(a.buckets().map(|b| b.count).sum::<u64>(), 1);
    drop(db);
    assert_eq!(ids(&open(&env, dir).unwrap()), [1, 2].into());
}

#[test]
fn a_missing_database_is_an_error_and_is_not_created() {
    let env = SimEnv::new(1);
    let missing = Some(Error::Io(ErrorKind::NotFound));
    assert_eq!(open(&env, Path::new("/none")).err(), missing);
    env.create_dir_all(Path::new("/empty")).unwrap();
    assert_eq!(open(&env, Path::new("/empty")).err(), missing);

    let dir = std::env::temp_dir().join(format!("talus-reader-none-{}", std::process::id()));
    assert_eq!(Reader::open(&dir).err(), missing);
    assert!(!dir.exists());
    let bad = ReadOptions { max_open_files: 0, ..ReadOptions::default() };
    assert!(matches!(Reader::open_with(env, Path::new("/x"), bad), Err(Error::InvalidOptions(_))));
}

/// `n` seeds, from `TALUS_SEED` on.
fn seeds(n: u64) -> std::ops::Range<u64> {
    let first = std::env::var("TALUS_SEED").map_or(0, |s| s.parse().unwrap());
    first..first + n
}

/// Random steps of a writer (writes, flushes, merges, deletions, restarts)
/// with readers opening and refreshing in between: a refresh always shows
/// exactly what has been written, and until then nothing changes.
#[test]
fn follows_everything_a_writer_does() {
    for seed in seeds(12) {
        let env = SimEnv::new(seed);
        let dir = Path::new("/db");
        let mut rng = Rng::new(seed);
        let o = Options {
            background_compaction: seed % 2 == 0,
            durability: if seed % 3 == 0 { Durability::Synced } else { Durability::Written },
            ..opts(1 + seed as usize % 3)
        };
        let mut db = Some(Talus::open_with(env.clone(), dir, o).unwrap());
        let mut all = BTreeSet::new();
        let mut next = 1;
        let mut readers: Vec<(Reader<_>, BTreeSet<u64>)> = Vec::new();
        for _ in 0..150 {
            let w = db.as_ref().unwrap();
            match rng.below(20) {
                0..=9 => {
                    let mut b = WriteBatch::new();
                    for _ in 0..=rng.below(120) {
                        push(&mut b, next);
                        all.insert(next);
                        next += 1;
                    }
                    w.write(&b).unwrap();
                }
                10 => w.flush().unwrap(),
                11 => drop(w.compact().unwrap()),
                12 => {
                    w.flush().unwrap();
                    let before = next.saturating_sub(rng.below(1500));
                    w.drop_before(before).unwrap();
                    // Which files that covered depends on what was merged.
                    let mut left = BTreeSet::new();
                    w.scan(&Query::all(), &mut w.scanner(), |r| left.insert(r.ts)).unwrap();
                    assert!(all.iter().all(|id| left.contains(id) || *id < before));
                    all = left;
                }
                13 => {
                    // Restart, with or without a clean end.
                    let w = db.take().unwrap();
                    if rng.below(2) == 0 {
                        w.close().unwrap();
                    } else {
                        drop(w);
                    }
                    if rng.below(2) == 0 {
                        assert_eq!(ids(&open(&env, dir).unwrap()), all, "seed {seed}: nobody writes");
                    }
                    db = Some(Talus::open_with(env.clone(), dir, o).unwrap());
                }
                14 if readers.len() < 4 => {
                    let r = open(&env, dir).unwrap();
                    assert_eq!(ids(&r), all, "seed {seed}: open");
                    readers.push((r, all.clone()));
                }
                15 if !readers.is_empty() => {
                    readers.swap_remove(rng.below(readers.len() as u64) as usize);
                }
                _ if !readers.is_empty() => {
                    let n = readers.len() as u64;
                    let (r, saw) = &mut readers[rng.below(n) as usize];
                    assert_eq!(ids(r), *saw, "seed {seed}: before a refresh");
                    let new = r.refresh().unwrap();
                    assert!(new || all == *saw);
                    assert_eq!(ids(r), all, "seed {seed}: after a refresh");
                    saw.clone_from(&all);
                }
                _ => {}
            }
        }
    }
}

/// Runs something between any two file operations of a reader.
#[derive(Clone)]
struct Between {
    env: SimEnv,
    /// Operations left until `then` runs.
    left: Arc<AtomicU64>,
    then: Arc<Mutex<Option<Then>>>,
}

/// Returns the number of operations until it runs again.
type Then = Box<dyn FnMut() -> u64 + Send>;

impl Between {
    fn step(&self) {
        if self.left.fetch_sub(1, Ordering::SeqCst) == 0 {
            let then = self.then.lock().unwrap().take();
            if let Some(mut then) = then {
                let more = then();
                *self.then.lock().unwrap() = Some(then);
                self.left.store(more, Ordering::SeqCst);
            }
        }
    }
}

struct BetweenFile {
    file: <SimEnv as Env>::File,
    env: Between,
}

impl talus_env::File for BetweenFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.env.step();
        self.file.read_at(buf, offset)
    }
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.env.step();
        self.file.read_exact_at(buf, offset)
    }
    fn write_all_at(&self, _: &[u8], _: u64) -> io::Result<()> {
        panic!("written")
    }
    fn sync_data(&self) -> io::Result<()> {
        panic!("synced")
    }
    fn len(&self) -> io::Result<u64> {
        self.env.step();
        self.file.len()
    }
    fn set_len(&self, _: u64) -> io::Result<()> {
        panic!("resized")
    }
}

impl Env for Between {
    type File = BetweenFile;
    type Lock = ();

    fn lock(&self, path: &Path) -> io::Result<()> {
        panic!("locked {path:?}")
    }
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<BetweenFile> {
        self.step();
        Ok(BetweenFile { file: self.env.open(path, mode)?, env: self.clone() })
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        panic!("removed {path:?}")
    }
    fn rename(&self, from: &Path, _: &Path) -> io::Result<()> {
        panic!("renamed {from:?}")
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        panic!("created {path:?}")
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        panic!("synced {dir:?}")
    }
    fn list(&self, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
        self.step();
        self.env.list(dir, out)
    }
    fn exists(&self, path: &Path) -> bool {
        self.step();
        self.env.exists(path)
    }
    fn now_nanos(&self) -> u64 {
        self.env.now_nanos()
    }
}

/// The writer does a great deal between two file operations of a reader, for
/// every pair of operations of an open and of a refresh: it moves rows to
/// files, releases and reuses the log, merges, deletes, and restarts. The
/// last act is a random one, again and again.
#[test]
fn the_writer_acts_at_every_moment_of_a_refresh() {
    let dir = Path::new("/db");
    let o = Options { background_compaction: false, ..opts(1) };
    // Nothing is damaged, so nothing may be taken for damage.
    let strict = ReadOptions { skip_damaged: false, ..ReadOptions::default() };
    for act in 0..6 {
        for opening in [true, false] {
            // Everywhere would take a debug build a while.
            let step = if cfg!(debug_assertions) && !(act == 2 && opening) { 5 } else { 1 };
            let mut moments = 0;
            for at in (act % step..).step_by(step as usize) {
                let sim = SimEnv::new(at + seeds(1).start);
                let env = Between {
                    env: sim.clone(),
                    left: Arc::new(AtomicU64::new(u64::MAX)),
                    then: Arc::default(),
                };
                let next = Arc::new(AtomicU64::new(1));
                let write = |db: &Talus<SimEnv>, next: &AtomicU64, rows: u64| {
                    for _ in 0..rows.div_ceil(40) {
                        let mut b = WriteBatch::new();
                        for _ in 0..40 {
                            push(&mut b, next.fetch_add(1, Ordering::SeqCst));
                        }
                        db.write(&b).unwrap();
                    }
                };
                let db = Talus::open_with(sim.clone(), dir, o).unwrap();
                write(&db, &next, 700);
                let early = (!opening).then(|| Reader::open_with(env.clone(), dir, strict));
                write(&db, &next, 500);
                // What only a slow reader still needs.
                if act % 2 == 1 {
                    db.flush().unwrap();
                    write(&db, &next, 100);
                }
                let before = next.load(Ordering::SeqCst);
                let acted = Arc::new(AtomicBool::new(false));

                let (n, did, again) = (Arc::clone(&next), Arc::clone(&acted), sim.clone());
                let mut rng = Rng::new(at + seeds(1).start);
                let mut db = Some(db);
                *env.then.lock().unwrap() = Some(Box::new(move || {
                    did.store(true, Ordering::SeqCst);
                    let mut w = db.take().unwrap();
                    match if act == 5 { rng.below(5) } else { act } {
                        0 => write(&w, &n, 80),
                        1 => w.flush().unwrap(),
                        2 => {
                            // The log goes round more than once.
                            write(&w, &n, 2500);
                            w.flush().unwrap();
                            write(&w, &n, 60);
                        }
                        3 => {
                            w.flush().unwrap();
                            w.compact().unwrap();
                            write(&w, &n, 400);
                        }
                        _ => {
                            for _ in 0..2 {
                                write(&w, &n, 200);
                                drop(w);
                                w = Talus::open_with(again.clone(), dir, o).unwrap();
                                write(&w, &n, 50);
                                w.flush().unwrap();
                                w.compact().unwrap();
                            }
                        }
                    }
                    db = Some(w);
                    if act == 5 { rng.below(40) } else { u64::MAX }
                }));
                env.left.store(at, Ordering::SeqCst);
                let r = match early {
                    Some(r) => {
                        let r = r.unwrap();
                        r.refresh().unwrap();
                        r
                    }
                    None => Reader::open_with(env.clone(), dir, strict).unwrap(),
                };
                env.left.store(u64::MAX, Ordering::SeqCst);

                let at = format!("seed {}, act {act}, opening {opening}, moment {at}", seeds(1).start);
                let got = ids(&r);
                let last = got.last().copied().unwrap_or(0);
                assert_eq!(got.len() as u64, last, "{at}: a hole");
                assert!(last + 1 >= before, "{at}: {last} of {before}");
                r.refresh().unwrap();
                assert_eq!(ids(&r).len() as u64 + 1, next.load(Ordering::SeqCst), "{at}: afterwards");
                if !acted.load(Ordering::SeqCst) {
                    break;
                }
                moments += 1;
            }
            assert!(moments * step > 10, "{moments}");
        }
    }
}

/// After a power loss a reader shows the rows a writer recovers, no matter
/// which of the two opens the database first.
#[test]
fn shows_what_a_crash_left() {
    for seed in seeds(40) {
        let env = SimEnv::new(seed);
        let dir = Path::new("/db");
        let mut rng = Rng::new(seed);
        let o = opts(1 + seed as usize % 3);
        let mut next = 1;
        let mut synced = 0;
        for round in 0..4 {
            let base = next;
            let db = Talus::open_with(env.clone(), dir, o).unwrap();
            for _ in 0..rng.below(40) {
                let mut b = WriteBatch::new();
                for _ in 0..=rng.below(60) {
                    push(&mut b, next);
                    next += 1;
                }
                db.write(&b).unwrap();
                if rng.below(8) == 0 {
                    db.sync().unwrap();
                    synced = next - 1;
                }
            }
            let how = rng.below(3);
            if how < 2 {
                // Nothing the dying program does afterwards gets to the disk.
                let all = 1.0;
                env.set_faults(Faults {
                    read_error: all,
                    write_error: all,
                    sync_error: all,
                    ..Faults::default()
                });
            }
            match how {
                0 => env.crash(),
                1 => env.crash_keeping_names(),
                _ => synced = next - 1,
            }
            drop(db);
            env.set_faults(Faults::default());
            let r = open(&env, dir).unwrap();
            let first = ids(&r);
            assert!((base..=synced).all(|id| first.contains(&id)), "seed {seed}, round {round}");
            let db = Talus::open_with(env.clone(), dir, o).unwrap();
            let mut got = BTreeSet::new();
            db.scan(&Query::all(), &mut db.scanner(), |r| got.insert(r.ts)).unwrap();
            assert_eq!(first, got, "seed {seed}, round {round}");
            r.refresh().unwrap();
            assert_eq!(ids(&r), got, "seed {seed}, round {round}: after the writer opened it");
            // Lost rows are not written again.
            synced = 0;
            next = got.last().map_or(next, |l| next.max(l + 1));
            db.flush().unwrap();
            if !got.is_empty() {
                db.drop_before(u64::MAX).unwrap();
            }
        }
    }
}

/// A view keeps working after the writer deleted its files, as long as they
/// were open; if one was not, that is said, never half an answer given.
#[test]
fn files_deleted_after_a_refresh() {
    let env = SimEnv::new(9);
    let dir = Path::new("/db");
    let o = Options { background_compaction: false, compaction_max_small_files: 1, ..opts(1) };
    let db = Talus::open_with(env.clone(), dir, o).unwrap();
    let mut all = BTreeSet::new();
    for id in 1..=1000 {
        let mut b = WriteBatch::new();
        push(&mut b, id);
        db.write(&b).unwrap();
        all.insert(id);
        if id % 100 == 0 {
            db.flush().unwrap();
        }
    }
    let r = open(&env, dir).unwrap();
    let few =
        Reader::open_with(env.clone(), dir, ReadOptions { max_open_files: 2, ..ReadOptions::default() })
            .unwrap();
    assert!(r.stats().files >= 10);
    assert_eq!((ids(&r), ids(&few)), (all.clone(), all.clone()));
    assert!(db.compact().unwrap() > 0);
    assert_eq!(ids(&r), all, "all its files were open");
    assert_eq!(try_ids(&few).err(), Some(Error::Stale));
    assert!(few.refresh().unwrap());
    assert_eq!(ids(&few), all);

    db.drop_before(u64::MAX).unwrap();
    assert_eq!(ids(&r), all);
    r.refresh().unwrap();
    assert!(ids(&r).is_empty());
}

#[test]
fn damaged_and_missing_files_are_reported() {
    let env = SimEnv::new(3);
    let dir = Path::new("/db");
    let o = Options { background_compaction: false, ..opts(1) };
    let db = Talus::open_with(env.clone(), dir, o).unwrap();
    for id in 1..=3 {
        let mut b = WriteBatch::new();
        push(&mut b, id);
        db.write(&b).unwrap();
        db.flush().unwrap();
    }
    drop(db);
    let mut files = Vec::new();
    env.list(&dir.join("data"), &mut files).unwrap();
    files.sort();
    assert_eq!(files.len(), 3);
    env.remove(&files[0]).unwrap();
    env.open(&files[1], OpenMode::ReadWrite).unwrap().set_len_for_test(10);

    let strict = ReadOptions { skip_damaged: false, ..ReadOptions::default() };
    assert!(Reader::open_with(env.clone(), dir, strict).err().unwrap().is_damage());
    let r = open(&env, dir).unwrap();
    let mut left = Vec::new();
    r.scan(&Query::all(), &mut r.scanner(), |row| {
        left.push(row.ts);
        true
    })
    .unwrap();
    assert_eq!(left, [3]);
    let lost: Vec<PathBuf> = r.health().damaged.into_iter().map(|d| d.path).collect();
    assert_eq!(lost, files[..2]);
    assert!(!r.refresh().unwrap());
}

trait SetLen {
    fn set_len_for_test(&self, len: u64);
}

impl<F: talus_env::File> SetLen for F {
    fn set_len_for_test(&self, len: u64) {
        self.set_len(len).unwrap();
    }
}

/// Writers at full speed in one place, readers in another, on real files:
/// each refresh shows every row acknowledged before it, and of each writer
/// an unbroken run.
#[test]
fn readers_keep_up_with_writers_at_full_speed() {
    let dir = std::env::temp_dir().join(format!("talus-reader-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    const WRITERS: u64 = 3;
    const SPAN: u64 = 1 << 40;
    // Bounded, so that checking all of it stays quick.
    const ROWS: u64 = if cfg!(debug_assertions) { 15_000 } else { 150_000 };
    let db = Talus::open_with(RealEnv::new(), &dir, opts(2)).unwrap();
    let acked: Vec<AtomicU64> = (0..WRITERS).map(|_| AtomicU64::new(0)).collect();
    let stop = AtomicBool::new(false);
    let refreshes = AtomicU64::new(0);
    std::thread::scope(|s| {
        for w in 0..WRITERS {
            let (db, acked, stop) = (&db, &acked[w as usize], &stop);
            s.spawn(move || {
                let mut rng = Rng::new(w);
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) && n < ROWS {
                    let mut b = WriteBatch::new();
                    for _ in 0..=rng.below(100) {
                        n += 1;
                        push(&mut b, w * SPAN + n);
                    }
                    db.write(&b).unwrap();
                    acked.store(n, Ordering::SeqCst);
                }
            });
        }
        for _ in 0..2 {
            let (acked, refreshes, dir) = (&acked, &refreshes, &dir);
            s.spawn(move || {
                let r = open(&RealEnv::new(), dir).unwrap();
                let end = Instant::now() + Duration::from_secs(4);
                while Instant::now() < end {
                    let must: Vec<u64> = acked.iter().map(|a| a.load(Ordering::SeqCst)).collect();
                    r.refresh().unwrap();
                    let mut got = [0u64; WRITERS as usize];
                    let res = r.scan(&Query::all(), &mut r.scanner(), |row| {
                        let (w, n) = ((row.ts / SPAN) as usize, row.ts % SPAN);
                        assert_eq!(n, got[w] + 1, "writer {w}: a row is missing or there twice");
                        got[w] = n;
                        true
                    });
                    if res == Err(Error::Stale) {
                        // More files than may stay open, and one is gone.
                        continue;
                    }
                    res.unwrap();
                    for (g, m) in got.iter().zip(&must) {
                        assert!(g >= m, "acknowledged rows are missing: {got:?} {must:?}");
                    }
                    refreshes.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        std::thread::sleep(Duration::from_secs(4));
        stop.store(true, Ordering::Relaxed);
    });
    assert!(refreshes.into_inner() > 5);
    let r = Reader::open(&dir).unwrap();
    assert_eq!(ids(&r).len() as u64, acked.iter().map(|a| a.load(Ordering::SeqCst)).sum::<u64>());
    db.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The writing program of the next test: runs until it is killed.
#[test]
#[ignore = "run by another_program_writes_and_is_killed as a child process"]
fn writer_process() {
    let Ok(dir) = std::env::var("TALUS_READER_DIR") else { return };
    let mut id: u64 = std::env::var("TALUS_READER_START").unwrap().parse().unwrap();
    let db = Talus::open_with(RealEnv::new(), Path::new(&dir), opts(2)).unwrap();
    let mut rng = Rng::new(id);
    let say = |line: String| {
        let mut out = io::stdout().lock();
        writeln!(out, "{line}").unwrap();
        out.flush().unwrap();
    };
    // Ends the line the test harness has begun, or the first report is lost
    // in it.
    say(String::new());
    for round in 1..=u64::MAX {
        let mut b = WriteBatch::new();
        for _ in 0..=rng.below(80) {
            push(&mut b, id);
            id += 1;
        }
        db.write(&b).unwrap();
        say(format!("A {}", id - 1));
        if round.is_multiple_of(200) {
            let before = id.saturating_sub(20_000);
            say(format!("D {before}"));
            // Deletes only once the other side knows.
            io::stdin().read_line(&mut String::new()).unwrap();
            db.drop_before(before).unwrap();
        }
    }
}

/// Another process writes, merges and deletes, is killed at random moments
/// and started again, while readers here stay open all along.
#[test]
fn another_program_writes_and_is_killed() {
    const RUN: u64 = 1 << 32;
    let dir = std::env::temp_dir().join(format!("talus-reader-kill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    drop(Talus::open_with(RealEnv::new(), &dir, opts(2)).unwrap());
    // Per run of the program: first and last row acknowledged. And up to
    // where rows may have been deleted.
    type Said = (Vec<(u64, u64)>, u64);
    let said: Arc<Mutex<Said>> = Arc::default();
    let done = AtomicBool::new(false);
    let checks = AtomicU64::new(0);
    std::thread::scope(|s| {
        for k in 0..2u64 {
            let (dir, said, done, checks) = (&dir, &said, &done, &checks);
            s.spawn(move || {
                let mut r = open(&RealEnv::new(), dir).unwrap();
                while !done.load(Ordering::SeqCst) {
                    let (runs, _) = said.lock().unwrap().clone();
                    if k == 0 {
                        r.refresh().unwrap();
                    } else {
                        r = open(&RealEnv::new(), dir).unwrap();
                    }
                    let gone = said.lock().unwrap().1;
                    let got = match try_ids(&r) {
                        // More files than may stay open, and one is gone.
                        Err(Error::Stale) => continue,
                        res => res.unwrap(),
                    };
                    for &(a, b) in &runs {
                        let missing = (a..=b).find(|id| *id >= gone && !got.contains(id));
                        assert_eq!(missing, None, "acknowledged, of {a}..={b}");
                    }
                    // Nothing in the middle is missing, acknowledged or not.
                    let kept: Vec<u64> = got.into_iter().filter(|&id| id >= gone).collect();
                    for w in kept.windows(2) {
                        assert!(w[1] == w[0] + 1 || w[1] % RUN == 0, "a hole: {} {}", w[0], w[1]);
                    }
                    checks.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        let mut rng = Rng::new(11);
        for run in 1..=8u64 {
            let start = run * RUN;
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "writer_process", "--ignored", "--nocapture", "--test-threads", "1"])
                .env("TALUS_READER_DIR", &dir)
                .env("TALUS_READER_START", start.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let mut answer = child.stdin.take().unwrap();
            let heard = Arc::clone(&said);
            let (started, going) = std::sync::mpsc::channel();
            let ears = std::thread::spawn(move || {
                let mut first = true;
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let Some((k, v)) = line.split_once(' ') else { continue };
                    let Ok(v) = v.parse::<u64>() else { continue };
                    let mut g = heard.lock().unwrap();
                    match k {
                        "A" if first => {
                            g.0.push((start, v));
                            first = false;
                            let _ = started.send(());
                        }
                        "A" => g.0.last_mut().unwrap().1 = v,
                        "D" => {
                            g.1 = g.1.max(v);
                            // It may have been killed meanwhile.
                            let _ = answer.write_all(b"\n");
                        }
                        _ => {}
                    }
                }
            });
            // Two runs may be killed while they still open the database. The
            // others are first given the time they need to write something,
            // which is long on a machine with a slow disk.
            let wrote = run % 4 == 0 || going.recv_timeout(Duration::from_secs(60)).is_ok();
            std::thread::sleep(Duration::from_millis(200 + rng.below(500)));
            child.kill().unwrap();
            child.wait().unwrap();
            ears.join().unwrap();
            if !wrote {
                // The readers stop only when told to.
                done.store(true, Ordering::SeqCst);
                panic!("run {run} of the program wrote nothing");
            }
        }
        done.store(true, Ordering::SeqCst);
    });
    assert!(said.lock().unwrap().0.len() >= 6, "the program did not get going");
    assert!(checks.into_inner() > 5);
    std::fs::remove_dir_all(&dir).unwrap();
}
