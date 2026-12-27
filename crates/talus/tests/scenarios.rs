#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Whole situations from production, end to end: several services writing at
//! once while others read, restarts, full and failing disks, damaged files,
//! misuse. Every answer is compared with a plain list of what was written.
//! The first half must work; the second half must fail, safely.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use talus::{
    Aggregate, Durability, Env, Error, Faults, Key, Options, Query, RealEnv, SimEnv, Talus, WalOptions,
    WriteBatch, field, parse_query, severity_at_least, source_is, text,
};
use talus_env::{File, OpenMode};

const SERVICES: [&str; 5] = ["checkout", "payments", "search", "mail/worker-1", "gateway"];

/// One log line, derived from its number alone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Line {
    ts: u64,
    source: &'static str,
    severity: u8,
    body: String,
    status: i64,
    trace: String,
}

fn line(n: u64) -> Line {
    // A cheap scramble, so fields do not follow each other.
    let h = n.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 20;
    let status = [200, 200, 200, 201, 404, 500, 503][(h % 7) as usize];
    Line {
        // Mostly in order; one in 50 arrives an "hour" late.
        ts: 10_000_000 + n * 1000 + h % 5000 - if n.is_multiple_of(50) { 3_600_000 } else { 0 },
        source: SERVICES[(h / 7 % 5) as usize],
        severity: if status >= 500 { 5 } else { 3 },
        body: match status {
            500.. => format!("request {n} failed: upstream timeout after {} ms", h % 900),
            _ => format!("request {n} served in {} ms für Kunde №{}", h % 90, h % 1000),
        },
        status,
        // Four lines share a trace.
        trace: format!("trace-{:08x}", n / 4),
    }
}

fn push(b: &mut WriteBatch, l: &Line) {
    b.push(l.ts, l.source.as_bytes(), l.severity, l.body.as_bytes()).unwrap();
    b.field("status", l.status).unwrap();
    b.field("trace_id", &l.trace).unwrap();
}

fn write<E: Env>(
    db: &Talus<E>,
    b: &mut WriteBatch,
    ids: std::ops::Range<u64>,
    d: Durability,
) -> talus::Result<()> {
    b.clear();
    ids.for_each(|n| push(b, &line(n)));
    db.write_with(b, d)
}

/// Numbers of the lines `q` finds, each checked to be exactly what was
/// written, in the right order, and none twice.
fn find<E: Env>(db: &Talus<E>, q: &Query<'_>) -> Vec<u64> {
    let (mut out, mut seen, mut last) = (Vec::new(), BTreeSet::new(), None);
    let st = db
        .scan(q, &mut db.scanner(), |r| {
            let body = std::str::from_utf8(r.body).unwrap();
            let n: u64 = body.split(' ').nth(1).unwrap().parse().unwrap();
            let l = line(n);
            assert_eq!((r.ts, r.source, r.severity, body), (l.ts, l.source.as_bytes(), l.severity, &*l.body));
            assert_eq!(r.fields.get("status"), Some(l.status.into()));
            assert_eq!(r.fields.get("trace_id"), Some(l.trace.as_str().into()));
            assert!(seen.insert(n), "line {n} came back twice");
            let in_order = last.is_none_or(|t| if q.newest_first { r.ts <= t } else { r.ts >= t });
            assert!(in_order, "line {n} is out of order");
            last = Some(r.ts);
            out.push(n);
            true
        })
        .unwrap();
    assert_eq!(st.rows, out.len() as u64);
    // Nothing may be left out without a word.
    assert!(st.damaged_blocks == 0 || !db.health().damaged.is_empty(), "{st:?}");
    out
}

fn found<E: Env>(db: &Talus<E>, q: &Query<'_>) -> BTreeSet<u64> {
    find(db, q).into_iter().collect()
}

fn want(ids: impl IntoIterator<Item = u64>, f: impl Fn(&Line) -> bool) -> BTreeSet<u64> {
    ids.into_iter().filter(|&n| f(&line(n))).collect()
}

/// The questions an operator asks, against the same answers worked out by
/// hand from `ids`.
fn investigate<E: Env>(db: &Talus<E>, ids: &BTreeSet<u64>) {
    let all = || ids.iter().copied();
    assert_eq!(&found(db, &Query::all()), ids);

    // "What failed in payments in this window?"
    let (lo, hi) = (line(ids.len() as u64 / 4).ts, line(ids.len() as u64 / 2).ts);
    let f = severity_at_least(5) & source_is("payments") & text("timeout");
    let q = Query::range(lo, hi).filter(&f);
    let hit = |l: &Line| l.ts >= lo && l.ts < hi && l.severity >= 5 && l.source == "payments";
    assert_eq!(found(db, &q), want(all(), hit));
    // The same, typed.
    let typed = parse_query("level>=error source=payments timeout").unwrap();
    assert_eq!(
        found(db, &typed.query()),
        want(all(), |l| l.severity >= 5 && l.source == "payments"),
        "typed query"
    );

    // "Show me this one trace", and one that does not exist.
    let some = line(*ids.iter().nth(ids.len() / 3).unwrap()).trace;
    let f = field("trace_id").eq(some.as_str());
    assert_eq!(found(db, &Query::all().filter(&f)), want(all(), |l| l.trace == some));
    let f = field("trace_id").eq("trace-nope");
    assert!(found(db, &Query::all().filter(&f)).is_empty());

    // "The last 20 errors."
    let f = field("status").ge(500);
    let got = find(db, &Query::all().filter(&f).newest_first().limit(20));
    let mut times: Vec<u64> = all().map(line).filter(|l| l.status >= 500).map(|l| l.ts).collect();
    times.sort_unstable_by(|a, b| b.cmp(a));
    times.truncate(20);
    assert_eq!(got.iter().map(|&n| line(n).ts).collect::<Vec<_>>(), times);

    // The dashboard: lines per service, and errors per service.
    for only_errors in [false, true] {
        let mut by: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for l in all().map(line).filter(|l| !only_errors || l.status >= 500) {
            *by.entry(l.source.into()).or_default() += 1;
        }
        let q = if only_errors { Query::all().filter(&f) } else { Query::all() };
        let mut a = db.aggregator();
        db.aggregate(&Aggregate::count(q).by_source(), &mut a).unwrap();
        let got: BTreeMap<Vec<u8>, u64> = a
            .buckets()
            .map(|b| match b.key {
                Key::Source(s) => (s.to_vec(), b.count),
                _ => panic!("source key"),
            })
            .collect();
        assert_eq!(got, by, "errors only: {only_errors}");
    }
}

fn opts() -> Options {
    Options {
        shards: 2,
        buffer_rows: 700,
        buffer_bytes: 256 << 10,
        block_rows: 128,
        wal: WalOptions { segment_size: 256 << 10, recycle: 1, buffer_capacity: 16 << 10 },
        compaction_target_bytes: 400 << 10,
        compaction_max_small_files: 4,
        max_open_files: 4,
        ..Options::default()
    }
}

/// A folder on the real disk, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("talus-scenario-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Self(d)
    }

    fn open(&self) -> talus::Result<Talus> {
        Talus::open_with(RealEnv, &self.0, opts())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data_files(env: &impl Env, dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    env.list(&dir.join("data"), &mut v).unwrap();
    v.sort();
    v
}

// ---------------------------------------------------------------- must work

/// Four services write, two dashboards and a log tail read all the while,
/// files are flushed and compacted underneath, with only 4 data files open.
#[test]
fn busy_day() {
    const PER_WRITER: u64 = 6000;
    let dir = Dir::new("busy");
    let db = dir.open().unwrap();
    let done = AtomicBool::new(false);
    // Lines each writer has had acknowledged.
    let acked: [AtomicU64; 4] = Default::default();
    std::thread::scope(|s| {
        let writers: Vec<_> = (0..4u64)
            .map(|w| {
                let (db, acked) = (&db, &acked[w as usize]);
                s.spawn(move || {
                    let mut b = WriteBatch::new();
                    for at in (0..PER_WRITER).step_by(40) {
                        let from = w * PER_WRITER + at;
                        write(db, &mut b, from..from + 40, Durability::Written).unwrap();
                        acked.store(at + 40, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for _ in 0..2 {
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    // Whatever was acknowledged before must be in the answer.
                    let before: u64 = acked.iter().map(|a| a.load(Ordering::SeqCst)).sum();
                    let mut a = db.aggregator();
                    db.aggregate(&Aggregate::count(Query::all()).by_severity(), &mut a).unwrap();
                    let n: u64 = a.buckets().map(|b| b.count).sum();
                    assert!(n >= before && n <= 4 * PER_WRITER, "{n} counted, {before} acknowledged");
                }
            });
        }
        s.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                assert!(find(&db, &Query::all().newest_first().limit(100)).len() <= 100);
            }
        });
        let results: Vec<_> = writers.into_iter().map(|w| w.join()).collect();
        done.store(true, Ordering::SeqCst);
        results.into_iter().for_each(|r| r.unwrap());
    });
    let ids: BTreeSet<u64> = (0..4 * PER_WRITER).collect();
    investigate(&db, &ids);
    db.flush().unwrap();
    db.compact().unwrap();
    assert!(db.stats().compactions > 0);
    investigate(&db, &ids);
    assert_eq!(db.health(), talus::Health::default());
    db.close().unwrap();
    investigate(&dir.open().unwrap(), &ids);
}

/// A service redeployed over and over, sometimes stopped cleanly and
/// sometimes not. Nothing is lost, nothing comes twice.
#[test]
fn many_restarts() {
    let dir = Dir::new("restarts");
    let (mut b, mut n) = (WriteBatch::new(), 0);
    for round in 0..8u64 {
        let db = dir.open().unwrap();
        assert_eq!(found(&db, &Query::all()), (0..n).collect());
        for _ in 0..10 + round * 7 {
            write(&db, &mut b, n..n + 30, Durability::Written).unwrap();
            n += 30;
        }
        match round % 3 {
            0 => db.close().unwrap(),
            1 => drop(db),
            _ => {
                db.flush().unwrap();
                db.compact().unwrap();
            }
        }
    }
    investigate(&dir.open().unwrap(), &(0..n).collect());
}

/// Lines no one planned for: empty, binary, huge, all at the same time, at
/// both ends of time.
#[test]
fn odd_lines() {
    let dir = Dir::new("odd");
    let huge = vec![b'x'; 200 << 10];
    let long_name = vec![b'n'; 300];
    let rows: Vec<(u64, &[u8], u8, &[u8])> = vec![
        (0, b"", 0, b""),
        (5, b"a", 255, b"\0\xff\xfe\n\r\t"),
        (5, b"a", 1, "日志 🚀 naïve".as_bytes()),
        (5, b"a", 1, "日志 🚀 naïve".as_bytes()),
        (7, &long_name, 3, &huge),
        (u64::MAX - 1, b"future", 6, b"clock is wrong"),
    ];
    let get = |db: &Talus| {
        let mut out = Vec::new();
        db.scan(&Query::all(), &mut db.scanner(), |r| {
            out.push((r.ts, r.source.to_vec(), r.severity, r.body.to_vec()));
            true
        })
        .unwrap();
        out.sort();
        out
    };
    let mut want: Vec<_> = rows.iter().map(|r| (r.0, r.1.to_vec(), r.2, r.3.to_vec())).collect();
    want.sort();
    let db = dir.open().unwrap();
    for r in &rows {
        let mut b = WriteBatch::new();
        b.push(r.0, r.1, r.2, r.3).unwrap();
        db.write(&b).unwrap();
    }
    assert_eq!(get(&db), want, "in memory");
    db.flush().unwrap();
    assert_eq!(get(&db), want, "in files");
    db.compact().unwrap();
    db.close().unwrap();
    assert_eq!(get(&dir.open().unwrap()), want, "after a restart");
}

/// A small disk budget under steady traffic: old files go, the newest lines
/// always stay, and usage stays near the budget.
#[test]
fn bounded_disk() {
    let env = SimEnv::new(3);
    let cap = 300_000;
    let o = Options { max_disk_bytes: Some(cap), retention_interval: Duration::from_millis(5), ..opts() };
    let db = Talus::open_with(env, Path::new("/db"), o).unwrap();
    let mut b = WriteBatch::new();
    for n in (0..40_000).step_by(100) {
        write(&db, &mut b, n..n + 100, Durability::Written).unwrap();
        let newest = found(&db, &Query::range(line(n + 99).ts, u64::MAX));
        assert!(newest.contains(&(n + 99)), "a line just written is gone");
    }
    db.flush().unwrap();
    db.apply_retention().unwrap();
    let st = db.stats();
    assert!(st.removed_files > 0 && st.file_bytes <= cap && st.file_bytes > cap / 4, "{st:?}");
    let left = found(&db, &Query::all());
    assert!(left.len() > 1000 && left.contains(&39_999) && !left.contains(&1), "{} left", left.len());
}

// ---------------------------------------------------- must fail, but safely

/// A second instance started by mistake is refused, again and again, while
/// the first carries on untouched; once that stops the next may open.
#[test]
fn second_instance() {
    let dir = Dir::new("second");
    let db = dir.open().unwrap();
    let mut b = WriteBatch::new();
    std::thread::scope(|s| {
        let writer = s.spawn(|| {
            for n in (0..6000).step_by(50) {
                write(&db, &mut b, n..n + 50, Durability::Synced).unwrap();
            }
        });
        let mut tries = 0;
        while !writer.is_finished() || tries < 20 {
            assert_eq!(dir.open().unwrap_err(), Error::Locked);
            tries += 1;
        }
        writer.join().unwrap();
    });
    investigate(&db, &(0..6000).collect());
    drop(db);
    investigate(&dir.open().unwrap(), &(0..6000).collect());
}

/// The disk fills up under traffic from several services, gets space back
/// and fills up again. Writers see a clear error, readers see nothing of it,
/// and every acknowledged line is there at the end, and after a power cut.
#[test]
fn full_disk_under_traffic() {
    let env = SimEnv::new(5);
    let dir = Path::new("/db");
    let db = Talus::open_with(env.clone(), dir, opts()).unwrap();
    let (acked, refused) = (Mutex::new(BTreeSet::new()), AtomicU64::new(0));
    let next = AtomicU64::new(0);
    for round in 0..6 {
        let full = round % 2 == 1;
        env.set_faults(Faults { full, ..Faults::default() });
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    let mut b = WriteBatch::new();
                    for _ in 0..60 {
                        let n = next.fetch_add(20, Ordering::SeqCst);
                        match write(&db, &mut b, n..n + 20, Durability::Synced) {
                            Ok(()) => acked.lock().unwrap().extend(n..n + 20),
                            Err(e) => {
                                assert!(e.is_disk_full(), "{e}");
                                refused.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }
                });
            }
            s.spawn(|| (0..10).for_each(|_| drop(find(&db, &Query::all()))));
        });
        if full {
            assert!(db.flush().is_err_and(|e| e.is_disk_full()), "round {round}");
        }
    }
    assert!(refused.load(Ordering::SeqCst) > 0);
    env.set_faults(Faults::default());
    db.flush().unwrap();
    let acked = acked.into_inner().unwrap();
    assert!(acked.len() > 1000);
    // A refused line may still arrive (the caller was told "not now", not
    // "never"), but an acknowledged one must.
    let have = found(&db, &Query::all());
    assert!(acked.is_subset(&have));
    env.crash();
    drop(db);
    let db = Talus::open_with(env, dir, opts()).unwrap();
    assert_eq!(found(&db, &Query::all()), have);
    investigate(&db, &have);
}

/// The disk starts failing: writes stop with an error and stay stopped,
/// reads go on, and a restart on a good disk has every synced line.
#[test]
fn dying_disk() {
    for seed in 0..10 {
        let env = SimEnv::new(seed);
        let dir = Path::new("/db");
        let db = Talus::open_with(env.clone(), dir, Options { shards: 1, ..opts() }).unwrap();
        let mut b = WriteBatch::new();
        let mut n = 0;
        env.set_faults(Faults { sync_error: 0.02, ..Faults::default() });
        let err = loop {
            match write(&db, &mut b, n..n + 25, Durability::Synced) {
                Ok(()) => n += 25,
                Err(e) => break e,
            }
            assert!(n < 100_000, "no fault in so many writes");
        };
        assert!(!err.is_disk_full() && !err.is_damage(), "{err}");
        // Not even a disk that seems fine again is trusted.
        env.set_faults(Faults::default());
        assert!(write(&db, &mut b, n + 100..n + 125, Durability::Synced).is_err(), "seed {seed}");
        assert!(found(&db, &Query::all()).is_superset(&(0..n).collect()));
        env.crash();
        drop(db);
        let db = Talus::open_with(env, dir, opts()).unwrap();
        let have = found(&db, &Query::all());
        assert!(have.is_superset(&(0..n).collect()), "seed {seed}: synced lines lost");
        assert!(have.is_subset(&(0..n + 25).collect()), "seed {seed}: a refused line came back");
        write(&db, &mut b, n + 100..n + 125, Durability::Synced).unwrap();
    }
}

/// One file with a flipped bit, one deleted by hand, one cut short. The
/// service starts, says so, answers with all the rest, takes new lines and
/// goes on compacting. In strict mode it refuses instead.
#[test]
fn damaged_and_missing_files() {
    let env = SimEnv::new(9);
    let dir = Path::new("/db");
    let o = Options { shards: 1, compaction_target_bytes: 0, ..opts() };
    let (mut b, mut n) = (WriteBatch::new(), 0);
    let db = Talus::open_with(env.clone(), dir, o).unwrap();
    for _ in 0..12 {
        write(&db, &mut b, n..n + 500, Durability::Written).unwrap();
        db.flush().unwrap();
        n += 500;
    }
    db.close().unwrap();
    let files = data_files(&env, dir);
    assert_eq!(files.len(), 12);

    let f = env.open(&files[2], OpenMode::ReadWrite).unwrap();
    let mut byte = [0u8];
    f.read_exact_at(&mut byte, 100).unwrap();
    f.write_all_at(&[byte[0] ^ 4], 100).unwrap();
    env.remove(&files[5]).unwrap();
    let f = env.open(&files[8], OpenMode::ReadWrite).unwrap();
    f.set_len(f.len().unwrap() / 2).unwrap();

    let strict = Options { skip_damaged: false, ..o };
    assert!(Talus::open_with(env.clone(), dir, strict).unwrap_err().is_damage());

    let o = Options { compaction_target_bytes: 400 << 10, background_compaction: false, ..o };
    let db = Talus::open_with(env.clone(), dir, o).unwrap();
    assert_eq!(db.health().damaged.len(), 2, "the flipped bit shows once it is read");
    let have = found(&db, &Query::all());
    let h = db.health();
    assert_eq!(h.damaged.iter().map(|d| &d.path).collect::<BTreeSet<_>>().len(), 3, "{h:?}");
    let known: u64 = h.damaged.iter().filter_map(|d| d.rows).sum();
    assert!(known > 0 && known <= 128);
    assert_eq!(have.len() as u64, n - 2 * 500 - known, "lines missing without a word");
    let intact: BTreeSet<u64> = (0..n).filter(|n| ![2, 5, 8].contains(&(n / 500))).collect();
    assert!(have.is_superset(&intact));

    write(&db, &mut b, n..n + 500, Durability::Synced).unwrap();
    db.flush().unwrap();
    assert!(db.compact().unwrap() > 0);
    let left = data_files(&env, dir);
    assert!(left.contains(&files[2]) && left.contains(&files[8]) && left.len() < 12, "{left:?}");
    let all: BTreeSet<u64> = have.iter().copied().chain(n..n + 500).collect();
    assert_eq!(found(&db, &Query::all()), all);
}

/// Bad input is refused with a clear error and changes nothing.
#[test]
fn bad_input() {
    let dir = Dir::new("bad");
    let db = dir.open().unwrap();
    let mut b = WriteBatch::new();
    write(&db, &mut b, 0..100, Durability::Written).unwrap();

    b.clear();
    assert!(matches!(b.push(1, &vec![b'n'; 70_000], 3, b"x"), Err(Error::TooLarge(_))));
    assert!(matches!(b.push(1, b"s", 3, &vec![0; (16 << 20) + 1]), Err(Error::TooLarge(_))));
    assert!(b.is_empty(), "a refused line left something behind");
    assert_eq!(db.write(&b), Ok(()), "an empty batch is fine");
    b.push(1, b"s", 3, &vec![b'x'; 1 << 20]).unwrap();
    assert_eq!(db.write(&b), Err(Error::BatchTooLarge));

    for q in
        ["level>=", "(status=500", "status in (1,", "| limit x", "\"open", "* | explode", "ts>=yesterdayish"]
    {
        assert!(parse_query(q).is_err(), "{q:?} was accepted");
    }
    let deep = format!("{}x{}", "(".repeat(5000), ")".repeat(5000));
    assert!(parse_query(&deep).is_err());
    assert!(parse_query(&"x ".repeat(40_000)).is_err());

    // Turned-round and empty ranges find nothing.
    assert!(found(&db, &Query::range(u64::MAX, 0)).is_empty());
    assert!(found(&db, &Query::range(5, 5)).is_empty());

    for o in [
        Options { shards: 0, ..opts() },
        Options { block_rows: 0, ..opts() },
        Options { max_open_files: 0, ..opts() },
    ] {
        let other = Dir::new("bad-options");
        assert!(matches!(Talus::open_with(RealEnv, &other.0, o), Err(Error::InvalidOptions(_))));
    }
    // A file where the folder should be.
    let file = Dir::new("a-file");
    std::fs::write(&file.0, b"hello").unwrap();
    assert!(file.open().is_err());
    assert_eq!(std::fs::read(&file.0).unwrap(), b"hello");
    let _ = std::fs::remove_file(&file.0);

    assert_eq!(found(&db, &Query::all()), (0..100).collect());
}

/// Everything in one night: traffic, a disk that keeps filling up, few file
/// handles, compaction, and the power going again and again.
#[test]
fn everything_at_once() {
    std::thread::scope(|s| {
        for lane in 0..4 {
            s.spawn(move || (0..5).for_each(|i| night(lane * 100 + i)));
        }
    });
}

fn night(seed: u64) {
    let env = SimEnv::new(seed);
    let dir = Path::new("/db");
    let o = Options { max_open_files: 2, ..opts() };
    let acked = Mutex::new(BTreeSet::new());
    let next = AtomicU64::new(0);
    for round in 0..5 {
        let db = Talus::open_with(env.clone(), dir, o).unwrap();
        assert_eq!(db.health(), talus::Health::default(), "seed {seed}");
        let have = found(&db, &Query::all());
        let lost: Vec<_> = acked.lock().unwrap().difference(&have).take(5).copied().collect();
        assert!(lost.is_empty(), "seed {seed}: acknowledged lines lost: {lost:?}");
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let writers: Vec<_> = (0..3)
                .map(|_| {
                    s.spawn(|| {
                        let mut b = WriteBatch::new();
                        for _ in 0..80 {
                            let n = next.fetch_add(15, Ordering::SeqCst);
                            match write(&db, &mut b, n..n + 15, Durability::Synced) {
                                Ok(()) => acked.lock().unwrap().extend(n..n + 15),
                                Err(e) => assert!(e.is_disk_full(), "seed {seed}: {e}"),
                            }
                        }
                    })
                })
                .collect();
            s.spawn(|| {
                let mut full = false;
                while !done.load(Ordering::SeqCst) {
                    full = !full;
                    env.set_faults(Faults { full, ..Faults::default() });
                    std::thread::sleep(Duration::from_millis(3));
                }
            });
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    find(&db, &Query::all().newest_first().limit(500));
                    if let Err(e) = db.compact() {
                        assert!(e.is_disk_full(), "seed {seed}: {e}");
                    }
                }
            });
            let results: Vec<_> = writers.into_iter().map(|w| w.join()).collect();
            done.store(true, Ordering::SeqCst);
            results.into_iter().for_each(|r| r.unwrap());
        });
        // Power off: nothing the dying process still does reaches the disk.
        env.set_faults(Faults { read_error: 1.0, write_error: 1.0, sync_error: 1.0, ..Faults::default() });
        match round % 2 {
            0 => env.crash(),
            _ => env.crash_keeping_names(),
        }
        drop(db);
        env.set_faults(Faults::default());
    }
    let db = Talus::open_with(env, dir, o).unwrap();
    let have = found(&db, &Query::all());
    assert!(acked.into_inner().unwrap().is_subset(&have), "seed {seed}");
    investigate(&db, &have);
}
