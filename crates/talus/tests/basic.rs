#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! End-to-end behavior: write, scan, flush, reopen.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use talus::{Durability, Error, Options, Query, Row, SimEnv, Talus, WriteBatch};
use talus_testkit::LogGen;

type Rec = (u64, Vec<u8>, u8, Vec<u8>);

fn dir() -> PathBuf {
    PathBuf::from("/db")
}

fn small(shards: usize) -> Options {
    Options {
        shards,
        buffer_bytes: 64 << 10,
        buffer_rows: 500,
        block_rows: 64,
        wal: talus::WalOptions { segment_size: 256 << 10, recycle: 2, buffer_capacity: 4 << 10 },
        ..Options::default()
    }
}

fn collect<E: talus::Env>(db: &Talus<E>, q: &Query<'_>) -> Vec<Rec> {
    let mut s = db.scanner();
    let mut out = Vec::new();
    db.scan(q, &mut s, |r: Row<'_>| {
        out.push((r.ts, r.source.to_vec(), r.severity, r.body.to_vec()));
        true
    })
    .unwrap();
    out
}

fn gen_rows(seed: u64, n: usize) -> Vec<Rec> {
    let mut g = LogGen::new(seed, 7);
    let mut body = Vec::new();
    (0..n)
        .map(|i| {
            let r = g.next_into(&mut body);
            // Jitter the timestamps so arrival order is not time order.
            let ts = r.ts - (i as u64 % 5) * 1_000_000;
            (ts, format!("svc-{}", r.source).into_bytes(), r.severity, body.clone())
        })
        .collect()
}

fn write_all<E: talus::Env>(db: &Talus<E>, rows: &[Rec], per_batch: usize) {
    let mut b = WriteBatch::new();
    for chunk in rows.chunks(per_batch) {
        b.clear();
        for (ts, src, sev, body) in chunk {
            b.push(*ts, src, *sev, body).unwrap();
        }
        db.write(&b).unwrap();
    }
}

fn sorted(mut v: Vec<Rec>) -> Vec<Rec> {
    v.sort();
    v
}

fn assert_time_order(v: &[Rec]) {
    assert!(v.windows(2).all(|w| w[0].0 <= w[1].0), "scan must be in time order");
}

#[test]
fn write_scan_flush_reopen() {
    let env = SimEnv::new(1);
    let rows = gen_rows(1, 5000);
    let db = Talus::open_with(env.clone(), &dir(), small(2)).unwrap();
    write_all(&db, &rows, 37);
    let got = collect(&db, &Query::all());
    assert_time_order(&got);
    assert_eq!(sorted(got), sorted(rows.clone()));
    assert!(db.stats().flushes > 0, "buffers should have been flushed: {:?}", db.stats());

    db.flush().unwrap();
    let st = db.stats();
    assert_eq!(st.memory_rows, 0);
    assert_eq!(st.file_rows, rows.len() as u64);
    assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows.clone()));
    db.close().unwrap();

    let db = Talus::open_with(env.clone(), &dir(), small(2)).unwrap();
    let got = collect(&db, &Query::all());
    assert_time_order(&got);
    assert_eq!(sorted(got), sorted(rows.clone()));
}

#[test]
fn reopen_replays_unflushed_rows_without_duplicates() {
    let env = SimEnv::new(2);
    let rows = gen_rows(2, 1777);
    {
        let db = Talus::open_with(env.clone(), &dir(), small(3)).unwrap();
        write_all(&db, &rows, 10);
        // Dropped without close: part of the rows are only in the log.
        assert!(db.stats().memory_rows > 0);
    }
    for _ in 0..3 {
        let db = Talus::open_with(env.clone(), &dir(), small(3)).unwrap();
        assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows.clone()));
    }
}

#[test]
fn shard_count_is_fixed_at_creation() {
    let env = SimEnv::new(3);
    let rows = gen_rows(3, 900);
    {
        let db = Talus::open_with(env.clone(), &dir(), small(4)).unwrap();
        // Spread writes over several threads, so several shards hold rows.
        let db = Arc::new(db);
        std::thread::scope(|s| {
            for part in rows.chunks(300) {
                let db = Arc::clone(&db);
                s.spawn(move || write_all(&db, part, 7));
            }
        });
    }
    let db = Talus::open_with(env, &dir(), small(1)).unwrap();
    assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows));
}

#[test]
fn range_and_source_filters() {
    let env = SimEnv::new(4);
    let rows = gen_rows(4, 3000);
    let db = Talus::open_with(env, &dir(), small(2)).unwrap();
    write_all(&db, &rows, 50);
    let (lo, hi) = (rows[700].0, rows[2100].0);
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        let want: Vec<Rec> = rows.iter().filter(|r| r.0 >= lo && r.0 < hi).cloned().collect();
        assert_eq!(sorted(collect(&db, &Query::range(lo, hi))), sorted(want));
        let want: Vec<Rec> =
            rows.iter().filter(|r| r.0 >= lo && r.0 < hi && r.1 == b"svc-3").cloned().collect();
        assert!(!want.is_empty());
        let got = collect(&db, &Query::range(lo, hi).source(b"svc-3"));
        assert_time_order(&got);
        assert_eq!(sorted(got), sorted(want));
        assert!(collect(&db, &Query::all().source(b"nope")).is_empty());
        assert!(collect(&db, &Query::range(hi, lo)).is_empty());
    }
}

#[test]
fn early_stop_and_empty_batches() {
    let env = SimEnv::new(5);
    let db = Talus::open_with(env, &dir(), small(1)).unwrap();
    db.write(&WriteBatch::new()).unwrap();
    write_all(&db, &gen_rows(5, 100), 10);
    let mut s = db.scanner();
    let mut n = 0;
    let st = db
        .scan(&Query::all(), &mut s, |_| {
            n += 1;
            n < 5
        })
        .unwrap();
    assert_eq!((n, st.rows), (5, 5));
}

#[test]
fn oversized_batch_is_rejected() {
    let env = SimEnv::new(6);
    let db = Talus::open_with(env, &dir(), small(1)).unwrap();
    let mut b = WriteBatch::new();
    for i in 0..501 {
        b.push(i, b"a", 0, b"x").unwrap();
    }
    assert_eq!(db.write(&b), Err(Error::BatchTooLarge));
    b.clear();
    b.push(1, b"a", 0, b"x").unwrap();
    db.write(&b).unwrap();
}

#[test]
fn durability_levels() {
    let env = SimEnv::new(7);
    let db = Talus::open_with(env.clone(), &dir(), small(1)).unwrap();
    let mut b = WriteBatch::new();
    b.push(1, b"a", 0, b"synced").unwrap();
    db.write_with(&b, Durability::Synced).unwrap();
    b.clear();
    b.push(2, b"a", 0, b"buffered").unwrap();
    db.write_with(&b, Durability::Buffered).unwrap();
    drop(db);
    env.crash();
    let db = Talus::open_with(env, &dir(), small(1)).unwrap();
    let got = collect(&db, &Query::all());
    assert_eq!(got[0].3, b"synced");
}

#[test]
fn invalid_options_are_rejected() {
    let env = SimEnv::new(8);
    for o in [
        Options { shards: 0, ..small(1) },
        Options { buffer_bytes: 0, ..small(1) },
        Options { block_rows: 0, ..small(1) },
        Options { max_pending_flushes: 0, ..small(1) },
    ] {
        assert!(matches!(Talus::open_with(env.clone(), &dir(), o), Err(Error::InvalidOptions(_))));
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("talus-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn disk_round_trip(path: &Path) {
    let rows = gen_rows(9, 20_000);
    let opts = Options { buffer_rows: 4096, ..Options::default() };
    let db = Talus::open_with(talus::RealEnv::new(), path, opts).unwrap();
    let db = Arc::new(db);
    std::thread::scope(|s| {
        for part in rows.chunks(5000) {
            let db = Arc::clone(&db);
            s.spawn(move || write_all(&db, part, 100));
        }
    });
    let got = collect(&db, &Query::all());
    assert_time_order(&got);
    assert_eq!(sorted(got), sorted(rows.clone()));
    Arc::into_inner(db).unwrap().close().unwrap();
    let db = Talus::open_with(talus::RealEnv::new(), path, opts).unwrap();
    assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows));
}

#[test]
fn real_disk_round_trip() {
    let p = temp_dir("rt");
    disk_round_trip(&p);
    std::fs::remove_dir_all(&p).unwrap();
}

fn count<E: talus::Env>(db: &Talus<E>) -> usize {
    collect(db, &Query::all()).len()
}

fn write_at(db: &Talus<SimEnv>, ts0: u64, n: u64) {
    let mut b = WriteBatch::new();
    for i in 0..n {
        b.push(ts0 + i, b"s", 0, format!("row {i}").as_bytes()).unwrap();
    }
    db.write(&b).unwrap();
}

#[test]
fn retention_by_age() {
    let env = SimEnv::new(10);
    let hour = 3_600_000_000_000u64;
    let now = talus::Env::now_nanos(&env);
    let o = Options { retention: Some(std::time::Duration::from_secs(3600)), ..small(1) };
    let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
    write_at(&db, now - 3 * hour, 100);
    db.flush().unwrap();
    write_at(&db, now - hour / 2, 100);
    db.flush().unwrap();
    let st = db.apply_retention().unwrap();
    assert_eq!((st.files, st.rows), (1, 100));
    assert_eq!(count(&db), 100);
    assert_eq!(db.stats().removed_files, 1);
    // Time passes: the second file expires too.
    env.advance(hour);
    assert_eq!(db.apply_retention().unwrap().rows, 100);
    assert_eq!(count(&db), 0);
    drop(db);
    for written in 0..3 {
        let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
        assert_eq!(count(&db), written, "deleted rows came back");
        write_at(&db, now + hour, 1);
    }
}

#[test]
fn retention_by_size_keeps_newest() {
    let env = SimEnv::new(11);
    let o = Options { max_disk_bytes: Some(60_000), ..small(1) };
    let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
    let rows = gen_rows(11, 4000);
    write_all(&db, &rows, 100);
    db.flush().unwrap();
    assert!(db.stats().file_bytes > 60_000);
    let st = db.apply_retention().unwrap();
    assert!(st.files > 0);
    let left_bytes = db.stats().file_bytes;
    assert!(left_bytes > 0 && left_bytes <= 54_000, "{:?}", db.stats());
    // What is left is the newest data.
    let left = collect(&db, &Query::all());
    let newest = rows.iter().map(|r| r.0).max().unwrap();
    assert!(left.iter().any(|r| r.0 == newest));
    assert!(left.len() < rows.len());
}

#[test]
fn drop_before_removes_whole_files_only() {
    let env = SimEnv::new(12);
    let db = Talus::open_with(env.clone(), &dir(), small(2)).unwrap();
    write_at(&db, 1000, 100);
    db.flush().unwrap();
    write_at(&db, 5000, 100);
    db.flush().unwrap();
    write_at(&db, 9000, 50); // stays in memory
    assert_eq!(db.drop_before(1050).unwrap().files, 0, "a file straddling the cutoff stays");
    assert_eq!(db.drop_before(5000).unwrap().rows, 100);
    assert_eq!(count(&db), 150);
    assert_eq!(db.drop_before(u64::MAX).unwrap().rows, 100);
    assert_eq!(count(&db), 50, "rows in memory are not dropped");
    db.close().unwrap();
    for _ in 0..3 {
        let db = Talus::open_with(env.clone(), &dir(), small(2)).unwrap();
        assert_eq!(count(&db), 50);
    }
}

#[test]
fn background_retention_runs() {
    let env = SimEnv::new(13);
    let now = talus::Env::now_nanos(&env);
    let o = Options {
        retention: Some(std::time::Duration::from_secs(60)),
        retention_interval: std::time::Duration::from_millis(10),
        ..small(1)
    };
    let db = Talus::open_with(env, &dir(), o).unwrap();
    write_at(&db, now - 3_600_000_000_000, 10);
    db.flush().unwrap();
    for _ in 0..500 {
        if count(&db) == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("background retention did not run");
}

#[test]
fn batch_larger_than_a_log_segment_is_rejected() {
    let env = SimEnv::new(14);
    let o = Options {
        wal: talus::WalOptions { segment_size: 8 << 10, recycle: 1, buffer_capacity: 1024 },
        ..small(1)
    };
    let db = Talus::open_with(env, &dir(), o).unwrap();
    let mut b = WriteBatch::new();
    b.push(1, b"s", 0, &[b'x'; 9000]).unwrap();
    assert_eq!(db.write(&b), Err(Error::BatchTooLarge));
}

fn compacting(shards: usize, target: u64) -> Options {
    Options { compaction_target_bytes: target, compaction_max_small_files: 4, ..small(shards) }
}

#[test]
fn compaction_keeps_every_row_and_shrinks_storage() {
    let env = SimEnv::new(20);
    let o = Options { compaction_target_bytes: 0, ..small(3) };
    let rows = gen_rows(20, 6000);
    let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
    // Several writer threads, so files come from different shards and use
    // different local source ids.
    let db = Arc::new(db);
    std::thread::scope(|s| {
        for part in rows.chunks(2000) {
            let db = Arc::clone(&db);
            s.spawn(move || write_all(&db, part, 50));
        }
    });
    db.flush().unwrap();
    let before = db.stats();
    drop(db);

    // No background compaction: it could finish first and leave `compact`
    // nothing to do.
    let o = Options { background_compaction: false, ..compacting(3, 60_000) };
    let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
    // The background thread starts with work pending and may finish the
    // merges before `compact` runs, so count compactions since open.
    db.compact().unwrap();
    let after = db.stats();
    assert!(after.compactions > 0 && after.files < before.files, "{before:?} {after:?}");
    assert!(after.file_bytes < before.file_bytes, "zstd should be smaller: {before:?} {after:?}");
    let got = collect(&db, &Query::all());
    assert_time_order(&got);
    assert_eq!(sorted(got), sorted(rows.clone()));
    let want: Vec<Rec> = rows.iter().filter(|r| r.1 == b"svc-4").cloned().collect();
    assert_eq!(sorted(collect(&db, &Query::all().source(b"svc-4"))), sorted(want));
    db.close().unwrap();
    let db = Talus::open_with(env, &dir(), o).unwrap();
    assert_eq!(db.stats().files, after.files);
    assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows));
}

#[test]
fn background_compaction_runs_after_flushes() {
    let env = SimEnv::new(21);
    let db = Talus::open_with(env, &dir(), compacting(1, 40_000)).unwrap();
    let rows = gen_rows(21, 5000);
    write_all(&db, &rows, 100);
    db.flush().unwrap();
    for _ in 0..500 {
        if db.stats().compactions > 0 {
            assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows));
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("background compaction did not run: {:?}", db.stats());
}

#[test]
fn compaction_and_retention_never_resurrect_rows() {
    let env = SimEnv::new(22);
    let o = compacting(2, 50_000);
    let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
    for k in 0..6 {
        write_at(&db, 1000 + k * 400, 400);
        write_at(&db, 100_000 + k * 400, 400);
        db.flush().unwrap();
    }
    db.compact().unwrap();
    db.drop_before(50_000).unwrap();
    let left = count(&db);
    db.close().unwrap();
    for _ in 0..3 {
        let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
        db.compact().unwrap();
        assert_eq!(count(&db), left);
    }
}

#[test]
fn templates_shrink_compacted_files_and_keep_lines_exact() {
    let rows = gen_rows(21, 8000);
    let mut sizes = Vec::new();
    for templates in [false, true] {
        let env = SimEnv::new(21);
        let o = Options {
            templates_after: if templates { Some(std::time::Duration::ZERO) } else { None },
            background_compaction: false,
            block_rows: 4096,
            ..compacting(2, 1 << 30)
        };
        let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
        write_all(&db, &rows, 400);
        db.flush().unwrap();
        assert!(db.compact().unwrap() > 0);
        sizes.push(db.stats().file_bytes);
        let got = collect(&db, &Query::all());
        assert_time_order(&got);
        assert_eq!(sorted(got), sorted(rows.clone()));
        // Filtered scans rebuild only the rows they return.
        let (lo, hi) = (rows[2000].0, rows[2600].0);
        let want: Vec<Rec> =
            rows.iter().filter(|r| r.0 >= lo && r.0 < hi && r.1 == b"svc-3").cloned().collect();
        assert!(!want.is_empty());
        assert_eq!(sorted(collect(&db, &Query::range(lo, hi).source(b"svc-3"))), sorted(want));
        let want: Vec<Rec> = rows.iter().filter(|r| r.0 >= lo && r.0 < hi).cloned().collect();
        assert_eq!(sorted(collect(&db, &Query::range(lo, hi))), sorted(want));
        db.close().unwrap();
        // And again after reopening, read back from disk.
        let db = Talus::open_with(env, &dir(), o).unwrap();
        assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows.clone()));
    }
    assert!(sizes[1] * 4 < sizes[0] * 3, "templates {} vs plain {}", sizes[1], sizes[0]);
}

#[test]
fn files_switch_to_templates_once_their_data_is_old() {
    use talus::Env;
    let day = 24 * 3600 * 1_000_000_000u64;
    let rows = gen_rows(22, 8000);
    let newest = rows.iter().map(|r| r.0).max().unwrap();
    let env = SimEnv::new(22);
    let now = env.now_nanos();
    if now < newest + 3600 * 1_000_000_000 {
        env.advance(newest + 3600 * 1_000_000_000 - now);
    }
    let o = Options {
        templates_after: Some(std::time::Duration::from_secs(24 * 3600)),
        background_compaction: false,
        block_rows: 4096,
        ..compacting(2, 1 << 30)
    };
    let db = Talus::open_with(env.clone(), &dir(), o).unwrap();
    write_all(&db, &rows, 400);
    db.flush().unwrap();
    db.compact().unwrap();
    let recent = db.stats();
    // Nothing left to do while the data is recent.
    assert_eq!(db.compact().unwrap(), 0);

    env.advance(2 * day);
    let n = db.compact().unwrap();
    let old = db.stats();
    assert_eq!(n, recent.files, "each file rewritten once: {recent:?} {old:?}");
    assert!(old.file_bytes * 4 < recent.file_bytes * 3, "{recent:?} {old:?}");
    assert_eq!(db.compact().unwrap(), 0, "cold files are not rewritten again");
    assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows.clone()));
    db.close().unwrap();
    let db = Talus::open_with(env, &dir(), o).unwrap();
    assert_eq!(db.compact().unwrap(), 0, "the cold mark survives reopening");
    assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows));
}

/// A second open would rewrite the manifest and delete files under the first
/// one's feet, so it is refused and changes nothing.
fn second_open_is_refused<E: talus::Env + Clone>(env: E, dir: &Path) {
    let rows = gen_rows(3, 4000);
    let db = Talus::open_with(env.clone(), dir, small(2)).unwrap();
    write_all(&db, &rows[..2000], 50);
    db.flush().unwrap();
    for _ in 0..3 {
        assert_eq!(Talus::open_with(env.clone(), dir, small(2)).err(), Some(Error::Locked));
    }
    write_all(&db, &rows[2000..], 50);
    db.close().unwrap();
    let db = Talus::open_with(env.clone(), dir, small(2)).unwrap();
    assert_eq!(sorted(collect(&db, &Query::all())), sorted(rows));
    // Dropping without `close`, or failing to open, frees the folder too.
    drop(db);
    let bad = Options { shards: 0, ..small(2) };
    assert!(matches!(Talus::open_with(env.clone(), dir, bad), Err(Error::InvalidOptions(_))));
    drop(Talus::open_with(env, dir, small(2)).unwrap());
}

#[test]
fn second_open_is_refused_simulated() {
    second_open_is_refused(SimEnv::new(31), &dir());
}

#[test]
fn second_open_is_refused_on_disk() {
    let path = std::env::temp_dir().join(format!("talus-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    second_open_is_refused(talus::RealEnv::new(), &path);
    std::fs::remove_dir_all(&path).unwrap();
}
