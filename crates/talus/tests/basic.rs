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
