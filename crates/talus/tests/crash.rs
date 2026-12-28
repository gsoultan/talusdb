#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Deterministic crash simulation (DESIGN.md 11.4): random writes, flushes,
//! syncs and injected I/O faults, then power loss at a random moment. After
//! every crash the database must reopen and hold
//!
//! * every row whose write was made durable (a `Synced` write, or any write
//!   followed by a successful `sync` or `flush`),
//! * no row that was never written, and
//! * no row twice,
//! * no row that a successful drop or retention pass deleted,
//!
//! and scans must return rows in time order.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use proptest::prelude::*;
use talus::{Durability, Faults, Options, Query, SimEnv, Talus, WalOptions, WriteBatch};
use talus_testkit::Rng;

fn opts(shards: usize, rows: usize) -> Options {
    Options {
        shards,
        buffer_bytes: 16 << 10,
        buffer_rows: rows,
        block_rows: 32,
        wal: WalOptions { segment_size: 8 << 10, recycle: 1, buffer_capacity: 1 << 10 },
        ..Options::default()
    }
}

/// Row id is encoded in the body; ts is derived from it with jitter.
fn row(id: u64, rng: &mut Rng) -> (u64, Vec<u8>, Vec<u8>) {
    let ts = 1_000_000 + id * 10 - rng.below(30);
    let src = format!("src-{}", id % 5).into_bytes();
    let body = format!("id={id} {}", "x".repeat(rng.below(60) as usize)).into_bytes();
    (ts, src, body)
}

fn id_of(body: &[u8]) -> u64 {
    let s = std::str::from_utf8(body).unwrap();
    s[3..].split(' ').next().unwrap().parse().unwrap()
}

fn run(seed: u64) {
    let mut rng = Rng::new(seed);
    let env = SimEnv::new(seed);
    let dir = PathBuf::from("/db");
    let mut o = opts(1 + rng.below(3) as usize, 20 + rng.below(100) as usize);
    if rng.below(3) == 0 {
        o.max_disk_bytes = Some(20_000 + rng.below(60_000));
    }
    if rng.below(3) != 0 {
        // Background compaction runs alongside everything else.
        o.compaction_target_bytes = 10_000 + rng.below(40_000);
        o.compaction_max_small_files = 2 + rng.below(6) as usize;
        o.templates_after = match rng.below(3) {
            0 => None,
            1 => Some(std::time::Duration::ZERO),
            _ => Some(std::time::Duration::from_nanos(rng.below(2_000_000_000))),
        };
    }
    // Every row ever attempted (id -> (ts, source)), and the ids that must survive.
    let mut attempted: BTreeMap<u64, (u64, Vec<u8>)> = BTreeMap::new();
    let mut must: BTreeSet<u64> = BTreeSet::new();
    let mut since_durable: Vec<u64> = Vec::new();
    // Rows deleted by a drop; they must never come back.
    let mut gone: BTreeSet<u64> = BTreeSet::new();
    let mut next_id = 0u64;
    let mut b = WriteBatch::new();

    for _epoch in 0..4 {
        let faulty = rng.below(3) == 0;
        // The disk fills up and gets space back, over and over.
        let fills = !faulty && rng.below(2) == 0;
        let db = Talus::open_with(env.clone(), &dir, o).unwrap();
        check(&db, &attempted, &must, &gone);
        // A failed write can leave its row in the log, to appear after the
        // next crash; deletions are only checked while there was none.
        let mut clean = true;
        let capacity = if faulty && rng.below(2) == 0 { Some(200 << 10) } else { None };
        let may_fill = fills || capacity.is_some();
        if faulty {
            env.set_faults(Faults { write_error: 0.01, sync_error: 0.01, capacity, ..Faults::default() });
        }
        let ops = 50 + rng.below(250);
        for _ in 0..ops {
            if fills && rng.below(8) == 0 {
                env.set_faults(Faults { full: rng.below(2) == 0, ..Faults::default() });
            }
            match rng.below(24) {
                0 => match db.sync() {
                    Ok(()) => must.extend(since_durable.drain(..)),
                    Err(_) => clean = false,
                },
                1 => match db.flush() {
                    Ok(()) => must.extend(since_durable.drain(..)),
                    Err(_) => clean = false,
                },
                4 => {
                    // Compaction rewrites files but never changes which rows
                    // are visible.
                    let before = visible(&db);
                    let res = db.compact();
                    if res.is_err() {
                        clean = false;
                    }
                    let after = visible(&db);
                    if may_fill && o.max_disk_bytes.is_some() {
                        // A full disk may make the flusher delete old files
                        // meanwhile (below).
                        assert!(after.is_subset(&before), "compaction added rows");
                    } else {
                        assert_eq!(after, before, "compaction changed the visible rows");
                    }
                }
                2 | 3 => {
                    let res = if rng.below(2) == 0 {
                        let hi = attempted.values().map(|v| v.0).max().unwrap_or(0);
                        db.drop_before(rng.below(hi + 1))
                    } else {
                        db.apply_retention()
                    };
                    // Acked rows were visible before; the ones missing now were
                    // deleted (or, if the drop failed, may have been).
                    let visible = visible(&db);
                    must.retain(|id| visible.contains(id));
                    since_durable.retain(|id| visible.contains(id));
                    if res.is_err() {
                        clean = false;
                    } else if clean {
                        gone.extend(attempted.keys().filter(|id| !visible.contains(id)));
                    }
                }
                _ => {
                    b.clear();
                    let n = 1 + rng.below(8);
                    let ids: Vec<u64> = (0..n).map(|k| next_id + k).collect();
                    next_id += n;
                    for &id in &ids {
                        let (ts, src, body) = row(id, &mut rng);
                        b.push(ts, &src, (id % 7) as u8, &body).unwrap();
                        if id % 3 != 0 {
                            b.field("id", id as i64).unwrap();
                            b.field("tag", if id % 2 == 0 { "even" } else { "odd" }).unwrap();
                        }
                        attempted.insert(id, (ts, src));
                    }
                    let d = match rng.below(3) {
                        0 => Durability::Buffered,
                        1 => Durability::Written,
                        _ => Durability::Synced,
                    };
                    match db.write_with(&b, d) {
                        Ok(()) if d == Durability::Synced => {
                            must.extend(since_durable.drain(..));
                            must.extend(ids);
                        }
                        Ok(()) => since_durable.extend(ids),
                        Err(_) => clean = false,
                    }
                }
            }
        }
        if fills && rng.below(2) == 0 {
            // With space again everything works, without reopening.
            env.set_faults(Faults::default());
            db.flush().unwrap();
            must.extend(since_durable.drain(..));
            b.clear();
            let (ts, src, body) = row(next_id, &mut rng);
            b.push(ts, &src, (next_id % 7) as u8, &body).unwrap();
            if !next_id.is_multiple_of(3) {
                b.field("id", next_id as i64).unwrap();
                b.field("tag", if next_id.is_multiple_of(2) { "even" } else { "odd" }).unwrap();
            }
            attempted.insert(next_id, (ts, src));
            db.write_with(&b, Durability::Synced).unwrap();
            must.insert(next_id);
            next_id += 1;
            if o.max_disk_bytes.is_some() {
                let visible = visible(&db);
                must.retain(|id| visible.contains(id));
            }
            check(&db, &attempted, &must, &gone);
        }
        if may_fill && o.max_disk_bytes.is_some() {
            // With a size limit, a full disk also makes the flusher delete
            // the oldest files by itself. Let a pass under way finish (they
            // run one at a time) and see what is left.
            env.set_faults(Faults { write_error: 1.0, sync_error: 1.0, ..Faults::default() });
            let _ = db.apply_retention();
            let visible = visible(&db);
            must.retain(|id| visible.contains(id));
        }
        // Power loss: stop all I/O first so nothing the dying process does
        // afterwards reaches the disk, then lose everything unsynced.
        env.set_faults(Faults { read_error: 1.0, write_error: 1.0, sync_error: 1.0, ..Faults::default() });
        match rng.below(2) {
            0 => env.crash(),
            _ => env.crash_keeping_names(),
        }
        drop(db);
        env.set_faults(Faults::default());
        since_durable.clear();
    }
    let db = Talus::open_with(env, &dir, o).unwrap();
    check(&db, &attempted, &must, &gone);
}

fn visible(db: &Talus<SimEnv>) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let mut s = db.scanner();
    db.scan(&Query::all(), &mut s, |r| {
        out.insert(id_of(r.body));
        true
    })
    .unwrap();
    out
}

fn check(
    db: &Talus<SimEnv>,
    attempted: &BTreeMap<u64, (u64, Vec<u8>)>,
    must: &BTreeSet<u64>,
    gone: &BTreeSet<u64>,
) {
    let mut seen = BTreeSet::new();
    let mut last = 0u64;
    let mut s = db.scanner();
    db.scan(&Query::all(), &mut s, |r| {
        let id = id_of(r.body);
        assert!(r.ts >= last, "time order");
        last = r.ts;
        assert!(seen.insert(id), "row {id} returned twice");
        assert!(!gone.contains(&id), "deleted row {id} came back");
        let (ts, src) = attempted.get(&id).unwrap_or_else(|| panic!("row {id} was never written"));
        assert_eq!((r.ts, r.source), (*ts, src.as_slice()), "row {id} changed");
        assert_eq!(r.severity, (id % 7) as u8);
        let want = (!id.is_multiple_of(3)).then_some(talus::Value::Int(id as i64));
        assert_eq!(r.fields.get("id"), want, "row {id} fields");
        true
    })
    .unwrap();
    // Filters see the same fields.
    let f = talus::field("tag").eq("even") & talus::field("id").lt(1_000_000);
    let mut n = 0u64;
    db.scan(&Query::all().filter(&f), &mut s, |r| {
        let id = id_of(r.body);
        assert!(id.is_multiple_of(2) && !id.is_multiple_of(3), "row {id} should not match");
        n += 1;
        true
    })
    .unwrap();
    assert_eq!(n, seen.iter().filter(|&&id| id % 2 == 0 && id % 3 != 0).count() as u64, "filtered rows");
    let lost: Vec<_> = must.difference(&seen).take(5).collect();
    assert!(lost.is_empty(), "durable rows lost: {lost:?}");

    // Aggregations over the recovered files count the same rows, by source
    // and severity too.
    let mut a = db.aggregator();
    db.aggregate(&talus::Aggregate::count(Query::all()), &mut a).unwrap();
    assert_eq!(a.buckets().map(|b| b.count).sum::<u64>(), seen.len() as u64, "aggregate count");
    let mut by_sev = [0u64; 7];
    for id in &seen {
        by_sev[(id % 7) as usize] += 1;
    }
    db.aggregate(&talus::Aggregate::count(Query::all()).by_severity(), &mut a).unwrap();
    for b in a.buckets() {
        let talus::Key::Severity(s) = b.key else { panic!("severity key") };
        assert_eq!(b.count, by_sev[s as usize], "severity {s}");
    }
    let mut by_src: BTreeMap<&[u8], u64> = BTreeMap::new();
    for id in &seen {
        *by_src.entry(attempted[id].1.as_slice()).or_default() += 1;
    }
    db.aggregate(&talus::Aggregate::count(Query::all()).by_source(), &mut a).unwrap();
    let got: BTreeMap<&[u8], u64> = a
        .buckets()
        .map(|b| match b.key {
            talus::Key::Source(s) => (s, b.count),
            _ => panic!("source key"),
        })
        .collect();
    assert_eq!(got, by_src, "counts by source");
}

#[test]
fn fixed_seeds() {
    for seed in 0..20 {
        run(seed);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]
    #[test]
    fn random_seeds(seed: u64) {
        run(seed);
    }
}

#[test]
#[ignore]
fn one_seed() {
    let seed: u64 = std::env::var("SEED").unwrap().parse().unwrap();
    run(seed);
}
