#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Deterministic crash simulation (DESIGN.md 11.4): random writes, flushes,
//! syncs and injected I/O faults, then power loss at a random moment. After
//! every crash the database must reopen and hold
//!
//! * every row whose write was made durable (a `Synced` write, or any write
//!   followed by a successful `sync` or `flush`),
//! * no row that was never written, and
//! * no row twice,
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
    let o = opts(1 + rng.below(3) as usize, 20 + rng.below(100) as usize);
    // Every row ever attempted (id -> (ts, source)), and the ids that must survive.
    let mut attempted: BTreeMap<u64, (u64, Vec<u8>)> = BTreeMap::new();
    let mut must: BTreeSet<u64> = BTreeSet::new();
    let mut since_durable: Vec<u64> = Vec::new();
    let mut next_id = 0u64;
    let mut b = WriteBatch::new();

    for _epoch in 0..4 {
        let faulty = rng.below(3) == 0;
        let db = Talus::open_with(env.clone(), &dir, o).unwrap();
        check(&db, &attempted, &must);
        if faulty {
            env.set_faults(Faults {
                write_error: 0.01,
                sync_error: 0.01,
                capacity: if rng.below(2) == 0 { Some(200 << 10) } else { None },
                ..Faults::default()
            });
        }
        let ops = 50 + rng.below(250);
        for _ in 0..ops {
            match rng.below(20) {
                0 => {
                    if db.sync().is_ok() {
                        must.extend(since_durable.drain(..));
                    }
                }
                1 => {
                    if db.flush().is_ok() {
                        must.extend(since_durable.drain(..));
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
                        Err(_) => {}
                    }
                }
            }
        }
        // Power loss: stop all I/O first so nothing the dying process does
        // afterwards reaches the disk, then lose everything unsynced.
        env.set_faults(Faults { read_error: 1.0, write_error: 1.0, sync_error: 1.0, capacity: None });
        env.crash();
        drop(db);
        env.set_faults(Faults::default());
        since_durable.clear();
    }
    let db = Talus::open_with(env, &dir, o).unwrap();
    check(&db, &attempted, &must);
}

fn check(db: &Talus<SimEnv>, attempted: &BTreeMap<u64, (u64, Vec<u8>)>, must: &BTreeSet<u64>) {
    let mut seen = BTreeSet::new();
    let mut last = 0u64;
    let mut s = db.scanner();
    db.scan(&Query::all(), &mut s, |r| {
        let id = id_of(r.body);
        assert!(r.ts >= last, "time order");
        last = r.ts;
        assert!(seen.insert(id), "row {id} returned twice");
        let (ts, src) = attempted.get(&id).unwrap_or_else(|| panic!("row {id} was never written"));
        assert_eq!((r.ts, r.source), (*ts, src.as_slice()), "row {id} changed");
        assert_eq!(r.severity, (id % 7) as u8);
        true
    })
    .unwrap();
    let lost: Vec<_> = must.difference(&seen).take(5).collect();
    assert!(lost.is_empty(), "durable rows lost: {lost:?}");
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
