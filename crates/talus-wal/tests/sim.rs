#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Crash and fault tests on the simulated disk.

use std::path::{Path, PathBuf};

use proptest::prelude::*;
use talus_env::{Faults, SimEnv};
use talus_wal::{Durability, Error, Lsn, Options, Wal, replay};

fn dir() -> PathBuf {
    PathBuf::from("/db/wal")
}

fn opts(segment_size: u64) -> Options {
    Options { segment_size, recycle: 2, buffer_capacity: 64 }
}

fn payload(i: u32, len: usize) -> Vec<u8> {
    let mut p = i.to_le_bytes().to_vec();
    p.resize(len.max(4), (i % 251) as u8);
    p
}

fn read_all(env: &SimEnv, dir: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    replay(env, dir, Lsn::default(), &mut Vec::new(), |_, p| {
        out.push(p.to_vec());
        Ok(())
    })
    .unwrap();
    out
}

#[test]
fn round_trip_across_segments_with_reuse() {
    let env = SimEnv::new(1);
    let wal = Wal::open(env.clone(), &dir(), opts(512)).unwrap();
    let mut all = Vec::new();
    for i in 0..500u32 {
        let p = payload(i, 10 + (i as usize % 40));
        wal.append(&p, Durability::Synced).unwrap();
        all.push(p);
        if i % 100 == 99 {
            // Pretend everything so far was flushed to data files.
            let keep = wal.current_segment();
            wal.release_before(keep).unwrap();
            all.clear();
        }
    }
    wal.close().unwrap();
    let st = wal.stats();
    assert!(st.rotations > 10, "{st:?}");
    assert!(st.reused > 0, "segments should be reused: {st:?}");
    // Records released earlier are gone; recycled files never replay stale data.
    let got = read_all(&env, &dir());
    assert!(got.ends_with(&all), "replay must end with the unreleased records");
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Append(usize, Durability),
    Flush,
    Release,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (1usize..120, prop_oneof![Just(Durability::Buffered), Just(Durability::Written), Just(Durability::Synced)])
            .prop_map(|(n, d)| Op::Append(n, d)),
        1 => Just(Op::Flush),
        1 => Just(Op::Release),
    ]
}

/// Runs ops; returns (records appended in order, how many were acknowledged as
/// synced, the first released record index).
fn run(env: &SimEnv, ops: &[Op], start: u32) -> (Vec<Vec<u8>>, usize, Result<(), Error>) {
    let wal = match Wal::open(env.clone(), &dir(), opts(400)) {
        Ok(w) => w,
        Err(e) => return (Vec::new(), 0, Err(e)),
    };
    let mut appended = Vec::new();
    let mut synced = 0;
    for (i, op) in ops.iter().enumerate() {
        let r = match *op {
            Op::Append(n, d) => {
                let p = payload(start + i as u32, n);
                let r = wal.append(&p, d);
                if r.is_ok() || !matches!(r, Err(Error::BadRecordSize)) {
                    appended.push(p);
                }
                if r.is_ok() && d == Durability::Synced {
                    synced = appended.len();
                }
                r.map(|_| ())
            }
            Op::Flush => {
                let r = wal.flush(true);
                if r.is_ok() {
                    synced = appended.len();
                }
                r
            }
            Op::Release => Ok(()),
        };
        if let Err(e) = r {
            if e == Error::Io(std::io::ErrorKind::StorageFull) {
                // Not fatal, but the record may or may not have been kept.
                return (appended, synced, Err(e));
            }
            // After any other error the log must refuse more writes.
            assert!(matches!(wal.append(b"x", Durability::Written), Err(Error::Poisoned(_))));
            return (appended, synced, Err(e));
        }
    }
    (appended, synced, Ok(()))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..ProptestConfig::default() })]

    /// After a crash, replay returns exactly a prefix of what was appended,
    /// and that prefix includes every record acknowledged as synced. Then the
    /// log can be reopened and appended to, and the same holds again.
    #[test]
    fn crash_recovery(seed: u64, ops1 in proptest::collection::vec(op(), 1..60), ops2 in proptest::collection::vec(op(), 1..30)) {
        let env = SimEnv::new(seed);
        let (a1, s1, r1) = run(&env, &ops1, 0);
        prop_assert!(r1.is_ok());
        env.crash();
        let got1 = read_all(&env, &dir());
        prop_assert!(got1.len() >= s1, "lost synced records: got {} want >= {}", got1.len(), s1);
        prop_assert_eq!(&got1[..], &a1[..got1.len()]);

        let (a2, s2, r2) = run(&env, &ops2, 10_000);
        prop_assert!(r2.is_ok());
        env.crash();
        let got2 = read_all(&env, &dir());
        let mut want = got1.clone();
        want.extend(a2.iter().cloned());
        prop_assert!(got2.len() >= got1.len() + s2);
        prop_assert_eq!(&got2[..], &want[..got2.len()]);
    }

    /// With random I/O failures: every operation either succeeds or poisons
    /// the log, and after a crash nothing acknowledged as synced is lost and
    /// nothing unexpected appears.
    #[test]
    fn faults_never_lose_acknowledged_records(seed: u64, ops in proptest::collection::vec(op(), 1..80)) {
        let env = SimEnv::new(seed);
        env.set_faults(Faults { write_error: 0.03, sync_error: 0.03, ..Faults::default() });
        let (appended, synced, _) = run(&env, &ops, 0);
        env.set_faults(Faults::default());
        env.crash();
        let got = read_all(&env, &dir());
        prop_assert!(got.len() >= synced, "lost synced records: got {} want >= {}", got.len(), synced);
        prop_assert!(got.len() <= appended.len());
        prop_assert_eq!(&got[..], &appended[..got.len()]);
    }

    /// A full disk is reported as an error, never a panic or a lost
    /// acknowledged record.
    #[test]
    fn disk_full(seed: u64, cap in 200u64..3000, ops in proptest::collection::vec(op(), 1..80)) {
        let env = SimEnv::new(seed);
        env.set_faults(Faults { capacity: Some(cap), ..Faults::default() });
        let (appended, synced, _) = run(&env, &ops, 0);
        env.crash();
        let got = read_all(&env, &dir());
        prop_assert!(got.len() >= synced);
        prop_assert_eq!(&got[..], &appended[..got.len().min(appended.len())]);
    }
}

#[test]
fn rejects_bad_sizes() {
    let env = SimEnv::new(3);
    let wal = Wal::open(env, &dir(), opts(128)).unwrap();
    assert_eq!(wal.append(b"", Durability::Buffered), Err(Error::BadRecordSize));
    assert_eq!(wal.append(&[0; 100], Durability::Buffered), Err(Error::BadRecordSize));
    assert!(wal.append(&[0; 80], Durability::Synced).is_ok());
}

#[test]
fn replay_from_a_position_skips_earlier_records() {
    let env = SimEnv::new(4);
    let wal = Wal::open(env.clone(), &dir(), opts(300)).unwrap();
    let mut lsns = Vec::new();
    for i in 0..50u32 {
        lsns.push(wal.append(&payload(i, 20), Durability::Synced).unwrap());
    }
    let from = lsns[30];
    let mut got = Vec::new();
    replay(&env, &dir(), from, &mut Vec::new(), |lsn, p| {
        got.push((lsn, p.to_vec()));
        Ok(())
    })
    .unwrap();
    assert_eq!(got.len(), 20);
    assert_eq!(got[0], (from, payload(30, 20)));
}

#[test]
fn half_created_newest_segment_is_dropped_on_open() {
    use talus_env::{Env, File, OpenMode};
    let env = SimEnv::new(9);
    let wal = Wal::open(env.clone(), &dir(), opts(4096)).unwrap();
    wal.append(&payload(1, 20), Durability::Synced).unwrap();
    let seg = wal.current_segment();
    drop(wal);
    // A later segment whose creation failed before its header was written.
    let bad = dir().join(format!("{:020}.wal", seg + 1));
    let f = env.open(&bad, OpenMode::CreateNew).unwrap();
    f.write_all_at(&[0xAB; 64], 0).unwrap();
    f.sync_data().unwrap();
    env.sync_dir(&dir()).unwrap();
    // Opening starts a newer segment; replay afterwards must not call the
    // half-created one corruption.
    let wal = Wal::open(env.clone(), &dir(), opts(4096)).unwrap();
    wal.append(&payload(2, 20), Durability::Synced).unwrap();
    assert!(!env.exists(&bad));
    assert_eq!(read_all(&env, &dir()), vec![payload(1, 20), payload(2, 20)]);
}

#[test]
fn carries_on_after_a_full_disk() {
    let full = Faults { full: true, ..Faults::default() };
    let is_full = |e: Error| e == Error::Io(std::io::ErrorKind::StorageFull);
    for seed in 0..200u64 {
        let env = SimEnv::new(seed);
        let wal = Wal::open(env.clone(), &dir(), opts(400)).unwrap();
        let mut want = Vec::new();
        let mut undone = 0;
        for i in 0..60u32 {
            let p = payload(i, 10 + (seed as usize + i as usize * 7) % 60);
            if (i as u64 + seed) % 5 < 2 {
                env.set_faults(full);
                let before = wal.stats().records;
                match wal.append(&p, Durability::Synced) {
                    // Only zeros were missing, which the file holds already.
                    Ok(_) => {
                        assert!(p.ends_with(&[0]));
                        want.push(p);
                        env.set_faults(Faults::default());
                        continue;
                    }
                    Err(e) => assert!(is_full(e)),
                }
                assert!(wal.stats().records == before || wal.is_stalled());
                if wal.stats().records > before {
                    want.push(p);
                }
                // Buffered and taken back: must never show up.
                if let Ok(at) = wal.append(b"undo me", Durability::Buffered) {
                    assert!(is_full(wal.flush(true).unwrap_err()));
                    assert!(wal.undo(at, 7));
                    assert!(!wal.undo(at, 7));
                    undone += 1;
                }
                env.set_faults(Faults::default());
            } else {
                wal.append(&p, Durability::Synced).unwrap();
                assert!(!wal.is_stalled());
                want.push(p);
            }
        }
        wal.flush(true).unwrap();
        assert!(undone > 0);
        env.crash();
        assert_eq!(read_all(&env, &dir()), want, "seed {seed}");
    }
}

/// Segments are preallocated with zeros, so a write cut short by a full disk
/// can leave a complete record behind if only zeros are missing. A record
/// taken back must not come back from the dead.
#[test]
fn a_record_taken_back_is_never_replayed() {
    let dir = PathBuf::from("/wal");
    let mut taken_back = 0;
    for seed in 0..200 {
        let env = SimEnv::new(seed);
        let wal = Wal::open(env.clone(), &dir, opts(4096)).unwrap();
        wal.append(b"first", Durability::Synced).unwrap();
        env.set_faults(Faults { full: true, ..Faults::default() });
        let mut payload = [0u8; 64];
        payload[0] = 7;
        let at = wal.append(&payload, Durability::Buffered).unwrap();
        let undone = match wal.flush(true) {
            // All of it is there after all.
            Ok(()) => false,
            Err(e) => {
                assert_eq!(e, talus_wal::Error::Io(std::io::ErrorKind::StorageFull));
                assert!(wal.undo(at, payload.len()));
                true
            }
        };
        taken_back += u32::from(undone);
        // Whether or not the pages reached the disk before the power went.
        env.set_faults(Faults::default());
        if seed % 2 == 0 {
            wal.append(b"last", Durability::Synced).unwrap();
        }
        drop(wal);
        env.crash();
        let mut got = Vec::new();
        talus_wal::replay(&env, &dir, talus_wal::Lsn::default(), &mut Vec::new(), |_, p| {
            got.push(p.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(got.contains(&payload.to_vec()), !undone, "seed {seed}");
        assert_eq!(got.contains(&b"last".to_vec()), seed % 2 == 0, "seed {seed}");
    }
    assert!((1..200).contains(&taken_back), "the test must see both outcomes: {taken_back}");
}

/// Segments change over without waiting for the disk, so a power loss can
/// catch the end of one and the start of the next both unsynced. Over many
/// crashes: records come back as a prefix of each run, synced ones always, a
/// position never stands for two records, and released ones may only go.
#[test]
fn power_loss_between_segments() {
    use std::collections::BTreeMap;
    let (mut kept, mut dropped) = (0, 0);
    for seed in 0..400u64 {
        let env = SimEnv::new(seed);
        let mut rng = seed;
        let mut below = |n: u64| {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (rng >> 33) % n
        };
        let mut at: BTreeMap<Lsn, u32> = BTreeMap::new();
        let mut released = Lsn::default();
        let mut next = 0u32;
        let read = |from: Lsn| {
            let mut got = BTreeMap::new();
            replay(&env, &dir(), from, &mut Vec::new(), |lsn, p| {
                got.insert(lsn, u32::from_le_bytes([p[0], p[1], p[2], p[3]]));
                Ok(())
            })
            .unwrap();
            got
        };
        let mut last = BTreeMap::new();
        for _ in 0..6 {
            let wal = Wal::open(env.clone(), &dir(), opts(400)).unwrap();
            // Opening settles what the crash left, and changes no record.
            assert_eq!(read(released), last, "seed {seed}");
            let start = next;
            let mut synced = next;
            let mut run = Vec::new();
            for _ in 0..below(60) {
                let d = [Durability::Buffered, Durability::Written, Durability::Written, Durability::Synced]
                    [below(4) as usize];
                let lsn = wal.append(&payload(next, 5 + below(90) as usize), d).unwrap();
                assert!(at.insert(lsn, next).is_none(), "seed {seed}: {lsn:?} was used before");
                run.push((lsn, next));
                next += 1;
                if d == Durability::Synced {
                    synced = next;
                }
                match below(12) {
                    0 => wal.settle().unwrap(),
                    1 => {
                        let to = wal.current_segment();
                        wal.release_before(to).unwrap();
                        released = released.max(Lsn { segment: to, offset: 0 });
                    }
                    _ => {}
                }
            }
            drop(wal);
            match below(2) {
                0 => env.crash(),
                _ => env.crash_keeping_names(),
            }
            let got = read(released);
            assert!(got.iter().all(|(lsn, n)| at[lsn] == *n), "seed {seed}");
            let run: Vec<_> = run.into_iter().filter(|r| r.0 >= released).collect();
            let have = run.iter().take_while(|r| got.contains_key(&r.0)).count();
            assert_eq!(have, got.values().filter(|&&n| n >= start).count(), "seed {seed}: a gap");
            assert!(run.iter().skip(have).all(|r| r.1 >= synced), "seed {seed}: a synced record is gone");
            kept += have;
            dropped += run.len() - have;
            last = got;
        }
    }
    assert!(kept > 1000 && dropped > 1000, "{kept} kept, {dropped} dropped");
}
