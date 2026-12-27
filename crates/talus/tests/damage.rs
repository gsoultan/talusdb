#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Damaged data files: what is readable stays readable, what is not is
//! reported, and nothing is made worse.

use std::path::{Path, PathBuf};

use talus::{
    Aggregate, Aggregator, Env, Filter, Options, Query, ScanStats, SimEnv, Talus, WriteBatch, field, phrase,
    text,
};
use talus_env::{File, OpenMode};

const FILES: u64 = 4;
const PER_FILE: u64 = 400;
const BLOCK: u64 = 50;

fn opts(skip_damaged: bool) -> Options {
    Options {
        shards: 1,
        block_rows: BLOCK as usize,
        background_compaction: false,
        compaction_max_small_files: 2,
        templates_after: None,
        buffer_rows: 4096,
        buffer_bytes: 1 << 20,
        wal: talus::WalOptions { segment_size: 1 << 20, recycle: 0, buffer_capacity: 4 << 10 },
        token_sets_on_flush: true,
        skip_damaged,
        ..Options::default()
    }
}

fn open(env: &SimEnv, skip: bool) -> talus::Result<Talus<SimEnv>> {
    Talus::open_with(env.clone(), Path::new("/db"), opts(skip))
}

/// `FILES` files of `PER_FILE` rows; the row at time `t` says so.
fn build() -> SimEnv {
    let env = SimEnv::new(7);
    let db = open(&env, true).unwrap();
    let mut b = WriteBatch::new();
    for f in 0..FILES {
        b.clear();
        for t in f * PER_FILE..(f + 1) * PER_FILE {
            let n = i64::try_from(t).unwrap();
            b.push(t, b"svc", 3, format!("row {t} says hello").as_bytes()).unwrap();
            b.field("n", n).unwrap();
        }
        db.write(&b).unwrap();
        db.flush().unwrap();
    }
    db.close().unwrap();
    env
}

fn files(env: &SimEnv) -> Vec<PathBuf> {
    let mut v = Vec::new();
    env.list(Path::new("/db/data"), &mut v).unwrap();
    v.sort();
    v
}

fn flip(env: &SimEnv, path: &Path, at: u64, bit: u8) {
    let f = env.open(path, OpenMode::ReadWrite).unwrap();
    let mut b = [0u8];
    f.read_exact_at(&mut b, at).unwrap();
    b[0] ^= 1 << bit;
    f.write_all_at(&b, at).unwrap();
    f.sync_data().unwrap();
}

fn scan(db: &Talus<SimEnv>, flt: Option<&Filter>) -> talus::Result<(Vec<u64>, ScanStats)> {
    let mut q = Query::all();
    if let Some(f) = flt {
        q = q.filter(f);
    }
    let mut out = Vec::new();
    let st = db.scan(&q, &mut db.scanner(), |r| {
        assert_eq!(r.body, format!("row {} says hello", r.ts).as_bytes(), "a wrong row came back");
        out.push(r.ts);
        true
    })?;
    Ok((out, st))
}

fn count(db: &Talus<SimEnv>, flt: Option<&Filter>) -> talus::Result<(u64, u64)> {
    let mut q = Query::all();
    if let Some(f) = flt {
        q = q.filter(f);
    }
    let mut a = Aggregator::new();
    let st = db.aggregate(&Aggregate::count(q), &mut a)?;
    Ok((a.buckets().map(|b| b.count).sum(), st.damaged_blocks))
}

#[test]
fn one_bad_block_costs_only_its_rows() {
    let env = build();
    let paths = files(&env);
    // Inside the first block of the second file.
    flip(&env, &paths[1], 40, 3);

    let db = open(&env, true).unwrap();
    assert!(db.health().damaged.is_empty(), "nothing has read it yet");
    let (rows, st) = scan(&db, None).unwrap();
    let want: Vec<u64> =
        (0..FILES * PER_FILE).filter(|t| !(PER_FILE..PER_FILE + BLOCK).contains(t)).collect();
    assert_eq!(rows, want);
    assert_eq!(st.damaged_blocks, 1);
    let h = db.health();
    assert_eq!(h.damaged.len(), 1);
    assert_eq!(h.damaged[0].path, paths[1]);
    assert_eq!((h.damaged[0].blocks, h.damaged[0].rows), (1, Some(BLOCK)));
    // Counts may need less of the block, or none of it.
    let (n, bad) = count(&db, Some(&text("hello"))).unwrap();
    assert_eq!(n + bad * BLOCK, FILES * PER_FILE);

    // Compaction goes on around it, and does not touch it.
    assert!(db.compact().unwrap() > 0);
    assert!(files(&env).contains(&paths[1]));
    assert_eq!(files(&env).len(), 2);
    assert_eq!(scan(&db, None).unwrap().0, want);
    // Time-based deletion still works on it.
    db.drop_before(FILES * PER_FILE).unwrap();
    assert!(files(&env).is_empty());
    assert!(db.health().damaged.is_empty());
}

#[test]
fn compaction_finds_the_damage_itself() {
    let env = build();
    let paths = files(&env);
    flip(&env, &paths[2], 40, 0);
    let db = open(&env, true).unwrap();
    assert!(db.compact().unwrap() > 0);
    assert_eq!(files(&env).len(), 2);
    assert!(files(&env).contains(&paths[2]));
    assert_eq!(db.health().damaged[0].path, paths[2]);
    assert_eq!(scan(&db, None).unwrap().0.len() as u64, FILES * PER_FILE - BLOCK);
}

#[test]
fn an_unreadable_or_missing_file_does_not_stop_opening() {
    for missing in [false, true] {
        let env = build();
        let paths = files(&env);
        if missing {
            env.remove(&paths[0]).unwrap();
            env.sync_dir(Path::new("/db/data")).unwrap();
        } else {
            let len = env.open(&paths[0], OpenMode::Read).unwrap().len().unwrap();
            flip(&env, &paths[0], len - 20, 1);
        }
        // Reported on every open, and never deleted.
        for _ in 0..2 {
            let db = open(&env, true).unwrap();
            let h = db.health();
            assert_eq!(h.damaged.len(), 1);
            assert_eq!((&h.damaged[0].path, h.damaged[0].rows), (&paths[0], None));
            assert_eq!(scan(&db, None).unwrap().0, (PER_FILE..FILES * PER_FILE).collect::<Vec<_>>());
            db.compact().unwrap();
            assert_eq!(files(&env).contains(&paths[0]), !missing);
            db.close().unwrap();
        }
        assert!(open(&env, false).unwrap_err().is_damage());
    }
}

#[test]
fn strict_mode_fails_queries() {
    let env = build();
    flip(&env, &files(&env)[1], 40, 3);
    let db = open(&env, false).unwrap();
    assert!(scan(&db, None).unwrap_err().is_damage());
    assert_eq!(db.health().damaged.len(), 1);
}

/// A flipped bit anywhere: the database opens, no query fails, no wrong row
/// comes back, and a missing row is always accounted for.
#[test]
fn any_flipped_bit_is_contained() {
    let (unopened, lost) = std::thread::scope(|s| {
        let lanes: Vec<_> = (0..4).map(|k| s.spawn(move || flips(k, 4))).collect();
        lanes.into_iter().map(|h| h.join().unwrap()).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    });
    assert!(unopened > 0 && lost > 0, "the test must reach both kinds of damage");
}

/// Flips every `step`th chosen bit from the `from`th on. Returns how often a
/// file could not be opened, and how many blocks could not be read.
fn flips(from: u64, step: usize) -> (u64, u64) {
    let clean = build();
    let paths = files(&clean);
    let len = clean.open(&paths[1], OpenMode::Read).unwrap().len().unwrap();
    let all = FILES * PER_FILE;
    let (mut unopened, mut lost) = (0, 0);
    for i in (from..150u64).step_by(step) {
        // Evenly over the file, then densely over its last bytes.
        let at = if i < 100 { len * i / 100 } else { len - 1 - (i - 100) * 3 };
        let env = build();
        flip(&env, &paths[1], at, (i % 8) as u8);
        let db = match open(&env, true) {
            Ok(db) => db,
            // The version byte: this may be a newer, healthy file.
            Err(talus::Error::Format(e)) => {
                assert!(matches!(e, talus_format::Error::UnsupportedVersion(_)), "byte {at}: {e}");
                continue;
            }
            Err(e) => panic!("byte {at}: {e}"),
        };
        let n = field("n").ge(0);
        let hello = text("hello");
        for flt in [None, Some(&n), Some(&hello)] {
            let (rows, st) = scan(&db, flt).unwrap_or_else(|e| panic!("byte {at}: {e}"));
            let (cnt, bad) = count(&db, flt).unwrap_or_else(|e| panic!("byte {at}: {e}"));
            let whole = db.health().damaged.iter().any(|d| d.rows.is_none());
            let gone = if whole { PER_FILE } else { st.damaged_blocks * BLOCK };
            assert_eq!(rows.len() as u64 + gone, all, "byte {at}, {flt:?}: rows lost without a word");
            let gone = if whole { PER_FILE } else { bad * BLOCK };
            assert_eq!(cnt + gone, all, "byte {at}, {flt:?}: counts lost without a word");
            unopened += u64::from(whole);
            lost += st.damaged_blocks;
        }
        db.compact().unwrap_or_else(|e| panic!("byte {at}: {e}"));
    }
    (unopened, lost)
}

/// Pages that say which words and ids a file holds are only a shortcut:
/// damaged ones slow lookups down and lose nothing.
#[test]
fn damaged_lookup_pages_lose_no_row() {
    let clean = build();
    let paths = files(&clean);
    let len = clean.open(&paths[1], OpenMode::Read).unwrap().len().unwrap();
    // Every 7th byte of the file, so also bytes of the pages.
    let mut kept_whole = 0;
    std::thread::scope(|s| {
        let lanes: Vec<_> = (0..4u64)
            .map(|k| {
                let paths = &paths;
                s.spawn(move || {
                    let mut kept_whole = 0;
                    for at in (k * 7..len).step_by(4 * 7) {
                        let env = build();
                        flip(&env, &paths[1], at, (at % 8) as u8);
                        let Ok(db) = open(&env, true) else { continue };
                        let t = PER_FILE + at % PER_FILE;
                        let f = phrase(format!("row {t} says"));
                        let (rows, st) = scan(&db, Some(&f)).unwrap();
                        if rows == [t] {
                            kept_whole += 1;
                        } else {
                            // Lost with its block or file, and said so.
                            let whole = db.health().damaged.iter().any(|d| d.rows.is_none());
                            assert!(
                                whole || st.damaged_blocks == 1,
                                "byte {at}: row {t} lost without a word"
                            );
                        }
                    }
                    kept_whole
                })
            })
            .collect();
        for l in lanes {
            kept_whole += l.join().unwrap();
        }
    });
    assert!(kept_whole > 100);
}
