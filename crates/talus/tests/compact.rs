//! Compaction works on several threads; what it writes must not depend on
//! how many.

#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::path::Path;
use std::time::Duration;

use talus::{Env, Options, Query, SimEnv, Talus, WriteBatch};
use talus_testkit::{LogGen, Rng};

/// Writes `files` data files whose times overlap as `spread` says, merges
/// them on `threads` threads, and returns the data files and their rows.
fn compacted(o: Options, files: u64, spread: u64, threads: usize) -> (Vec<Vec<u8>>, Vec<String>) {
    let env = SimEnv::new(7);
    let dir = Path::new("/db");
    let db = Talus::open_with(env.clone(), dir, o).unwrap();
    let mut rng = Rng::new(files + spread);
    let mut gen_ = LogGen::new(3, 9);
    let mut body = Vec::new();
    let mut b = WriteBatch::new();
    let mut n = 0u64;
    for f in 0..files {
        b.clear();
        for i in 0..rng.below(400) + 1 {
            let r = gen_.next_into(&mut body);
            // Plenty of equal timestamps, also across files.
            let ts = 1000 + (f * spread + i) / 3 * 10;
            b.push(ts, format!("s{}", r.source).as_bytes(), r.severity, &body).unwrap();
            b.field("n", n as i64).unwrap();
            if rng.chance(0.5) {
                b.field("host", format!("h{}", rng.below(5)).as_str()).unwrap();
            }
            // First seen in a late file, so ids are added while merging.
            if f > files / 2 {
                b.field("trace_id", format!("t{}", n / 3).as_str()).unwrap();
            }
            n += 1;
        }
        db.write(&b).unwrap();
        db.flush().unwrap();
    }
    let (_, before) = rows(&db);
    looma::with_max_threads(threads, || while db.compact().unwrap() > 0 {});
    assert_eq!(db.stats().file_rows, n);
    let (listed, mut after) = rows(&db);
    let (mut a, mut b) = (before, after.clone());
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b, "compaction changed the rows");
    let mut names = Vec::new();
    env.list(&dir.join("data"), &mut names).unwrap();
    names.sort();
    let data = names.iter().map(|f| env.read_file(f).unwrap()).collect();
    after.push(listed.to_string());
    (data, after)
}

fn rows(db: &Talus<SimEnv>) -> (u64, Vec<String>) {
    let mut s = db.scanner();
    let mut out = Vec::new();
    let mut n = 0;
    db.scan(&Query::all(), &mut s, |r| {
        n += 1;
        out.push(format!(
            "{} {:?} {} {:?} {:?} {:?} {:?}",
            r.ts,
            r.source,
            r.severity,
            r.body,
            r.fields.get("n"),
            r.fields.get("host"),
            r.fields.get("trace_id")
        ));
        true
    })
    .unwrap();
    (n, out)
}

fn opts() -> Options {
    Options {
        shards: 1,
        background_compaction: false,
        compaction_max_small_files: 3,
        block_rows: 64,
        templates_after: Some(Duration::ZERO),
        ..Options::default()
    }
}

#[test]
fn merged_files_do_not_depend_on_the_thread_count() {
    for series in [None, Some(&["host"] as &[&str])] {
        for block_rows in [3, 50, 5000] {
            // Files one after the other, half overlapping, all at once.
            for spread in [400, 130, 0] {
                let o = Options { block_rows, series_fields: series, ..opts() };
                let one = compacted(o, 7, spread, 1);
                let three = compacted(o, 7, spread, 3);
                assert!(one == three, "{series:?} {block_rows} {spread}: 3 threads differ");
            }
        }
    }
}
