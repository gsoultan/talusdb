#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! No stalls: writes keep flowing while a long compaction runs. Compaction
//! holds no lock while it reads and writes files, so the slowest write
//! during it must be far shorter than the compaction itself.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use talus::{Durability, Options, RealEnv, Talus, WriteBatch};
use talus_testkit::LogGen;

#[test]
fn writes_do_not_stall_during_compaction() {
    let dir = std::env::temp_dir().join(format!("talus-latency-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let opts = Options {
        shards: 2,
        buffer_rows: 20_000,
        compaction_target_bytes: 1 << 40,
        compaction_max_small_files: 2,
        background_compaction: false, // only the compact() below
        ..Options::default()
    };
    let db = Talus::open_with(RealEnv::new(), &dir, opts).unwrap();
    let mut g = LogGen::new(3, 50);
    let mut body = Vec::new();
    let mut b = WriteBatch::with_capacity(128 << 10);
    let mut batch = |g: &mut LogGen, b: &mut WriteBatch| {
        b.clear();
        for _ in 0..500 {
            let r = g.next_into(&mut body);
            b.push(r.ts, format!("svc-{}", r.source).as_bytes(), r.severity, &body).unwrap();
        }
    };
    // Enough data that compaction takes seconds in either build.
    let load = if cfg!(debug_assertions) { 800 } else { 6000 };
    for _ in 0..load {
        batch(&mut g, &mut b);
        db.write(&b).unwrap();
    }
    db.flush().unwrap();
    assert!(db.stats().files >= 10);

    let done = AtomicBool::new(false);
    let (compact_time, latencies) = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let t0 = Instant::now();
            let n = db.compact().unwrap();
            done.store(true, Ordering::SeqCst);
            assert!(n > 0);
            t0.elapsed()
        });
        let mut lat = Vec::new();
        // A steady stream (not a flood: compact() would chase new files).
        while !done.load(Ordering::SeqCst) {
            batch(&mut g, &mut b);
            let t = Instant::now();
            db.write_with(&b, Durability::Written).unwrap();
            lat.push(t.elapsed());
            std::thread::sleep(Duration::from_millis(2));
        }
        (h.join().unwrap(), lat)
    });
    let max = latencies.iter().max().copied().unwrap_or_default();
    eprintln!("compaction {compact_time:?}, {} writes during it, slowest {max:?}", latencies.len());
    assert!(latencies.len() >= 20, "too few writes overlapped the compaction");
    assert!(max < compact_time / 4, "a write waited {max:?} during a {compact_time:?} compaction");
    drop(db);
    std::fs::remove_dir_all(&dir).unwrap();
}
