#![allow(missing_docs, clippy::unwrap_used)]
//! Group-commit throughput on the real file system.
//!
//! Run: `cargo bench -p talus-wal --bench wal`
//! Set `TALUS_BENCH_DIR` to put the log on a specific disk.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use talus_env::RealEnv;
use talus_wal::{Durability, Options, Wal};

fn dir() -> PathBuf {
    let base = std::env::var_os("TALUS_BENCH_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    base.join(format!("talus-wal-bench-{}", std::process::id()))
}

fn run(threads: usize, records: usize, size: usize, durability: Durability) {
    let d = dir();
    let _ = std::fs::remove_dir_all(&d);
    let wal = Arc::new(Wal::open(RealEnv, &d, Options::default()).unwrap());
    let per = records / threads;
    let start = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let wal = Arc::clone(&wal);
            s.spawn(move || {
                let p = vec![42u8; size];
                for _ in 0..per {
                    wal.append(&p, durability).unwrap();
                }
            });
        }
    });
    wal.flush(true).unwrap();
    let secs = start.elapsed().as_secs_f64();
    let st = wal.stats();
    println!(
        "{durability:?} threads={threads:>2} size={size}: {:>10.0} records/s  {:>7.1} MB/s  {:>6} syncs  {:>6.1} records/sync",
        st.records as f64 / secs,
        st.bytes as f64 / secs / 1e6,
        st.syncs,
        st.records as f64 / st.syncs.max(1) as f64,
    );
    drop(wal);
    let _ = std::fs::remove_dir_all(&d);
}

fn main() {
    for threads in [1, 4, 16, 64] {
        run(threads, 40_000.max(threads * 2_000), 200, Durability::Synced);
    }
    for threads in [1, 4] {
        run(threads, 2_000_000, 200, Durability::Written);
        run(threads, 2_000_000, 200, Durability::Buffered);
    }
}
