#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing)]
//! Ingest and scan throughput on the real disk.
//!
//! `cargo bench -p talus --bench ingest`. Environment variables:
//! `TALUS_BENCH_DIR` (default: the system temp dir), `TALUS_BENCH_ROWS`
//! (default 2,000,000) and `TALUS_BENCH_THREADS` (default 1,4).
//! For a head-to-head against RocksDB and Pebble see `bench/race`.

use std::time::Instant;

use talus::{Durability, Options, Query, Talus, WriteBatch};
use talus_testkit::LogGen;

fn env_or<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

fn main() {
    let rows: usize = env_or("TALUS_BENCH_ROWS", 2_000_000);
    let threads: Vec<usize> = std::env::var("TALUS_BENCH_THREADS")
        .unwrap_or_else(|_| "1,4".into())
        .split(',')
        .filter_map(|t| t.parse().ok())
        .collect();
    let base = std::env::var("TALUS_BENCH_DIR").map_or_else(|_| std::env::temp_dir(), Into::into);
    // Pre-generate so generation cost is not measured.
    let mut g = LogGen::new(7, 50);
    let mut body = Vec::new();
    let data: Vec<(u64, String, u8, Vec<u8>)> = (0..rows)
        .map(|_| {
            let r = g.next_into(&mut body);
            (r.ts, format!("svc-{:02}", r.source), r.severity, body.clone())
        })
        .collect();
    let raw: usize = data.iter().map(|r| r.3.len()).sum();
    println!("{rows} rows, {:.1} MiB of log lines", raw as f64 / (1 << 20) as f64);
    for &t in &threads {
        for d in [Durability::Buffered, Durability::Written] {
            let dir = base.join(format!("talus-bench-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let db = Talus::open_with(
                talus::RealEnv::new(),
                &dir,
                Options { durability: d, ..Options::default() },
            )
            .unwrap();
            let t0 = Instant::now();
            std::thread::scope(|s| {
                for k in 0..t {
                    let db = &db;
                    let data = &data;
                    s.spawn(move || {
                        let mut b = WriteBatch::with_capacity(256 << 10);
                        for chunk in data.chunks(1000).skip(k).step_by(t) {
                            b.clear();
                            for (ts, src, sev, body) in chunk {
                                b.push(*ts, src.as_bytes(), *sev, body).unwrap();
                            }
                            db.write(&b).unwrap();
                        }
                    });
                }
            });
            let ingest = t0.elapsed().as_secs_f64();
            db.flush().unwrap();
            let all = t0.elapsed().as_secs_f64();
            let mut s = db.scanner();
            let t1 = Instant::now();
            let st = db.scan(&Query::all(), &mut s, |_| true).unwrap();
            let scan = t1.elapsed().as_secs_f64();
            let st2 = db.stats();
            let disk: u64 = std::fs::read_dir(dir.join("data"))
                .unwrap()
                .map(|e| e.unwrap().metadata().unwrap().len())
                .sum();
            println!(
                "threads {t:2} {d:?}: ingest {:.2} M rows/s ({:.0} MiB/s), with flush {:.2} M rows/s; \
                 full scan {:.1} M rows/s; {} files, {:.1} B/row on disk",
                rows as f64 / ingest / 1e6,
                raw as f64 / ingest / (1 << 20) as f64,
                rows as f64 / all / 1e6,
                st.rows as f64 / scan / 1e6,
                st2.files,
                disk as f64 / rows as f64,
            );
            db.close().unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
