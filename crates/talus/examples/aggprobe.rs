//! Times aggregations on an existing database (profiling helper).
//!
//! `cargo run --release -p talus --example aggprobe -- <dir> [pattern...]`
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use std::time::Instant;

use talus::{Aggregate, Query, Talus};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let db = Talus::open(&args[1]).unwrap();
    let mut a = db.aggregator();
    for p in &args[2..] {
        for threads in [1, 4] {
            let agg = Aggregate::count(Query::all()).window(60_000_000_000).message(p);
            db.aggregate(&agg, &mut a).unwrap();
            let t = Instant::now();
            let st = looma::with_max_threads(threads, || db.aggregate(&agg, &mut a).unwrap());
            let n: u64 = a.buckets().map(|b| b.count).sum();
            println!("{threads}t {:>8.1} ms rows={n} {st:?} {p:?}", t.elapsed().as_secs_f64() * 1e3);
        }
    }
}
