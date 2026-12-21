//! Times aggregations on an existing database (profiling helper).
//!
//! `cargo run --release -p talus --example aggprobe -- <dir> [pattern...]`
//! `cargo run --release -p talus --example aggprobe -- <dir> --text <needle>`
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use std::time::Instant;

use talus::{Aggregate, Query, Talus, field, text};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let db = Talus::open(&args[1]).unwrap();
    let mut a = db.aggregator();
    let time = |name: &str, agg: &Aggregate<'_>, a: &mut talus::Aggregator<talus::RealEnv>| {
        for threads in [1, 4] {
            db.aggregate(agg, a).unwrap();
            let mut best = f64::MAX;
            let mut st = None;
            for _ in 0..3 {
                let t = Instant::now();
                st = Some(looma::with_max_threads(threads, || db.aggregate(agg, a).unwrap()));
                best = best.min(t.elapsed().as_secs_f64() * 1e3);
            }
            let n: u64 = a.buckets().map(|b| b.count).sum();
            println!("{threads}t {best:>8.1} ms rows={n} {st:?} {name}");
        }
    };
    if args.get(2).map(String::as_str) == Some("--text") {
        let t = text(&args[3]);
        time("text", &Aggregate::count(Query::all().filter(&t)), &mut a);
        let f = field("status").ge(0);
        time("field only", &Aggregate::count(Query::all().filter(&f)), &mut a);
        return;
    }
    if args.get(2).map(String::as_str) == Some("--groups") {
        time("by host", &Aggregate::count(Query::all()).by_field("host").measure("latency_ms"), &mut a);
        let f = field("status").ge(500);
        time("top hosts", &Aggregate::count(Query::all().filter(&f)).by_field("host").top(10), &mut a);
        time(
            "status per min",
            &Aggregate::count(Query::all()).window(60_000_000_000).by_field("status"),
            &mut a,
        );
        return;
    }
    for p in &args[2..] {
        let agg = Aggregate::count(Query::all()).window(60_000_000_000).message(p);
        time(p, &agg, &mut a);
    }
}
