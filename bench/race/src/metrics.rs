//! Metrics race against Prometheus (BENCHMARKS.md, "Metrics against
//! Prometheus").
//!
//! ```text
//! talus-race metrics <out dir> <threads>
//! ```
//!
//! One day of samples every 10 seconds from 200 hosts and 5 metrics (1,000
//! series, 8.64 M samples), ending at the last whole hour. TalusDB stores a
//! sample as a row: the host as its source, and fields `metric` (the name)
//! and `value` (an integer). The same samples go to `<out dir>/metrics.om`
//! (OpenMetrics, for `promtool tsdb create-blocks-from openmetrics`) with
//! the time range in `<out dir>/params.json`; `others/prometheus.py` loads
//! them and runs the same queries in PromQL.
//!
//! Samples sit 5 s past each 10 s step, so a PromQL window `(t - 1m, t]`
//! and a TalusDB window `[t - 1m, t)` hold the same samples. Each query
//! reports (n, sum), compared across engines:
//!
//! - `last`: the newest `cpu` sample of one host (1, its value);
//! - `series_per_min`: `cpu` of one host summed per minute (minutes, sum);
//! - `sum_by_host`: `requests` summed per host over the day (hosts, sum);
//! - `max_per_5min`: the largest `cpu` of any host per 5 minutes
//!   (windows, sum of the maxima);
//! - `total_per_min`: `requests` of all hosts summed per minute
//!   (minutes, sum).

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::time::Instant;

use talus::{Aggregate, Query, Talus, WriteBatch, field, source_is};

use crate::{SEC, Times, best, cpu_secs, dir_bytes, ingest, mix, report};

const HOSTS: u64 = 200;
const METRICS: [&str; 5] = ["cpu", "mem", "requests", "errors", "latency_p99"];
const STEP: u64 = 10 * SEC;
const OFFSET: u64 = 5 * SEC;
const SAMPLES_PER_SERIES: u64 = 24 * 360;
const MINUTE: u64 = 60 * SEC;
/// Samples per write batch: one step of every series.
const PER_STEP: u64 = HOSTS * METRICS.len() as u64;
pub(crate) const ONE_HOST: &[u8] = b"host-007";

fn host(h: u64) -> String {
    format!("host-{h:03}")
}

/// The value of metric `m` of host `h` at step `i`.
fn value(m: usize, h: u64, i: u64) -> i64 {
    let r = mix((h << 40) ^ ((m as u64) << 32) ^ i);
    let base = mix(h ^ 0xabcd) % 1000;
    let v = match m {
        0 => base * 2 + r % 2000,                   // cpu, millicores
        1 => 4000 + base * 8 + r % 512,             // mem, MB
        2 => 50 + base / 4 + r % 200,               // requests per 10 s
        3 => u64::from(r % 100 < 3) * (r >> 8) % 9, // errors per 10 s
        _ => 5 + (r % 1000) * (r % 1000) / 500,     // latency_p99, ms
    };
    v as i64
}

pub(crate) fn run(out: &Path, threads: usize) {
    std::fs::create_dir_all(out).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let hour = 3600 * SEC;
    let end = now / hour * hour;
    let start = end - SAMPLES_PER_SERIES * STEP;
    let rows = (SAMPLES_PER_SERIES * PER_STEP) as usize;
    let names: Vec<String> = (0..HOSTS).map(host).collect();

    // OpenMetrics for Prometheus, one family at a time.
    let t0 = Instant::now();
    let mut om =
        std::io::BufWriter::with_capacity(4 << 20, std::fs::File::create(out.join("metrics.om")).unwrap());
    let mut line = String::new();
    for (m, name) in METRICS.iter().enumerate() {
        writeln!(om, "# TYPE {name} gauge").unwrap();
        for (h, hn) in names.iter().enumerate() {
            for i in 0..SAMPLES_PER_SERIES {
                let ts = start + i * STEP + OFFSET;
                line.clear();
                let _ = writeln!(
                    line,
                    "{name}{{host=\"{hn}\"}} {} {}.{:03}",
                    value(m, h as u64, i),
                    ts / SEC,
                    ts % SEC / 1_000_000
                );
                om.write_all(line.as_bytes()).unwrap();
            }
        }
    }
    writeln!(om, "# EOF").unwrap();
    om.flush().unwrap();
    std::fs::write(
        out.join("params.json"),
        format!(
            "{{\"start_s\":{},\"end_s\":{},\"host\":\"{}\"}}\n",
            start / SEC,
            end / SEC,
            String::from_utf8_lossy(ONE_HOST)
        ),
    )
    .unwrap();
    eprintln!("metrics.om written in {:.1}s", t0.elapsed().as_secs_f64());

    // TalusDB: one batch per step, every series.
    let dir = out.join("talus");
    let _ = std::fs::remove_dir_all(&dir);
    let c0 = cpu_secs();
    // Series-ordered compaction (DESIGN.md 13.2.1) unless RACE_SERIES=0.
    let series = std::env::var("RACE_SERIES").map_or(true, |v| v != "0");
    let block_rows = std::env::var("RACE_BLOCK_ROWS").ok().and_then(|v| v.parse().ok()).unwrap_or(16 << 10);
    let opts =
        talus::Options { series_fields: series.then_some(&["metric"][..]), block_rows, ..talus::Options::default() };
    let db = Talus::open_with(talus::RealEnv::new(), &dir, opts).unwrap();
    let (ingest_s, ingest_cpu) = ingest(SAMPLES_PER_SERIES as usize, threads, |i| {
        thread_local!(static B: std::cell::RefCell<WriteBatch> = std::cell::RefCell::new(WriteBatch::with_capacity(256 << 10)));
        B.with(|b| {
            let mut b = b.borrow_mut();
            b.clear();
            let i = i as u64;
            let ts = start + i * STEP + OFFSET;
            for (h, hn) in names.iter().enumerate() {
                for (m, name) in METRICS.iter().enumerate() {
                    b.push(ts, hn.as_bytes(), 0, b"").unwrap();
                    b.field("metric", *name).unwrap();
                    b.field("value", value(m, h as u64, i)).unwrap();
                }
            }
            db.write(&b).unwrap();
        });
    });
    let t1 = Instant::now();
    db.flush().unwrap();
    let flush = t1.elapsed().as_secs_f64();
    // Compact until nothing is left to merge, as promtool's blocks are.
    while db.compact().unwrap() > 0 {}
    let total_cpu = cpu_secs() - c0;
    let t = Times { ingest: ingest_s, ingest_cpu, flush, total_cpu };

    let mut a = db.aggregator();
    let mut s = db.scanner();
    let cpu = field("metric").eq("cpu");
    let requests = field("metric").eq("requests");
    let one_cpu = source_is(ONE_HOST) & field("metric").eq("cpu");
    let agg_threads: usize = std::env::var("RACE_AGG_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut agg = |q: &Aggregate<'_>, pick: fn(&talus::Bucket<'_>) -> u64| {
        let st = if agg_threads == 0 {
            db.aggregate(q, &mut a).unwrap()
        } else {
            looma::with_max_threads(agg_threads, || db.aggregate(q, &mut a).unwrap())
        };
        std::hint::black_box(st);
        a.buckets().fold((0u64, 0u64), |(n, s), b| (n + 1, s + pick(&b)))
    };
    let sum = |b: &talus::Bucket<'_>| b.sum as u64;
    let max = |b: &talus::Bucket<'_>| b.max as u64;
    let range = Query::range(start, end);
    let q_series = Aggregate::count(range.filter(&one_cpu)).window(MINUTE).measure("value");
    let q_by_host = Aggregate::count(range.filter(&requests)).by_source().measure("value");
    let q_max = Aggregate::count(range.filter(&cpu)).window(5 * MINUTE).measure("value");
    let q_total = Aggregate::count(range.filter(&requests)).window(MINUTE).measure("value");
    let last = std::cell::RefCell::new(&mut s);
    let results = [
        (
            "last",
            best(|| {
                let mut v = (0, 0);
                db.scan(&range.filter(&one_cpu).newest_first().limit(1), &mut last.borrow_mut(), |r| {
                    if let Some(talus::Value::Int(x)) = r.fields.get(b"value") {
                        v = (1, x as u64);
                    }
                    false
                })
                .unwrap();
                v
            }),
        ),
        ("series_per_min", best_mut(|| agg(&q_series, sum))),
        ("sum_by_host", best_mut(|| agg(&q_by_host, sum))),
        ("max_per_5min", best_mut(|| agg(&q_max, max))),
        ("total_per_min", best_mut(|| agg(&q_total, sum))),
    ];
    let data = dir_bytes(&dir, Some("tsst"));
    let engine = if agg_threads == 1 { "talusdb-agg1t" } else { "talusdb" };
    report(engine, threads, rows, 0, &t, data, dir_bytes(&dir, None), &results);
}

/// [`best`] for a closure that needs `&mut`.
fn best_mut(mut f: impl FnMut() -> (u64, u64)) -> (f64, u64, u64) {
    let mut t = f64::MAX;
    let mut out = (0, 0);
    // RACE_RUNS: more runs, for profiling.
    let runs: usize = std::env::var("RACE_RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    for _ in 0..runs {
        let t0 = Instant::now();
        out = f();
        t = t.min(t0.elapsed().as_secs_f64());
    }
    (t, out.0, out.1)
}
