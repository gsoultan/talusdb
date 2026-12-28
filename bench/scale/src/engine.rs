//! TalusDB: loads the rows step by step, and at each size measures ingest,
//! disk, memory, opening, and every query from a cold page cache and hot.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use talus::{Aggregate, Query, RealEnv, Talus, Value, WriteBatch, field, phrase, text};

use crate::data::{self, BATCH, ERR_HOST, MINUTE, SEC, params};

fn cpu_secs() -> f64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap();
    let f: Vec<&str> = s[s.rfind(')').unwrap() + 2..].split(' ').collect();
    (f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap()) / 100.0
}

/// A `kB` line of /proc/self/status, in MiB.
fn status_mb(key: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = s.lines().find(|l| l.starts_with(key)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() >> 10
}

fn written_bytes() -> u64 {
    let s = std::fs::read_to_string("/proc/self/io").unwrap();
    s.lines().find_map(|l| l.strip_prefix("write_bytes: ")).unwrap().parse().unwrap()
}

/// Starts a new peak for `VmHWM`.
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn drop_cache() -> bool {
    if std::env::var_os("SCALE_NO_DROP").is_some() {
        return false;
    }
    // Only clean pages are dropped.
    let _ = std::process::Command::new("sync").status();
    std::fs::write("/proc/sys/vm/drop_caches", "1").is_ok()
}

fn dir_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() { dir_bytes(&e.path()) } else { e.metadata().unwrap().len() }
        })
        .sum()
}

fn options() -> talus::Options {
    // By default nothing is old enough for the template tier: the row times
    // are fixed, so what the clock says must not change what is measured.
    let cold = std::env::var_os("SCALE_COLD").is_some();
    talus::Options { templates_after: cold.then_some(Duration::ZERO), ..talus::Options::default() }
}

fn name() -> &'static str {
    if std::env::var_os("SCALE_COLD").is_some() { "talusdb-cold" } else { "talusdb" }
}

fn open(dir: &Path) -> Talus {
    Talus::open_with(RealEnv::new(), dir, options()).unwrap()
}

/// Loads the rows up to each size in `steps`, measuring at each.
pub fn grow(dir: &Path, expect: &Path, steps: &[u64]) {
    let _ = std::fs::remove_dir_all(dir);
    let mut from = 0;
    let mut settled = 0.0;
    for &to in steps {
        load(dir, from, to, &mut settled);
        query_only(dir, &expect.join(format!("{to}.tsv")), to);
        from = to;
    }
}

fn load(dir: &Path, from: u64, to: u64, settled: &mut f64) {
    let db = open(dir);
    reset_peak();
    let (c0, w0, t0) = (cpu_secs(), written_bytes(), Instant::now());
    let written = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    let gen_ns = AtomicU64::new(0);
    std::thread::scope(|s| {
        // A line every 10 seconds: does the write speed hold?
        s.spawn(|| {
            let mut last = 0;
            for tick in 1u64.. {
                std::thread::sleep(Duration::from_millis(100));
                if done.load(Ordering::Relaxed) {
                    return;
                }
                if tick % 100 == 0 {
                    let n = written.load(Ordering::Relaxed);
                    let st = db.stats();
                    eprintln!(
                        "  {:>5}M rows, {:.2}M rows/s, {} files, rss {} MiB",
                        (from + n) / 1_000_000,
                        (n - last) as f64 / 10e6,
                        st.files,
                        status_mb("VmRSS")
                    );
                    last = n;
                }
            }
        });
        let init = || (WriteBatch::with_capacity(256 << 10), Vec::new());
        data::parallel(from / BATCH, to / BATCH, crate::threads(), init, |b, (wb, body)| {
            let t = Instant::now();
            wb.clear();
            data::batch(b, body, |r| {
                wb.push(r.ts, r.source, r.severity, r.body).unwrap();
                wb.field("status", r.status).unwrap();
                wb.field("host", &r.host).unwrap();
                wb.field("latency_ms", r.latency).unwrap();
                wb.field("trace_id", &r.trace).unwrap();
            });
            gen_ns.fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
            db.write(wb).unwrap();
            written.fetch_add(BATCH, Ordering::Relaxed);
        });
        done.store(true, Ordering::Relaxed);
    });
    let ingest = t0.elapsed().as_secs_f64();
    db.flush().unwrap();
    while db.compact().unwrap() > 0 {}
    let total = t0.elapsed().as_secs_f64();
    *settled += total;
    let rows = to - from;
    let st = db.stats();
    assert_eq!(st.file_rows + st.memory_rows, to);
    println!(
        "{{\"engine\":\"{}\",\"step\":\"load\",\"rows\":{to},\"loaded\":{rows},\"ingest_s\":{ingest:.2},\
         \"ingest_rows_per_s\":{:.0},\"generate_s_per_thread\":{:.2},\"settled_s\":{total:.2},\
         \"settled_rows_per_s\":{:.0},\"cpu_s\":{:.1},\"written_bytes\":{},\"peak_rss_mb\":{},\"files\":{},\
         \"data_bytes\":{},\"dir_bytes\":{},\"bytes_per_row\":{:.2}}}",
        name(),
        rows as f64 / ingest,
        gen_ns.load(Ordering::Relaxed) as f64 / 1e9 / crate::threads() as f64,
        rows as f64 / total,
        cpu_secs() - c0,
        written_bytes() - w0,
        status_mb("VmHWM"),
        st.files,
        st.file_bytes,
        dir_bytes(dir),
        st.file_bytes as f64 / to as f64,
    );
    db.close().unwrap();
}

/// The answers in an `expect` file.
fn answers(path: &Path) -> HashMap<(String, u64), (u64, u64)> {
    let s = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut out = HashMap::new();
    for l in s.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f[0] == "answer" {
            out.insert((f[1].into(), f[2].parse().unwrap()), (f[3].parse().unwrap(), f[4].parse().unwrap()));
        }
    }
    out
}

/// Opens the database in `dir` from a cold cache and runs every query.
pub fn query_only(dir: &Path, expect: &Path, rows: u64) {
    let want = answers(expect);
    let p = params(rows);
    let dropped = drop_cache();
    let before = status_mb("VmRSS");
    reset_peak();
    let t = Instant::now();
    let db = open(dir);
    let open_s = t.elapsed().as_secs_f64();
    let open_rss = status_mb("VmRSS");
    let s = RefCell::new(db.scanner());
    let a = RefCell::new(db.aggregator());

    let scan = |q: Query<'_>| {
        let (mut n, mut sum) = (0u64, 0u64);
        let q = q.select(&["latency_ms"]).without_body();
        let st = db.scan(&q, &mut s.borrow_mut(), |r| {
            n += 1;
            if let Some(Value::Int(v)) = r.fields.get("latency_ms") {
                sum += v as u64;
            }
            true
        })
        .unwrap();
        if std::env::var_os("SCALE_STATS").is_some() {
            eprintln!("    {st:?}");
        }
        (n, sum)
    };
    // (rows, sum of the measure), (groups, rows), (groups, sum).
    let total = |g: Aggregate<'_>| {
        db.aggregate(&g, &mut a.borrow_mut()).unwrap();
        let a = a.borrow();
        (a.buckets().map(|b| b.count).sum(), a.buckets().map(|b| b.sum as u64).sum())
    };
    let groups = |g: Aggregate<'_>| {
        let (n, _) = total(g);
        (a.borrow().buckets().count() as u64, n)
    };
    let group_sums = |g: Aggregate<'_>| {
        let (_, sum) = total(g);
        (a.borrow().buckets().count() as u64, sum)
    };
    let all = Aggregate::count(Query::all());
    let f_text = text("timeout");
    let f_bad = field("status").ge(500);
    let f_err = field("status").ge(500) & field("host").eq(ERR_HOST);
    let f_slow = field("status").eq(200) & field("latency_ms").gt(1900);
    let f_missing = field("trace_id").eq("00000000deadbeef");
    let window = Query::range(p.window.0, p.window.1);
    type Run<'a> = Box<dyn Fn(usize) -> (u64, u64) + 'a>;
    let queries: Vec<(&str, u64, Run<'_>)> = vec![
        // Small answers: should cost the same at any size.
        ("trace", data::VARIANTS, Box::new(|v| {
            let f = field("trace_id").eq(p.traces[v].as_str());
            scan(Query::all().filter(&f))
        })),
        ("trace_missing", 1, Box::new(|_| scan(Query::all().filter(&f_missing)))),
        ("needle", data::VARIANTS, Box::new(|v| {
            let f = phrase(p.needles[v].as_str());
            scan(Query::all().filter(&f))
        })),
        ("last_errors", 1, Box::new(|_| scan(Query::all().filter(&f_err).newest_first().limit(100)))),
        ("slow_window", 1, Box::new(|_| total(Aggregate::count(window.filter(&f_slow)).measure("latency_ms")))),
        ("by_host_window", 1, Box::new(|_| {
            group_sums(Aggregate::count(window).by_field("host").measure("latency_ms"))
        })),
        ("count", 1, Box::new(|_| (total(Aggregate::count(Query::range(p.span.0, p.span.1))).0, 0))),
        // Everything: these grow with the data.
        ("hist", 1, Box::new(|_| groups(all.window(SEC)))),
        ("errors", 1, Box::new(|_| groups(all.min_severity(5).window(MINUTE).by_source()))),
        ("status_per_min", 1, Box::new(|_| groups(all.window(MINUTE).by_field("status")))),
        ("by_host", 1, Box::new(|_| group_sums(all.by_field("host").measure("latency_ms")))),
        ("top_hosts", 1, Box::new(|_| {
            groups(Aggregate::count(Query::all().filter(&f_bad)).by_field("host").top(10))
        })),
        ("text", 1, Box::new(|_| total(Aggregate::count(Query::all().filter(&f_text)).measure("latency_ms")))),
        ("text_by_status", 1, Box::new(|_| {
            group_sums(Aggregate::count(Query::all().filter(&f_text)).by_field("status").measure("latency_ms"))
        })),
        ("latency", 1, Box::new(|_| {
            total(all.window(MINUTE).message("10.0.{*}.{*} - - \"GET /api/v1/users HTTP/1.1\" 200 {*} {}ms"))
        })),
    ];
    let only = std::env::var("SCALE_QUERIES").ok();
    let mut out = String::new();
    for (q, variants, run) in &queries {
        if only.as_ref().is_some_and(|o| !o.split(',').any(|n| n == *q)) {
            continue;
        }
        let (mut cold, mut hot) = (Vec::new(), Vec::new());
        for v in 0..*variants {
            let timed = || {
                let t = Instant::now();
                let got = run(v as usize);
                let secs = t.elapsed().as_secs_f64();
                assert_eq!(got, want[&(q.to_string(), v)], "{q} {v}: wrong answer");
                secs
            };
            if dropped {
                drop_cache();
                cold.push(timed());
            } else {
                timed();
            }
            hot.push((0..3).map(|_| timed()).fold(f64::MAX, f64::min));
        }
        let median = |v: &mut Vec<f64>| {
            v.sort_unstable_by(f64::total_cmp);
            v.get(v.len() / 2).map_or("null".into(), |s| format!("{:.3}", s * 1e3))
        };
        let (c, h) = (median(&mut cold), median(&mut hot));
        eprintln!("  {q}: cold {c} ms, hot {h} ms");
        out += &format!(",\"{q}\":[{c},{h}]");
    }
    println!(
        "{{\"engine\":\"{}\",\"step\":\"query\",\"rows\":{rows},\"open_s\":{open_s:.4},\"open_rss_mb\":{},\
         \"peak_rss_mb\":{}{out}}}",
        name(),
        open_rss.saturating_sub(before),
        status_mb("VmHWM"),
    );
    drop(queries);
    db.close().unwrap();
}
