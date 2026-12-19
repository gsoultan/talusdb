//! Head-to-head race on one shared dataset (DESIGN.md 15.1).
//!
//! ```text
//! talus-race gen    <data.bin> <rows>
//! talus-race talus  <data.bin> <dir> <threads>
//! talus-race rocksdb <data.bin> <dir> <threads>
//! ```
//!
//! The dataset is a sequence of rows in TalusDB's batch layout:
//! `ts u64 | severity u8 | source len u16 | body len u32 | source | body`
//! (little endian). Every engine ingests it in batches of `BATCH` rows,
//! batch `i` written by thread `i % threads`, then runs the same queries.
//! Each prints one JSON line.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

const BATCH: usize = 1000;
const SOURCES: u32 = 50;

struct RowRef<'a> {
    ts: u64,
    severity: u8,
    source: &'a [u8],
    body: &'a [u8],
}

fn parse(data: &[u8]) -> Vec<RowRef<'_>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < data.len() {
        let ts = u64::from_le_bytes(data[p..p + 8].try_into().unwrap());
        let severity = data[p + 8];
        let sl = u16::from_le_bytes(data[p + 9..p + 11].try_into().unwrap()) as usize;
        let bl = u32::from_le_bytes(data[p + 11..p + 15].try_into().unwrap()) as usize;
        let source = &data[p + 15..p + 15 + sl];
        let body = &data[p + 15 + sl..p + 15 + sl + bl];
        out.push(RowRef { ts, severity, source, body });
        p += 15 + sl + bl;
    }
    out
}

/// `RACE_SYNC=1`: every write waits for fsync (power-loss safe).
fn sync_mode() -> bool {
    std::env::var("RACE_SYNC").is_ok_and(|v| v == "1")
}

fn cpu_secs() -> f64 {
    // utime + stime from /proc/self/stat, in clock ticks (100 Hz on Linux).
    let s = std::fs::read_to_string("/proc/self/stat").unwrap();
    let rest = &s[s.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split(' ').collect();
    (f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap()) / 100.0
}

fn dir_bytes(dir: &Path, ext: Option<&str>) -> u64 {
    let mut total = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        if m.is_dir() {
            total += dir_bytes(&e.path(), ext);
        } else if ext.is_none_or(|x| e.path().extension().is_some_and(|y| y == x)) {
            total += m.len();
        }
    }
    total
}

struct Times {
    ingest: f64,
    ingest_cpu: f64,
    flush: f64,
    total_cpu: f64,
}

/// Runs `write(thread, batch_index)` for every batch on `threads` threads.
fn ingest(batches: usize, threads: usize, write: impl Fn(usize) + Sync) -> (f64, f64) {
    let c0 = cpu_secs();
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            let write = &write;
            s.spawn(move || {
                let mut i = t;
                while i < batches {
                    write(i);
                    i += threads;
                }
            });
        }
    });
    (t0.elapsed().as_secs_f64(), cpu_secs() - c0)
}

/// Best of three runs of `f`, which returns (rows, checksum).
fn best(f: impl Fn() -> (u64, u64)) -> (f64, u64, u64) {
    let mut best = f64::MAX;
    let mut out = (0, 0);
    for _ in 0..3 {
        let t0 = Instant::now();
        out = f();
        best = best.min(t0.elapsed().as_secs_f64());
    }
    (best, out.0, out.1)
}

struct Queries {
    /// 1% of the time span, in the middle.
    narrow: (u64, u64),
    /// 10% of the time span, one source.
    source: (u64, u64, Vec<u8>),
}

fn queries(rows: &[RowRef<'_>]) -> Queries {
    let (lo, hi) = (rows.first().unwrap().ts, rows.last().unwrap().ts);
    let span = hi - lo;
    let mid = lo + span / 2;
    Queries { narrow: (mid, mid + span / 100), source: (mid, mid + span / 10, b"svc-07".to_vec()) }
}

fn report(
    engine: &str,
    threads: usize,
    rows: usize,
    raw: u64,
    t: &Times,
    disk_data: u64,
    disk_all: u64,
    q: &[(&str, (f64, u64, u64))],
) {
    let mut s = format!(
        "{{\"engine\":\"{engine}\",\"sync\":{},\"threads\":{threads},\"rows\":{rows},\"raw_bytes\":{raw},\
         \"ingest_s\":{:.3},\"ingest_rows_per_s\":{:.0},\"ingest_cpu_s\":{:.2},\"flush_s\":{:.3},\"total_cpu_s\":{:.2},\
         \"data_bytes\":{disk_data},\"dir_bytes\":{disk_all},\"bytes_per_row\":{:.2}",
        sync_mode(),
        t.ingest,
        rows as f64 / t.ingest,
        t.ingest_cpu,
        t.flush,
        t.total_cpu,
        disk_data as f64 / rows as f64
    );
    for (name, (secs, n, sum)) in q {
        s += &format!(",\"{name}_s\":{secs:.4},\"{name}_rows\":{n},\"{name}_sum\":{sum}");
    }
    println!("{s}}}");
}

fn generate(out: &Path, rows: usize) {
    let mut g = talus_testkit::LogGen::new(42, SOURCES);
    let mut body = Vec::new();
    let mut buf = Vec::with_capacity(rows * 90);
    for _ in 0..rows {
        let r = g.next_into(&mut body);
        let src = format!("svc-{:02}", r.source);
        buf.extend_from_slice(&r.ts.to_le_bytes());
        buf.push(r.severity);
        buf.extend_from_slice(&(src.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
        buf.extend_from_slice(src.as_bytes());
        buf.extend_from_slice(&body);
    }
    std::fs::write(out, &buf).unwrap();
}

fn run_talus(rows: &[RowRef<'_>], raw: u64, dir: &Path, threads: usize) {
    use talus::{Query, Talus, WriteBatch};
    let _ = std::fs::remove_dir_all(dir);
    let c0 = cpu_secs();
    let mut opts = talus::Options::default();
    if sync_mode() {
        opts.durability = talus::Durability::Synced;
    }
    // The data set's timestamps are from 2025. Shift them so the newest row
    // is "now": the race measures recent data, which stays out of the cold
    // (log template) tier. RACE_COLD=1 measures the cold tier instead.
    let cold = std::env::var_os("RACE_COLD").is_some();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let shift = if cold { 0 } else { now.saturating_sub(rows.last().unwrap().ts) };
    if cold {
        opts.templates_after = Some(std::time::Duration::ZERO);
    }
    let db = Talus::open_with(talus::RealEnv::new(), dir, opts).unwrap();
    let batches: Vec<&[RowRef<'_>]> = rows.chunks(BATCH).collect();
    let (ingest_s, ingest_cpu) = ingest(batches.len(), threads, |i| {
        thread_local!(static B: std::cell::RefCell<WriteBatch> = std::cell::RefCell::new(WriteBatch::with_capacity(256 << 10)));
        B.with(|b| {
            let mut b = b.borrow_mut();
            b.clear();
            for r in batches[i] {
                b.push(r.ts + shift, r.source, r.severity, r.body).unwrap();
            }
            db.write(&b).unwrap();
        });
    });
    let t0 = Instant::now();
    db.flush().unwrap();
    let flush = t0.elapsed().as_secs_f64();
    // Finish compaction before measuring, as RocksDB and Pebble do theirs
    // during ingest; its time and CPU count in total_cpu.
    let t1 = Instant::now();
    db.compact().unwrap();
    eprintln!("talusdb compact {:.3}s, {:?}", t1.elapsed().as_secs_f64(), db.stats());
    let total_cpu = cpu_secs() - c0;
    let t = Times { ingest: ingest_s, ingest_cpu, flush, total_cpu };
    let q = queries(rows);
    let s = std::cell::RefCell::new(db.scanner());
    let scan = |query: Query<'_>| {
        let (mut n, mut sum) = (0u64, 0u64);
        db.scan(&query, &mut s.borrow_mut(), |r| {
            n += 1;
            sum += r.body.len() as u64;
            true
        })
        .unwrap();
        (n, sum)
    };
    let s1 = best(|| scan(Query::range(q.narrow.0 + shift, q.narrow.1 + shift)));
    let s2 = best(|| scan(Query::range(q.source.0 + shift, q.source.1 + shift).source(&q.source.2)));
    let s3 = best(|| scan(Query::all()));
    report(
        if cold { "talusdb-cold" } else { "talusdb" },
        threads,
        rows.len(),
        raw,
        &t,
        dir_bytes(&dir.join("data"), Some("tsst")),
        dir_bytes(dir, None),
        &[("narrow", s1), ("source", s2), ("full", s3)],
    );
    db.close().unwrap();
}

fn run_rocksdb(rows: &[RowRef<'_>], raw: u64, dir: &Path, threads: usize) {
    use rocksdb::{DB, DBCompressionType, Options, ReadOptions, WriteBatch, WriteOptions};
    let _ = std::fs::remove_dir_all(dir);
    let c0 = cpu_secs();
    let mut o = Options::default();
    o.create_if_missing(true);
    o.increase_parallelism(std::thread::available_parallelism().map_or(4, |n| n.get() as i32));
    o.set_compression_type(DBCompressionType::Lz4);
    o.set_bottommost_compression_type(DBCompressionType::Lz4);
    // Tuned for heavy ingest (the defaults stall sooner).
    o.set_max_background_jobs(4);
    o.set_write_buffer_size(64 << 20);
    o.set_max_write_buffer_number(4);
    o.set_target_file_size_base(64 << 20);
    o.set_level_zero_slowdown_writes_trigger(40);
    o.set_level_zero_stop_writes_trigger(64);
    let db = Arc::new(DB::open(&o, dir).unwrap());
    let batches: Vec<&[RowRef<'_>]> = rows.chunks(BATCH).collect();
    let mut wo = WriteOptions::default();
    wo.set_sync(sync_mode());
    let (ingest_s, ingest_cpu) = ingest(batches.len(), threads, |i| {
        let mut b = WriteBatch::default();
        let mut key = [0u8; 12];
        let mut val = Vec::with_capacity(512);
        for (j, r) in batches[i].iter().enumerate() {
            key[..8].copy_from_slice(&r.ts.to_be_bytes());
            key[8..].copy_from_slice(&((i * BATCH + j) as u32).to_be_bytes());
            val.clear();
            val.push(r.severity);
            val.extend_from_slice(&(r.source.len() as u16).to_le_bytes());
            val.extend_from_slice(r.source);
            val.extend_from_slice(r.body);
            b.put(key, &val);
        }
        db.write_opt(b, &wo).unwrap();
    });
    let t0 = Instant::now();
    db.flush().unwrap();
    let flush = t0.elapsed().as_secs_f64();
    let total_cpu = cpu_secs() - c0;
    let t = Times { ingest: ingest_s, ingest_cpu, flush, total_cpu };
    let q = queries(rows);
    let scan = |start: u64, end: u64, source: Option<&[u8]>| {
        let mut ro = ReadOptions::default();
        ro.set_iterate_upper_bound(end.to_be_bytes().to_vec());
        // Raw iterator: no per-row allocation.
        let mut it = db.raw_iterator_opt(ro);
        it.seek(start.to_be_bytes());
        let (mut n, mut sum) = (0u64, 0u64);
        while it.valid() {
            let v = it.value().unwrap();
            let sl = u16::from_le_bytes([v[1], v[2]]) as usize;
            if source.is_some_and(|s| &v[3..3 + sl] != s) {
                it.next();
                continue;
            }
            n += 1;
            sum += (v.len() - 3 - sl) as u64;
            it.next();
        }
        it.status().unwrap();
        (n, sum)
    };
    let s1 = best(|| scan(q.narrow.0, q.narrow.1, None));
    let s2 = best(|| scan(q.source.0, q.source.1, Some(&q.source.2)));
    let s3 = best(|| scan(0, u64::MAX, None));
    report(
        "rocksdb",
        threads,
        rows.len(),
        raw,
        &t,
        dir_bytes(dir, Some("sst")),
        dir_bytes(dir, None),
        &[("narrow", s1), ("source", s2), ("full", s3)],
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("gen") => generate(Path::new(&a[2]), a[3].parse().unwrap()),
        Some(engine @ ("talus" | "rocksdb")) => {
            let data = std::fs::read(&a[2]).unwrap();
            let rows = parse(&data);
            let raw = data.len() as u64;
            let dir = Path::new(&a[3]);
            let threads = a[4].parse().unwrap();
            if engine == "talus" {
                run_talus(&rows, raw, dir, threads);
            } else {
                run_rocksdb(&rows, raw, dir, threads);
            }
        }
        _ => eprintln!("usage: talus-race gen <out> <rows> | talus|rocksdb <data> <dir> <threads>"),
    }
}
