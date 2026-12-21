//! Head-to-head race on one shared dataset (DESIGN.md 15.1).
//!
//! ```text
//! talus-race gen    <data.bin> <rows>
//! talus-race talus  <data.bin> <dir> <threads>
//! talus-race rocksdb <data.bin> <dir> <threads>
//! talus-race metrics <out dir> <threads>    (see metrics.rs)
//! ```
//!
//! The dataset is a sequence of rows in TalusDB's batch layout:
//! `ts u64 | severity u8 | source len u16 | body len u32 | source | body`
//! (little endian). Every engine ingests it in batches of `BATCH` rows,
//! batch `i` written by thread `i % threads`, then runs the same queries.
//! Each prints one JSON line.

mod metrics;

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

// Aggregation queries (step 5c), in the style of ClickHouse and VictoriaLogs:
//
// - `count`: rows in the 10% span (`SELECT count() WHERE ts BETWEEN ...`);
// - `hist`: rows per second over everything;
// - `errors`: severity >= 5 per 10 seconds and source, over everything;
// - `latency`: count, sum of the `ms` of `GET /api/v1/users` with status
//   200, per minute, over everything.
//
// Each reports (n, sum): rows and 0 for `count`; buckets and rows for `hist`
// and `errors`; matching rows and the sum of their `ms` for `latency`.
const SEC: u64 = 1_000_000_000;
const HIST_WINDOW: u64 = SEC;
const ERR_WINDOW: u64 = 10 * SEC;
const LAT_WINDOW: u64 = 60 * SEC;
const LAT_PATTERN: &str = "10.0.{*}.{*} - - \"GET /api/v1/users HTTP/1.1\" 200 {*} {}ms";
const LAT_NEEDLE: &[u8] = b"\"GET /api/v1/users HTTP/1.1\" 200 ";

/// Hand-written matcher for `LAT_PATTERN`, used with RocksDB and Pebble:
/// the duration in ms of a matching line.
fn latency_of(body: &[u8]) -> Option<u64> {
    if !body.starts_with(b"10.0.") {
        return None;
    }
    let at = body.windows(LAT_NEEDLE.len()).position(|w| w == LAT_NEEDLE)?;
    let rest = &body[at + LAT_NEEDLE.len()..];
    let sp = rest.iter().position(|&c| c == b' ')?;
    let ms = rest[sp + 1..].strip_suffix(b"ms")?;
    if ms.is_empty() || !ms.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(ms.iter().fold(0u64, |v, &c| v * 10 + u64::from(c - b'0')))
}

/// Aggregation state for engines without aggregations: a full scan feeds
/// every row here.
#[derive(Default)]
struct Agg {
    hist: std::collections::HashMap<u64, u64>,
    errors: std::collections::HashMap<u64, std::collections::HashMap<Vec<u8>, u64>>,
    latency: std::collections::HashMap<u64, (u64, u64)>,
}

impl Agg {
    fn hist(&mut self, ts: u64) {
        *self.hist.entry(ts - ts % HIST_WINDOW).or_default() += 1;
    }

    fn errors(&mut self, ts: u64, sev: u8, src: &[u8]) {
        if sev < 5 {
            return;
        }
        let m = self.errors.entry(ts - ts % ERR_WINDOW).or_default();
        match m.get_mut(src) {
            Some(n) => *n += 1,
            None => {
                m.insert(src.to_vec(), 1);
            }
        }
    }

    fn latency(&mut self, ts: u64, body: &[u8]) {
        if let Some(ms) = latency_of(body) {
            let e = self.latency.entry(ts - ts % LAT_WINDOW).or_default();
            e.0 += 1;
            e.1 += ms;
        }
    }

    fn hist_result(&self) -> (u64, u64) {
        (self.hist.len() as u64, self.hist.values().sum())
    }

    fn errors_result(&self) -> (u64, u64) {
        (
            self.errors.values().map(|m| m.len() as u64).sum(),
            self.errors.values().flat_map(|m| m.values()).sum(),
        )
    }

    fn latency_result(&self) -> (u64, u64) {
        (self.latency.values().map(|e| e.0).sum(), self.latency.values().map(|e| e.1).sum())
    }
}

// Field queries (step 6). Every row gets four fields, derived from its
// index so every engine stores the same values:
//
// - `status` (integer: 200 most often, 4xx and 5xx sometimes),
// - `host` (one of 200 names),
// - `latency_ms` (integer, 0..2000),
// - `trace_id` (16 hex digits, shared by 4 consecutive rows).
//
// Queries, each reporting (rows, sum of latency_ms):
//
// - `trace`: every row of one trace (`trace_id = X`) over everything;
// - `last_errors`: the newest 100 rows with `status >= 500` from `host-007`;
// - `text`: rows whose line contains `timeout`, over everything;
// - `slow`: rows with `status = 200` and `latency_ms > 1900` in the 10% span.
//
// Group-by-field queries (step 7), each reporting (groups, checksum):
//
// - `by_host`: rows and summed `latency_ms` per host (checksum: latency);
// - `top_hosts`: the 10 hosts with the most `status >= 500` rows (rows);
// - `text_by_status`: rows containing `timeout` per status (latency);
// - `status_per_min`: rows per minute and status (rows).
#[derive(Clone, Copy)]
struct RowFields {
    status: u16,
    host: [u8; 8],
    latency: u32,
    trace: [u8; 16],
}

fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn fields_of(i: usize) -> RowFields {
    let h = mix(i as u64);
    let status = match h % 100 {
        0..=69 => 200,
        70..=79 => 201,
        80..=84 => 301,
        85..=92 => 404,
        93..=97 => 500,
        _ => 503,
    };
    let mut host = *b"host-000";
    let n = (h >> 8) % 200;
    host[5] = b'0' + (n / 100) as u8;
    host[6] = b'0' + (n / 10 % 10) as u8;
    host[7] = b'0' + (n % 10) as u8;
    let t = mix((i as u64 / 4) ^ 0x5DEE_CE66);
    let mut trace = [0u8; 16];
    for (k, c) in trace.iter_mut().enumerate() {
        *c = b"0123456789abcdef"[((t >> (60 - 4 * k)) & 15) as usize];
    }
    RowFields { status, host, latency: ((h >> 20) % 2000) as u32, trace }
}

/// The trace the `trace` query looks up.
fn trace_query(rows: usize) -> [u8; 16] {
    fields_of(rows / 2 + 3).trace
}

const ERR_HOST: &[u8] = b"host-007";
const TEXT: &[u8] = b"timeout";

/// Field queries for engines without fields: the application decodes the
/// fields it stored next to each row and filters.
#[derive(Default)]
struct FieldAgg {
    n: u64,
    sum: u64,
}

impl FieldAgg {
    fn add(&mut self, f: &RowFields) {
        self.n += 1;
        self.sum += u64::from(f.latency);
    }
    fn result(&self) -> (u64, u64) {
        (self.n, self.sum)
    }
}

fn put_fields(out: &mut Vec<u8>, f: &RowFields) {
    out.extend_from_slice(&f.status.to_le_bytes());
    out.extend_from_slice(&f.latency.to_le_bytes());
    out.extend_from_slice(&f.host);
    out.extend_from_slice(&f.trace);
}

const FIELDS_LEN: usize = 2 + 4 + 8 + 16;

fn get_fields(b: &[u8]) -> RowFields {
    RowFields {
        status: u16::from_le_bytes([b[0], b[1]]),
        latency: u32::from_le_bytes(b[2..6].try_into().unwrap()),
        host: b[6..14].try_into().unwrap(),
        trace: b[14..30].try_into().unwrap(),
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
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
    // A whole number of hours, so time windows line up with the other engines.
    let hour = 3600 * SEC;
    let shift = if cold { 0 } else { now.saturating_sub(rows.last().unwrap().ts) / hour * hour };
    if cold {
        opts.templates_after = Some(std::time::Duration::ZERO);
    }
    // RACE_FIELDS=0 writes no fields (the step 5 data set).
    let fields = std::env::var("RACE_FIELDS").map_or(true, |v| v != "0");
    let db = Talus::open_with(talus::RealEnv::new(), dir, opts).unwrap();
    let batches: Vec<&[RowRef<'_>]> = rows.chunks(BATCH).collect();
    let (ingest_s, ingest_cpu) = ingest(batches.len(), threads, |i| {
        thread_local!(static B: std::cell::RefCell<WriteBatch> = std::cell::RefCell::new(WriteBatch::with_capacity(256 << 10)));
        B.with(|b| {
            let mut b = b.borrow_mut();
            b.clear();
            for (j, r) in batches[i].iter().enumerate() {
                b.push(r.ts + shift, r.source, r.severity, r.body).unwrap();
                if fields {
                    let f = fields_of(i * BATCH + j);
                    b.field("status", f.status).unwrap();
                    b.field("host", &f.host).unwrap();
                    b.field("latency_ms", f.latency).unwrap();
                    b.field("trace_id", &f.trace).unwrap();
                }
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

    // RACE_AGG_THREADS=n caps the threads one aggregation or field query
    // uses (default: the whole looma pool).
    let agg_threads: usize = std::env::var("RACE_AGG_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let abest = |f: &dyn Fn() -> (u64, u64)| {
        if agg_threads == 0 { best(f) } else { looma::with_max_threads(agg_threads, || best(f)) }
    };
    use talus::Aggregate;
    let a = std::cell::RefCell::new(db.aggregator());
    let count = abest(&|| {
        let st = db
            .aggregate(
                &Aggregate::count(Query::range(q.source.0 + shift, q.source.1 + shift)),
                &mut a.borrow_mut(),
            )
            .unwrap();
        let n: u64 = a.borrow().buckets().map(|b| b.count).sum();
        assert_eq!(n, st.rows);
        (n, 0)
    });
    let buckets = |agg: Aggregate<'_>| {
        db.aggregate(&agg, &mut a.borrow_mut()).unwrap();
        let a = a.borrow();
        (a.buckets().count() as u64, a.buckets().map(|b| b.count).sum())
    };
    let hist = abest(&|| buckets(Aggregate::count(Query::all()).window(HIST_WINDOW)));
    let errors =
        abest(&|| buckets(Aggregate::count(Query::all()).min_severity(5).window(ERR_WINDOW).by_source()));
    let latency = abest(&|| {
        db.aggregate(
            &Aggregate::count(Query::all()).window(LAT_WINDOW).message(LAT_PATTERN),
            &mut a.borrow_mut(),
        )
        .unwrap();
        let a = a.borrow();
        (a.buckets().map(|b| b.count).sum(), a.buckets().map(|b| b.sum as u64).sum())
    });
    // Field queries.
    let lo_span = (q.source.0 + shift, q.source.1 + shift);
    // Like the SQL engines, read only what the answer needs: the latency
    // field, not the log line or the other fields.
    let fscan = |query: Query<'_>| {
        let (mut n, mut sum) = (0u64, 0u64);
        let query = query.select(&["latency_ms"]).without_body();
        db.scan(&query, &mut s.borrow_mut(), |r| {
            n += 1;
            if let Some(talus::Value::Int(v)) = r.fields.get("latency_ms") {
                sum += v as u64;
            }
            true
        })
        .unwrap();
        (n, sum)
    };
    let tq = trace_query(rows.len());
    let f_trace = talus::field("trace_id").eq(&tq);
    let f_err = talus::field("status").ge(500) & talus::field("host").eq(ERR_HOST);
    let f_text = talus::text(TEXT);
    let f_slow = talus::field("status").eq(200) & talus::field("latency_ms").gt(1900);
    let trace = abest(&|| fscan(Query::all().filter(&f_trace)));
    let last_errors = abest(&|| fscan(Query::all().filter(&f_err).newest_first().limit(100)));
    // Step 7: like the SQL engines, count matching rows (and sum their
    // latency) inside an aggregation, without putting rows in time order.
    // `text_scan` and `slow_scan` are the step 6 way: every matching row
    // through a scan, in time order.
    let fagg = |agg: Aggregate<'_>| {
        db.aggregate(&agg.measure("latency_ms"), &mut a.borrow_mut()).unwrap();
        let a = a.borrow();
        (a.buckets().map(|b| b.count).sum(), a.buckets().map(|b| b.sum as u64).sum())
    };
    let text = abest(&|| fagg(Aggregate::count(Query::all().filter(&f_text))));
    let text_scan = abest(&|| fscan(Query::all().filter(&f_text)));
    let slow = abest(&|| fagg(Aggregate::count(Query::range(lo_span.0, lo_span.1).filter(&f_slow))));
    let slow_scan = abest(&|| fscan(Query::range(lo_span.0, lo_span.1).filter(&f_slow)));
    // Group by fields (step 7); each reports (groups, a checksum).
    let groups = |agg: Aggregate<'_>, measure: bool| {
        let agg = if measure { agg.measure("latency_ms") } else { agg };
        db.aggregate(&agg, &mut a.borrow_mut()).unwrap();
        let a = a.borrow();
        let sum = if measure {
            a.buckets().map(|b| b.sum as u64).sum()
        } else {
            a.buckets().map(|b| b.count).sum()
        };
        (a.buckets().count() as u64, sum)
    };
    let f_5xx = talus::field("status").ge(500);
    let by_host = abest(&|| groups(Aggregate::count(Query::all()).by_field("host"), true));
    let top_hosts =
        abest(&|| groups(Aggregate::count(Query::all().filter(&f_5xx)).by_field("host").top(10), false));
    let text_by_status =
        abest(&|| groups(Aggregate::count(Query::all().filter(&f_text)).by_field("status"), true));
    let status_per_min =
        abest(&|| groups(Aggregate::count(Query::all()).window(LAT_WINDOW).by_field("status"), false));
    if std::env::var_os("RACE_DEBUG").is_some() {
        for (name, f) in [("trace", &f_trace), ("err", &f_err), ("text", &f_text)] {
            let st = db.scan(&Query::all().filter(f), &mut s.borrow_mut(), |_| true).unwrap();
            eprintln!("{name}: {st:?}");
        }
    }

    let name = match (cold, agg_threads) {
        (false, 0) => "talusdb".to_string(),
        (true, 0) => "talusdb-cold".to_string(),
        (false, n) => format!("talusdb-agg{n}t"),
        (true, n) => format!("talusdb-cold-agg{n}t"),
    };
    report(
        &name,
        threads,
        rows.len(),
        raw,
        &t,
        dir_bytes(&dir.join("data"), Some("tsst")),
        dir_bytes(dir, None),
        &[
            ("narrow", s1),
            ("source", s2),
            ("full", s3),
            ("count", count),
            ("hist", hist),
            ("errors", errors),
            ("latency", latency),
            ("trace", trace),
            ("last_errors", last_errors),
            ("text", text),
            ("text_scan", text_scan),
            ("slow", slow),
            ("slow_scan", slow_scan),
            ("by_host", by_host),
            ("top_hosts", top_hosts),
            ("text_by_status", text_by_status),
            ("status_per_min", status_per_min),
        ],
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
            put_fields(&mut val, &fields_of(i * BATCH + j));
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
            sum += (v.len() - 3 - sl - FIELDS_LEN) as u64;
            it.next();
        }
        it.status().unwrap();
        (n, sum)
    };
    let s1 = best(|| scan(q.narrow.0, q.narrow.1, None));
    let s2 = best(|| scan(q.source.0, q.source.1, Some(&q.source.2)));
    let s3 = best(|| scan(0, u64::MAX, None));

    // No aggregations in RocksDB: iterate and aggregate in the application.
    let each_f = |start: u64, end: u64, rev: bool, f: &mut dyn FnMut(u64, &RowFields, &[u8]) -> bool| {
        let mut ro = ReadOptions::default();
        ro.set_iterate_upper_bound(end.to_be_bytes().to_vec());
        let mut it = db.raw_iterator_opt(ro);
        if rev {
            it.seek_to_last();
        } else {
            it.seek(start.to_be_bytes());
        }
        while it.valid() {
            let k = it.key().unwrap();
            let ts = u64::from_be_bytes(k[..8].try_into().unwrap());
            let v = it.value().unwrap();
            let sl = u16::from_le_bytes([v[1], v[2]]) as usize;
            let fl = get_fields(&v[3 + sl..]);
            if !f(ts, &fl, &v[3 + sl + FIELDS_LEN..]) {
                break;
            }
            if rev {
                it.prev();
            } else {
                it.next();
            }
        }
        it.status().unwrap();
    };
    let tq = trace_query(rows.len());
    let trace = best(|| {
        let mut a = FieldAgg::default();
        each_f(0, u64::MAX, false, &mut |_, f, _| {
            if f.trace == tq {
                a.add(f);
            }
            true
        });
        a.result()
    });
    let last_errors = best(|| {
        let mut a = FieldAgg::default();
        each_f(0, u64::MAX, true, &mut |_, f, _| {
            if f.status >= 500 && f.host == ERR_HOST {
                a.add(f);
            }
            a.n < 100
        });
        a.result()
    });
    let text = best(|| {
        let mut a = FieldAgg::default();
        each_f(0, u64::MAX, false, &mut |_, f, body| {
            if contains(body, TEXT) {
                a.add(f);
            }
            true
        });
        a.result()
    });
    let slow = best(|| {
        let mut a = FieldAgg::default();
        each_f(q.source.0, q.source.1, false, &mut |_, f, _| {
            if f.status == 200 && f.latency > 1900 {
                a.add(f);
            }
            true
        });
        a.result()
    });
    let each = |start: u64, end: u64, f: &mut dyn FnMut(u64, u8, &[u8], &[u8])| {
        let mut ro = ReadOptions::default();
        ro.set_iterate_upper_bound(end.to_be_bytes().to_vec());
        let mut it = db.raw_iterator_opt(ro);
        it.seek(start.to_be_bytes());
        while it.valid() {
            let k = it.key().unwrap();
            let ts = u64::from_be_bytes(k[..8].try_into().unwrap());
            let v = it.value().unwrap();
            let sl = u16::from_le_bytes([v[1], v[2]]) as usize;
            f(ts, v[0], &v[3..3 + sl], &v[3 + sl + FIELDS_LEN..]);
            it.next();
        }
        it.status().unwrap();
    };
    let count = best(|| {
        let mut n = 0u64;
        each(q.source.0, q.source.1, &mut |_, _, _, _| n += 1);
        (n, 0)
    });
    let hist = best(|| {
        let mut a = Agg::default();
        each(0, u64::MAX, &mut |ts, _, _, _| a.hist(ts));
        a.hist_result()
    });
    let errors = best(|| {
        let mut a = Agg::default();
        each(0, u64::MAX, &mut |ts, sev, src, _| a.errors(ts, sev, src));
        a.errors_result()
    });
    let latency = best(|| {
        let mut a = Agg::default();
        each(0, u64::MAX, &mut |ts, _, _, body| a.latency(ts, body));
        a.latency_result()
    });
    report(
        "rocksdb",
        threads,
        rows.len(),
        raw,
        &t,
        dir_bytes(dir, Some("sst")),
        dir_bytes(dir, None),
        &[
            ("narrow", s1),
            ("source", s2),
            ("full", s3),
            ("count", count),
            ("hist", hist),
            ("errors", errors),
            ("latency", latency),
            ("trace", trace),
            ("last_errors", last_errors),
            ("text", text),
            ("slow", slow),
        ],
    );
}

/// Writes the dataset for the other engines: ClickHouse `RowBinary`
/// (`ts UInt64, severity UInt8, source String, body String`) and
/// VictoriaLogs JSON lines split into `parts` files of whole batches.
fn export(rows: &[RowRef<'_>], dir: &Path, parts: usize) {
    use std::io::Write;
    std::fs::create_dir_all(dir).unwrap();
    let mut rb = std::io::BufWriter::new(std::fs::File::create(dir.join("data.rowbinary")).unwrap());
    let varint = |out: &mut Vec<u8>, mut v: usize| loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    };
    let mut buf = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        let f = fields_of(i);
        buf.clear();
        buf.extend_from_slice(&r.ts.to_le_bytes());
        buf.push(r.severity);
        varint(&mut buf, r.source.len());
        buf.extend_from_slice(r.source);
        varint(&mut buf, r.body.len());
        buf.extend_from_slice(r.body);
        buf.extend_from_slice(&f.status.to_le_bytes());
        varint(&mut buf, 8);
        buf.extend_from_slice(&f.host);
        buf.extend_from_slice(&f.latency.to_le_bytes());
        varint(&mut buf, 16);
        buf.extend_from_slice(&f.trace);
        rb.write_all(&buf).unwrap();
    }
    rb.flush().unwrap();
    // Query parameters for the scripts in others/.
    let q = queries(rows);
    let tq = trace_query(rows.len());
    std::fs::write(
        dir.join("queries.json"),
        format!(
            "{{\"trace_id\":\"{}\",\"span_lo\":{},\"span_hi\":{},\"host\":\"{}\",\"text\":\"{}\"}}\n",
            std::str::from_utf8(&tq).unwrap(),
            q.source.0,
            q.source.1,
            std::str::from_utf8(ERR_HOST).unwrap(),
            std::str::from_utf8(TEXT).unwrap()
        ),
    )
    .unwrap();
    let per = rows.len().div_ceil(parts * BATCH) * BATCH;
    for (k, chunk) in rows.chunks(per).enumerate() {
        let mut out =
            std::io::BufWriter::new(std::fs::File::create(dir.join(format!("part-{k}.jsonl"))).unwrap());
        for (j, r) in chunk.iter().enumerate() {
            let f = fields_of(k * per + j);
            buf.clear();
            write!(&mut buf, "{{\"_time\":\"{}\",\"source\":\"", r.ts).unwrap();
            buf.extend_from_slice(r.source);
            write!(
                &mut buf,
                "\",\"status\":\"{}\",\"host\":\"{}\",\"latency_ms\":\"{}\",\"trace_id\":\"{}\"",
                f.status,
                std::str::from_utf8(&f.host).unwrap(),
                f.latency,
                std::str::from_utf8(&f.trace).unwrap()
            )
            .unwrap();
            write!(&mut buf, ",\"severity\":\"{}\",\"_msg\":\"", r.severity).unwrap();
            for &c in r.body {
                match c {
                    b'"' => buf.extend_from_slice(b"\\\""),
                    b'\\' => buf.extend_from_slice(b"\\\\"),
                    _ => buf.push(c),
                }
            }
            buf.extend_from_slice(b"\"}\n");
            out.write_all(&buf).unwrap();
        }
        out.flush().unwrap();
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("gen") => generate(Path::new(&a[2]), a[3].parse().unwrap()),
        Some("export") => {
            let data = std::fs::read(&a[2]).unwrap();
            export(&parse(&data), Path::new(&a[3]), a[4].parse().unwrap());
        }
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
        // Metrics race against Prometheus: talus-race metrics <out dir> <threads>.
        Some("metrics") => metrics::run(Path::new(&a[2]), a[3].parse().unwrap()),
        // Runs one query over an existing TalusDB directory, many times
        // (for profiling): talus-race repeat <dir> <query> <times>.
        Some("repeat") => repeat(Path::new(&a[2]), &a[3], a[4].parse().unwrap()),
        _ => eprintln!("usage: talus-race gen <out> <rows> | talus|rocksdb <data> <dir> <threads> | metrics <out dir> <threads>"),
    }
}

fn repeat(dir: &Path, query: &str, times: usize) {
    use talus::{Aggregate, Query, Talus};
    let db = Talus::open(dir).unwrap();
    let mut a = db.aggregator();
    let f_5xx = talus::field("status").ge(500);
    let f_text = talus::text(TEXT);
    let t0 = Instant::now();
    let mut best = f64::MAX;
    for _ in 0..times {
        let t = Instant::now();
        let agg = match query {
            "by_host" => Aggregate::count(Query::all()).by_field("host").measure("latency_ms"),
            "top_hosts" => Aggregate::count(Query::all().filter(&f_5xx)).by_field("host").top(10),
            "text" => Aggregate::count(Query::all().filter(&f_text)).measure("latency_ms"),
            "text_by_status" => {
                Aggregate::count(Query::all().filter(&f_text)).by_field("status").measure("latency_ms")
            }
            "status_per_min" => Aggregate::count(Query::all()).window(LAT_WINDOW).by_field("status"),
            _ => panic!("unknown query"),
        };
        let threads: usize = std::env::var("RACE_AGG_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let st = if threads == 0 {
            db.aggregate(&agg, &mut a).unwrap()
        } else {
            looma::with_max_threads(threads, || db.aggregate(&agg, &mut a).unwrap())
        };
        best = best.min(t.elapsed().as_secs_f64());
        std::hint::black_box(st);
    }
    let st = db.aggregate(&Aggregate::count(Query::all()).by_field("host"), &mut a).unwrap();
    eprintln!(
        "{query}: best {:.2} ms, mean {:.2} ms, {st:?}",
        best * 1e3,
        t0.elapsed().as_secs_f64() * 1e3 / times as f64
    );
}
