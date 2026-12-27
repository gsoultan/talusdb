//! The data set: rows made from their row number alone, so any number of
//! rows can be written, by any number of threads, without a file to read,
//! and every engine gets the same ones. Also the true answers of the
//! queries, counted from the rows themselves.

use std::sync::atomic::{AtomicU64, Ordering};

use talus_testkit::LogGen;

/// Rows per generator run, and per write batch.
pub const BATCH: u64 = 1000;
/// Time of row 0 (midnight UTC).
pub const BASE: u64 = 1_766_016_000 * SEC;
/// Time between rows: 10,000 rows a second.
pub const STEP: u64 = 100_000;
pub const SEC: u64 = 1_000_000_000;
pub const MINUTE: u64 = 60 * SEC;
pub const SOURCES: u32 = 50;
/// Rows in the fixed time window some queries read, whatever the size.
pub const WINDOW_ROWS: u64 = 1_000_000;
pub const ERR_HOST: &str = "host-007";
/// Different ids looked up per id query.
pub const VARIANTS: u64 = 5;

pub struct Row<'a> {
    pub ts: u64,
    pub severity: u8,
    pub source: &'a [u8],
    pub body: &'a [u8],
    pub status: u16,
    pub host: [u8; 8],
    pub latency: u32,
    pub trace: [u8; 16],
}

pub fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The trace of row `i`: 16 hex digits, shared by 4 rows in a row.
pub fn trace_of(i: u64) -> [u8; 16] {
    let t = mix((i / 4) ^ 0x5DEE_CE66);
    let mut trace = [0u8; 16];
    for (k, c) in trace.iter_mut().enumerate() {
        *c = b"0123456789abcdef"[((t >> (60 - 4 * k)) & 15) as usize];
    }
    trace
}

/// Calls `f` for every row of batch `b`.
pub fn batch(b: u64, body: &mut Vec<u8>, mut f: impl FnMut(Row<'_>)) {
    let mut g = LogGen::new(mix(b ^ 42), SOURCES);
    let mut source = *b"svc-00";
    for i in b * BATCH..(b + 1) * BATCH {
        let r = g.next_into(body);
        source[4] = b'0' + (r.source / 10) as u8;
        source[5] = b'0' + (r.source % 10) as u8;
        let h = mix(i);
        let status = match h % 100 {
            0..=69 => 200,
            70..=79 => 201,
            80..=84 => 301,
            85..=92 => 404,
            93..=97 => 500,
            _ => 503,
        };
        let n = ((h >> 8) % 200) as u8;
        let mut host = *b"host-000";
        host[5] = b'0' + n / 100;
        host[6] = b'0' + n / 10 % 10;
        host[7] = b'0' + n % 10;
        f(Row {
            ts: BASE + i * STEP + mix(h) % STEP,
            severity: r.severity,
            source: &source,
            body,
            status,
            host,
            latency: ((h >> 20) % 2000) as u32,
            trace: trace_of(i),
        });
    }
}

/// What the queries look for in a data set of `rows` rows.
#[derive(Clone)]
pub struct Params {
    /// A tenth of the time span, from the middle.
    pub span: (u64, u64),
    /// `WINDOW_ROWS` rows (100 seconds), whatever the size.
    pub window: (u64, u64),
    pub traces: Vec<String>,
    /// A `request_id=...` that is in one log line only.
    pub needles: Vec<String>,
}

pub fn params(rows: u64) -> Params {
    let at = |i: u64| BASE + i * STEP;
    let (mut traces, mut needles) = (Vec::new(), Vec::new());
    for v in 0..VARIANTS {
        // Spread over the data.
        let i = rows / VARIANTS * v + rows / (2 * VARIANTS) + 3;
        traces.push(String::from_utf8_lossy(&trace_of(i)).into_owned());
        let mut found = None;
        batch(i / BATCH, &mut Vec::new(), |r| {
            if found.is_none() && r.severity == 5 {
                let s = String::from_utf8_lossy(r.body);
                found = s.split(' ').find(|w| w.starts_with("request_id=")).map(String::from);
            }
        });
        needles.push(found.expect("an error line in every batch"));
    }
    // Neither end is on a round time, so no engine can answer from
    // whole-partition counts alone.
    let mid = rows / 2 + 137;
    let win = rows / 10 * 6 + 137;
    Params {
        span: (at(mid), at(mid + rows / 10)),
        window: (at(win), at(win + WINDOW_ROWS.min(rows / 10))),
        traces,
        needles,
    }
}

/// Pattern of the `latency` query for engines that take one.
pub const LAT_NEEDLE: &[u8] = b" - - \"GET /api/v1/users HTTP/1.1\" 200 ";

fn latency_of(body: &[u8]) -> Option<u64> {
    let at = body.windows(LAT_NEEDLE.len()).position(|w| w == LAT_NEEDLE)?;
    let rest = &body[at + LAT_NEEDLE.len()..];
    let sp = rest.iter().position(|&c| c == b' ')?;
    let ms = rest[sp + 1..].strip_suffix(b"ms")?;
    Some(ms.iter().fold(0, |v, &c| v * 10 + u64::from(c - b'0')))
}

/// Runs `f(batch number)` for batches `from..to` on `threads` threads, each
/// with its own state, and returns the states.
pub fn parallel<S: Send>(
    from: u64,
    to: u64,
    threads: usize,
    init: impl Fn() -> S + Sync,
    f: impl Fn(u64, &mut S) + Sync,
) -> Vec<S> {
    let next = AtomicU64::new(from);
    std::thread::scope(|sc| {
        let hs: Vec<_> = (0..threads)
            .map(|_| {
                sc.spawn(|| {
                    let mut s = init();
                    loop {
                        let b = next.fetch_add(1, Ordering::Relaxed);
                        if b >= to {
                            return s;
                        }
                        f(b, &mut s);
                    }
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

struct Counts {
    body: Vec<u8>,
    raw: u64,
    span: u64,
    text: (u64, u64),
    text_status: Vec<bool>,
    hosts: Vec<(u64, u64)>,
    /// Rows with status >= 500 per host.
    bad: Vec<u64>,
    errors: u64,
    latency: (u64, u64),
    slow: (u64, u64),
    window_hosts: u64,
    window_latency: u64,
}

/// The true answers: (query, variant, n, sum), and the raw bytes (time,
/// severity, source, line and field values, without field names).
pub fn expected(rows: u64, threads: usize) -> (Vec<(&'static str, u64, u64, u64)>, u64) {
    let p = params(rows);
    let init = || Counts {
        body: Vec::new(),
        raw: 0,
        span: 0,
        text: (0, 0),
        text_status: vec![false; 1000],
        hosts: vec![(0, 0); 200],
        bad: vec![0; 200],
        errors: 0,
        latency: (0, 0),
        slow: (0, 0),
        window_hosts: 0,
        window_latency: 0,
    };
    let all = parallel(0, rows / BATCH, threads, init, |b, s| {
        let mut body = std::mem::take(&mut s.body);
        batch(b, &mut body, |r| {
            let lat = u64::from(r.latency);
            s.raw += 8 + 1 + (r.source.len() + r.body.len()) as u64 + 2 + 8 + 4 + 16;
            s.span += u64::from(r.ts >= p.span.0 && r.ts < p.span.1);
            let h = usize::from(r.host[5] - b'0') * 100
                + usize::from(r.host[6] - b'0') * 10
                + usize::from(r.host[7] - b'0');
            s.hosts[h].0 += 1;
            s.hosts[h].1 += lat;
            s.bad[h] += u64::from(r.status >= 500);
            s.errors += u64::from(r.severity >= 5);
            if r.body.starts_with(b"ERROR timeout ") {
                s.text.0 += 1;
                s.text.1 += lat;
                s.text_status[usize::from(r.status)] = true;
            } else if let Some(ms) = latency_of(r.body) {
                s.latency.0 += 1;
                s.latency.1 += ms;
            }
            if r.ts >= p.window.0 && r.ts < p.window.1 {
                s.window_hosts += 1;
                s.window_latency += lat;
                if r.status == 200 && r.latency > 1900 {
                    s.slow.0 += 1;
                    s.slow.1 += lat;
                }
            }
        });
        s.body = body;
    });
    let sum = |f: &dyn Fn(&Counts) -> u64| all.iter().map(f).sum::<u64>();
    let mut bad: Vec<u64> = (0..200).map(|h| sum(&|c| c.bad[h])).collect();
    bad.sort_unstable_by(|a, b| b.cmp(a));
    let statuses = (0..1000).filter(|&s| all.iter().any(|c| c.text_status[s])).count() as u64;
    let seconds = rows.div_ceil(SEC / STEP);
    let minutes = rows.div_ceil(MINUTE / STEP);
    let mut out = vec![
        ("count", 0, sum(&|c| c.span), 0),
        ("hist", 0, seconds, rows),
        // Every source has an error in every minute, and every status rows.
        ("errors", 0, minutes * u64::from(SOURCES), sum(&|c| c.errors)),
        ("latency", 0, sum(&|c| c.latency.0), sum(&|c| c.latency.1)),
        ("text", 0, sum(&|c| c.text.0), sum(&|c| c.text.1)),
        ("text_by_status", 0, statuses, sum(&|c| c.text.1)),
        ("by_host", 0, 200, (0..200).map(|h| sum(&|c| c.hosts[h].1)).sum()),
        ("top_hosts", 0, 10, bad.iter().take(10).sum()),
        ("status_per_min", 0, minutes * 6, rows),
        ("slow_window", 0, sum(&|c| c.slow.0), sum(&|c| c.slow.1)),
        ("by_host_window", 0, 200, sum(&|c| c.window_latency)),
        ("trace_missing", 0, 0, 0),
    ];
    // The newest 100 errors of one host, from the end.
    let (mut n, mut lat) = (0, 0);
    for b in (0..rows / BATCH).rev() {
        let mut found = Vec::new();
        batch(b, &mut Vec::new(), |r| {
            if r.status >= 500 && r.host == ERR_HOST.as_bytes() {
                found.push(u64::from(r.latency));
            }
        });
        for l in found.iter().rev().take(100 - n) {
            n += 1;
            lat += l;
        }
        if n == 100 {
            break;
        }
    }
    out.push(("last_errors", 0, n as u64, lat));
    for v in 0..VARIANTS {
        let (tid, needle) = (&p.traces[v as usize], &p.needles[v as usize]);
        let i = rows / VARIANTS * v + rows / (2 * VARIANTS) + 3;
        let (mut t, mut nd) = ((0, 0), (0, 0));
        batch(i / BATCH, &mut Vec::new(), |r| {
            let l = u64::from(r.latency);
            if r.trace == tid.as_bytes() {
                t = (t.0 + 1, t.1 + l);
            }
            if String::from_utf8_lossy(r.body).contains(needle.as_str()) {
                nd = (nd.0 + 1, nd.1 + l);
            }
        });
        out.push(("trace", v, t.0, t.1));
        out.push(("needle", v, nd.0, nd.1));
    }
    (out, sum(&|c| c.raw))
}
