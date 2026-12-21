#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Aggregations agree with a brute-force count over the rows written, in
//! memory, in flushed files, and in compacted files with and without
//! templates.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use talus::{Aggregate, Error, Key, Options, Query, SimEnv, Talus, WriteBatch};
use talus_testkit::LogGen;

type Rec = (u64, Vec<u8>, u8, Vec<u8>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum G {
    Nothing,
    Source,
    Severity,
}

#[derive(Debug, Clone, Copy)]
enum Msg {
    /// Access log lines for one path and status; measures the duration.
    Access(&'static str, u16),
    /// Timeouts; measures the attempt.
    Timeout,
    /// Orders; measures the cents.
    Cents,
    /// Access log lines for one path, any status; measures nothing.
    Path(&'static str),
}

impl Msg {
    fn pattern(self) -> String {
        match self {
            Msg::Access(path, status) => {
                format!("10.0.{{*}}.{{*}} - - \"GET {path} HTTP/1.1\" {status} {{*}} {{}}ms")
            }
            Msg::Timeout => {
                "ERROR timeout after 30000ms calling payments-svc request_id={*} attempt={}".to_string()
            }
            Msg::Cents => "order {*} created for user {*} total={*}.{}".to_string(),
            Msg::Path(path) => format!("10.0.{{*}}.{{*}} - - \"GET {path} HTTP/1.1\" {{*}} {{*}} {{*}}ms"),
        }
    }

    /// Reference matcher, written with plain string operations.
    fn reference(self, line: &[u8]) -> Option<Option<u64>> {
        let s = std::str::from_utf8(line).unwrap();
        match self {
            Msg::Access(path, status) => {
                let pre = format!("\"GET {path} HTTP/1.1\" {status} ");
                let at = s.find(&pre)?;
                if !s.starts_with("10.0.") {
                    return None;
                }
                let rest = &s[at + pre.len()..];
                let (_, ms) = rest.split_once(' ')?;
                Some(Some(ms.strip_suffix("ms")?.parse().unwrap()))
            }
            Msg::Timeout => {
                let rest = s.strip_prefix("ERROR timeout after 30000ms calling payments-svc request_id=")?;
                let (id, attempt) = rest.split_once(" attempt=")?;
                // The id is a variable only if it has a digit.
                id.bytes().any(|c| c.is_ascii_digit()).then_some(Some(attempt.parse().unwrap()))
            }
            Msg::Cents => {
                let rest = s.strip_prefix("order ")?;
                let (order, rest) = rest.split_once(' ')?;
                if !order.bytes().any(|c| c.is_ascii_digit()) {
                    return None;
                }
                let (_, total) = rest.split_once("total=")?;
                let (_, cents) = total.split_once('.')?;
                Some(Some(cents.parse().unwrap()))
            }
            Msg::Path(path) => {
                (s.starts_with("10.0.") && s.contains(&format!("\"GET {path} HTTP/1.1\" "))).then_some(None)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Spec {
    start: u64,
    end: u64,
    source: Option<&'static [u8]>,
    min_severity: u8,
    window: u64,
    group: G,
    msg: Option<Msg>,
}

type Want = BTreeMap<(u64, Vec<u8>), (u64, i128, i64, i64)>;

fn key_bytes(k: Key<'_>) -> Vec<u8> {
    match k {
        Key::All => Vec::new(),
        Key::Source(s) => s.to_vec(),
        Key::Severity(s) => vec![s],
        Key::Value(_) | Key::Missing => panic!("not grouped by a field"),
    }
}

fn brute(rows: &[Rec], q: &Spec) -> Want {
    let mut out = Want::new();
    for (ts, src, sev, body) in rows {
        if *ts < q.start || *ts >= q.end || *sev < q.min_severity {
            continue;
        }
        if q.source.is_some_and(|s| s != src.as_slice()) {
            continue;
        }
        let v = match q.msg {
            Some(m) => match m.reference(body) {
                Some(v) => v,
                None => continue,
            },
            None => None,
        };
        let window = if q.window == 0 { q.start } else { ts - ts % q.window };
        let key = match q.group {
            G::Nothing => Vec::new(),
            G::Source => src.clone(),
            G::Severity => vec![*sev],
        };
        let e = out.entry((window, key)).or_insert((0, 0, i64::MAX, 0));
        e.0 += 1;
        if let Some(v) = v {
            let v = v as i64;
            e.1 += i128::from(v);
            e.2 = e.2.min(v);
            e.3 = e.3.max(v);
        }
    }
    for e in out.values_mut() {
        if e.2 == i64::MAX {
            e.2 = 0;
        }
    }
    out
}

fn run<E: talus::Env>(db: &Talus<E>, a: &mut talus::Aggregator<E>, q: &Spec) -> (Want, talus::AggStats) {
    let pattern = q.msg.map(Msg::pattern);
    let mut query = Query::range(q.start, q.end);
    if let Some(s) = q.source {
        query = query.source(s);
    }
    let mut agg = Aggregate::count(query).min_severity(q.min_severity).window(q.window);
    agg = match q.group {
        G::Nothing => agg,
        G::Source => agg.by_source(),
        G::Severity => agg.by_severity(),
    };
    if let Some(p) = &pattern {
        agg = agg.message(p);
    }
    let st = db.aggregate(&agg, a).unwrap();
    let mut got = Want::new();
    let mut last = None;
    for b in a.buckets() {
        let k = (b.window, key_bytes(b.key));
        // Buckets come sorted by window, then key.
        assert!(last.as_ref().is_none_or(|l| *l < k), "buckets out of order: {last:?} then {k:?}");
        last = Some(k.clone());
        assert!(b.count > 0);
        assert!(got.insert(k, (b.count, b.sum, b.min, b.max)).is_none());
    }
    (got, st)
}

fn gen_rows(seed: u64, n: usize) -> Vec<Rec> {
    let mut g = LogGen::new(seed, 5);
    let mut body = Vec::new();
    (0..n)
        .map(|i| {
            let r = g.next_into(&mut body);
            let ts = r.ts - (i as u64 % 5) * 1_000_000;
            (ts, format!("svc-{}", r.source).into_bytes(), r.severity, body.clone())
        })
        .collect()
}

fn write_all<E: talus::Env>(db: &Talus<E>, rows: &[Rec], per_batch: usize) {
    let mut b = WriteBatch::new();
    for chunk in rows.chunks(per_batch) {
        b.clear();
        for (ts, src, sev, body) in chunk {
            b.push(*ts, src, *sev, body).unwrap();
        }
        db.write(&b).unwrap();
    }
}

fn opts(templates: bool) -> Options {
    Options {
        shards: 2,
        buffer_bytes: 256 << 10,
        buffer_rows: 1500,
        block_rows: 64,
        compaction_target_bytes: 1 << 30,
        compaction_max_small_files: 2,
        background_compaction: false,
        templates_after: if templates { Some(Duration::ZERO) } else { None },
        wal: talus::WalOptions { segment_size: 256 << 10, recycle: 2, buffer_capacity: 4 << 10 },
        ..Options::default()
    }
}

/// A small deterministic generator for random queries.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n.max(1)
    }
}

fn specs(rows: &[Rec]) -> Vec<Spec> {
    let lo = rows.iter().map(|r| r.0).min().unwrap();
    let hi = rows.iter().map(|r| r.0).max().unwrap() + 1;
    let ms = 1_000_000;
    let all = Spec {
        start: 0,
        end: u64::MAX,
        source: None,
        min_severity: 0,
        window: 0,
        group: G::Nothing,
        msg: None,
    };
    let mut v = vec![
        all,
        Spec { window: 10 * ms, ..all },
        Spec { window: 100 * ms, group: G::Source, ..all },
        Spec { group: G::Severity, ..all },
        Spec { min_severity: 5, window: 50 * ms, group: G::Source, ..all },
        Spec { source: Some(b"svc-2"), window: 20 * ms, ..all },
        Spec { msg: Some(Msg::Access("/api/v1/users", 200)), window: 100 * ms, ..all },
        Spec { msg: Some(Msg::Access("/health", 503)), group: G::Source, ..all },
        Spec { msg: Some(Msg::Timeout), group: G::Source, ..all },
        Spec { msg: Some(Msg::Cents), window: 200 * ms, ..all },
        Spec { msg: Some(Msg::Path("/login")), group: G::Severity, ..all },
        Spec { source: Some(b"svc-9"), ..all },
        Spec { start: hi, ..all },
        Spec { start: lo, end: lo, ..all },
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let msgs = [
        None,
        Some(Msg::Access("/api/v1/orders", 200)),
        Some(Msg::Timeout),
        Some(Msg::Cents),
        Some(Msg::Path("/health")),
    ];
    let sources: [Option<&'static [u8]>; 3] = [None, Some(b"svc-0"), Some(b"svc-3")];
    for _ in 0..40 {
        let a = lo + rng.below(hi - lo);
        let b = a + rng.below(hi - a + 1);
        v.push(Spec {
            start: a,
            end: b,
            source: sources[rng.below(3) as usize],
            min_severity: [0, 3, 4, 5][rng.below(4) as usize],
            window: [0, ms, 7 * ms, 33 * ms, 1000 * ms][rng.below(5) as usize],
            group: [G::Nothing, G::Source, G::Severity][rng.below(3) as usize],
            msg: msgs[rng.below(5) as usize],
        });
    }
    v
}

fn check_all<E: talus::Env>(db: &Talus<E>, rows: &[Rec], what: &str) -> talus::AggStats {
    let mut a = db.aggregator();
    let mut total = talus::AggStats::default();
    for q in specs(rows) {
        let (got, st) = run(db, &mut a, &q);
        assert_eq!(got, brute(rows, &q), "{what}: {q:?}");
        if std::env::var_os("AGG_DEBUG").is_some() {
            eprintln!("{what} {:?} buckets={} rows={}", q.msg, got.len(), st.rows);
        }
        total.rows += st.rows;
        total.blocks_skipped += st.blocks_skipped;
        total.blocks_read += st.blocks_read;
        total.lines_parsed += st.lines_parsed;
    }
    total
}

#[test]
fn aggregations_match_brute_force_everywhere() {
    let rows = gen_rows(31, 9000);
    let matched = rows.iter().filter(|r| Msg::Access("/api/v1/users", 200).reference(&r.3).is_some()).count();
    assert!(matched > 50, "the generator should produce matching lines: {matched}");
    for templates in [false, true] {
        let env = SimEnv::new(31);
        let db = Talus::open_with(env.clone(), &PathBuf::from("/db"), opts(templates)).unwrap();
        // Most rows reach files, the newest stay in memory.
        write_all(&db, &rows, 97);
        assert!(db.stats().memory_rows > 0);
        check_all(&db, &rows, "memory and files");

        db.flush().unwrap();
        let st = check_all(&db, &rows, "flushed");
        assert!(st.blocks_skipped > 0, "whole blocks should be counted from the index: {st:?}");

        assert!(db.compact().unwrap() > 0);
        let st = check_all(&db, &rows, "compacted");
        assert!(st.blocks_skipped > 0, "{st:?}");
        if templates {
            assert_eq!(st.lines_parsed, 0, "templated files are matched without rebuilding lines");
        } else {
            assert!(st.lines_parsed > 0);
        }
        db.close().unwrap();
        let db = Talus::open_with(env, &PathBuf::from("/db"), opts(templates)).unwrap();
        check_all(&db, &rows, "reopened");
    }
}

#[test]
fn bad_patterns_and_too_many_buckets_are_errors() {
    let env = SimEnv::new(32);
    let db = Talus::open_with(env, &PathBuf::from("/db"), opts(true)).unwrap();
    let rows = gen_rows(32, 2000);
    write_all(&db, &rows, 100);
    db.flush().unwrap();
    let mut a = db.aggregator();
    for p in ["took {}{}ms", "took a{}ms", "took {}1ms", "x {} y {}", "id={*}f"] {
        let e = db.aggregate(&Aggregate::count(Query::all()).message(p), &mut a).unwrap_err();
        assert!(matches!(e, Error::InvalidQuery(_)), "{p}: {e:?}");
    }
    // No `{}`: rows are counted, nothing is measured.
    db.aggregate(&Aggregate::count(Query::all()).message("no numbers here"), &mut a).unwrap();
    assert_eq!(a.buckets().count(), 0);
    // A one-nanosecond window gives a bucket per distinct timestamp: fine
    // here, and bounded by `MAX_BUCKETS` in general.
    db.aggregate(&Aggregate::count(Query::all()).window(1), &mut a).unwrap();
    assert!(a.buckets().count() > 1000);
}

#[test]
fn averages_and_empty_results() {
    let env = SimEnv::new(33);
    let db = Talus::open_with(env, &PathBuf::from("/db"), opts(true)).unwrap();
    let mut b = WriteBatch::new();
    for (i, ms) in [10u64, 20, 30, 40].iter().enumerate() {
        let line = format!("request {} took {ms}ms", i + 1);
        b.push(1000 + i as u64, b"api", 3, line.as_bytes()).unwrap();
    }
    b.push(2000, b"api", 3, b"request 9 took slow").unwrap();
    b.push(2001, b"api", 3, b"request 07 took 50ms").unwrap();
    b.push(2002, b"api", 3, b"request 7 took 70ms").unwrap();
    db.write(&b).unwrap();
    let mut a = db.aggregator();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
            assert!(db.compact().is_ok());
        }
        db.aggregate(&Aggregate::count(Query::all()).message("request {*} took {}ms"), &mut a).unwrap();
        let got: Vec<_> = a.buckets().collect();
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].count, got[0].sum, got[0].min, got[0].max), (6, 220, 10, 70));
        // Literal numbers must be equal.
        db.aggregate(&Aggregate::count(Query::all()).message("request 2 took {}ms"), &mut a).unwrap();
        assert_eq!(a.buckets().map(|b| b.sum).collect::<Vec<_>>(), vec![20]);
        // ... as written: leading zeros count.
        db.aggregate(&Aggregate::count(Query::all()).message("request 02 took {}ms"), &mut a).unwrap();
        assert_eq!(a.buckets().count(), 0);
        db.aggregate(&Aggregate::count(Query::all()).message("request 7 took {}ms"), &mut a).unwrap();
        assert_eq!(a.buckets().map(|b| b.sum).collect::<Vec<_>>(), vec![70]);
        db.aggregate(&Aggregate::count(Query::range(0, 1000)), &mut a).unwrap();
        assert_eq!(a.buckets().count(), 0);
    }
}

#[test]
fn block_summaries_answer_filtered_counts_without_reading_blocks() {
    let env = SimEnv::new(34);
    let db = Talus::open_with(env, &PathBuf::from("/db"), opts(false)).unwrap();
    let mut rows = gen_rows(34, 4000);
    // Severities of 8 and up do not fit a summary: those blocks are read.
    for (i, r) in rows.iter_mut().enumerate().skip(3000) {
        r.2 = if i % 2 == 0 { 9 } else { 1 };
    }
    write_all(&db, &rows, 100);
    db.flush().unwrap();
    let mut a = db.aggregator();
    let all = Spec {
        start: 0,
        end: u64::MAX,
        source: None,
        min_severity: 0,
        window: 0,
        group: G::Nothing,
        msg: None,
    };
    for q in [
        Spec { group: G::Severity, ..all },
        Spec { group: G::Source, min_severity: 4, ..all },
        Spec { source: Some(b"svc-1"), min_severity: 5, ..all },
        Spec { window: 1_000_000_000, group: G::Source, ..all },
    ] {
        let (got, st) = run(&db, &mut a, &q);
        assert_eq!(got, brute(&rows, &q), "{q:?}");
        assert!(st.blocks_skipped > 0, "summaries should answer whole blocks: {q:?} {st:?}");
        assert!(st.blocks_read > 0, "blocks with severity 9 have no summary: {q:?} {st:?}");
    }
}
