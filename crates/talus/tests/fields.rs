#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Fields and filters agree with a brute-force model over the rows written:
//! in memory, in flushed files, in compacted files with and without
//! templates and token sets, and after reopening; oldest and newest first,
//! with and without limits.

use std::path::PathBuf;
use std::time::Duration;

use talus::{
    Aggregate, Filter, Key, Options, Query, SimEnv, Talus, Value, WriteBatch, field, phrase,
    severity_at_least, severity_is, source_in, source_is, text,
};
use talus_testkit::LogGen;

#[derive(Debug, Clone, PartialEq)]
enum V {
    I(i64),
    F(f64),
    B(bool),
    S(String),
}

impl V {
    fn kind(&self) -> u8 {
        match self {
            V::I(_) => 0,
            V::F(_) => 1,
            V::B(_) => 2,
            V::S(_) => 3,
        }
    }
    fn value(&self) -> Value<'_> {
        match self {
            V::I(i) => Value::Int(*i),
            V::F(f) => Value::Float(*f),
            V::B(b) => Value::Bool(*b),
            V::S(s) => Value::Str(s.as_bytes()),
        }
    }
}

#[derive(Debug, Clone)]
struct Rec {
    ts: u64,
    src: String,
    sev: u8,
    body: Vec<u8>,
    fields: Vec<(&'static str, V)>,
}

impl Rec {
    /// The last value of each kind for `key`.
    fn values(&self, key: &str) -> Vec<&V> {
        let mut last: [Option<&V>; 4] = [None; 4];
        for (k, v) in &self.fields {
            if *k == key {
                last[v.kind() as usize] = Some(v);
            }
        }
        last.into_iter().flatten().collect()
    }
}

/// A small deterministic random generator.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n.max(1)
    }
}

const HOSTS: [&str; 5] = ["api-1", "api-2", "db-1", "cache", ""];
const PATHS: [&str; 4] = ["/api/v1/users", "/api/v1/orders", "/health", "/login"];

fn gen_rows(seed: u64, n: usize) -> Vec<Rec> {
    let mut g = LogGen::new(seed, 5);
    let mut rng = Rng(seed | 1);
    let mut body = Vec::new();
    (0..n)
        .map(|i| {
            let r = g.next_into(&mut body);
            let mut fields = Vec::new();
            let status = [200, 200, 201, 301, 404, 500, 503][rng.below(7) as usize];
            fields.push(("status", V::I(status)));
            if rng.below(4) > 0 {
                fields.push(("host", V::S(HOSTS[rng.below(5) as usize].to_string())));
            }
            if rng.below(3) == 0 {
                fields.push(("lat", V::F(rng.below(10_000) as f64 / 10.0)));
            } else if rng.below(5) == 0 {
                fields.push(("lat", V::I(rng.below(1000) as i64)));
            }
            if rng.below(2) == 0 {
                fields.push(("ok", V::B(status < 400)));
            }
            if rng.below(10) == 0 {
                // A key seen with two kinds in one row.
                fields.push(("code", V::S(format!("E{}", rng.below(5)))));
                fields.push(("code", V::I(rng.below(5) as i64)));
            }
            if rng.below(3) == 0 {
                fields.push(("trace_id", V::S(format!("{:016x}", rng.below(u64::MAX)))));
            }
            if rng.below(20) == 0 {
                fields.push(("path", V::S(PATHS[rng.below(4) as usize].to_string())));
                // Duplicate key and kind in a row: the last one wins.
                fields.push(("path", V::S(PATHS[rng.below(4) as usize].to_string())));
            }
            if rng.below(50) == 0 {
                fields.push(("neg", V::I(-(rng.below(1 << 40) as i64))));
                fields.push(("nan", V::F(f64::NAN)));
            }
            let ts = r.ts - (i as u64 % 5) * 1_000_000;
            Rec { ts, src: format!("svc-{}", r.source), sev: r.severity, body: body.clone(), fields }
        })
        .collect()
}

/// A filter and its model.
#[derive(Debug, Clone)]
enum M {
    All,
    Cmp(&'static str, &'static str, V),
    Exists(&'static str),
    Prefix(&'static str, String),
    Text(String),
    Phrase(String),
    Sev(u8, u8),
    Src(String),
    And(Box<M>, Box<M>),
    Or(Box<M>, Box<M>),
    Not(Box<M>),
}

fn cmp_vals(op: &str, a: &V, b: &V) -> bool {
    use std::cmp::Ordering;
    let ord = match (a, b) {
        (V::I(x), V::I(y)) => Some(x.cmp(y)),
        (V::I(x), V::F(y)) => (*x as f64).partial_cmp(y),
        (V::F(x), V::I(y)) => x.partial_cmp(&(*y as f64)),
        (V::F(x), V::F(y)) => x.partial_cmp(y),
        (V::B(x), V::B(y)) => Some(x.cmp(y)),
        (V::S(x), V::S(y)) => Some(x.as_bytes().cmp(y.as_bytes())),
        _ => None,
    };
    let Some(o) = ord else { return false };
    match op {
        "=" => o == Ordering::Equal,
        "<" => o == Ordering::Less,
        "<=" => o != Ordering::Greater,
        ">" => o == Ordering::Greater,
        ">=" => o != Ordering::Less,
        _ => panic!("bad op"),
    }
}

/// Whether `line` has `n` with no letter, digit, `_` or non-ASCII byte of the
/// line going on at a like end of it.
fn has_phrase(line: &[u8], n: &[u8]) -> bool {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80;
    if n.is_empty() {
        return true;
    }
    (0..line.len()).any(|a| {
        let z = a + n.len();
        line[a..].starts_with(n)
            && !(a > 0 && word(line[a - 1]) && word(n[0]))
            && !(z < line.len() && word(line[z]) && word(n[n.len() - 1]))
    })
}

impl M {
    fn eval(&self, r: &Rec) -> bool {
        match self {
            M::All => true,
            M::Cmp(k, op, v) => r.values(k).iter().any(|x| cmp_vals(op, x, v)),
            M::Exists(k) => r.fields.iter().any(|(kk, _)| kk == k),
            M::Prefix(k, p) => r.values(k).iter().any(|x| matches!(x, V::S(s) if s.starts_with(p.as_str()))),
            M::Text(t) => r.body.windows(t.len().max(1)).any(|w| w == t.as_bytes()) || t.is_empty(),
            M::Phrase(t) => has_phrase(&r.body, t.as_bytes()),
            M::Sev(lo, hi) => (*lo..=*hi).contains(&r.sev),
            M::Src(s) => &r.src == s,
            M::And(a, b) => a.eval(r) && b.eval(r),
            M::Or(a, b) => a.eval(r) || b.eval(r),
            M::Not(a) => !a.eval(r),
        }
    }

    fn filter(&self) -> Filter {
        match self {
            M::All => Filter::all(),
            M::Cmp(k, op, v) => {
                let f = field(k);
                match *op {
                    "=" => f.eq(v.value()),
                    "<" => f.lt(v.value()),
                    "<=" => f.le(v.value()),
                    ">" => f.gt(v.value()),
                    ">=" => f.ge(v.value()),
                    _ => panic!("bad op"),
                }
            }
            M::Exists(k) => field(k).exists(),
            M::Prefix(k, p) => field(k).starts_with(p),
            M::Text(t) => text(t),
            M::Phrase(t) => phrase(t),
            M::Sev(lo, hi) if lo == hi => severity_is(*lo),
            M::Sev(lo, _) => severity_at_least(*lo),
            M::Src(s) => source_is(s),
            M::And(a, b) => a.filter() & b.filter(),
            M::Or(a, b) => a.filter() | b.filter(),
            M::Not(a) => !a.filter(),
        }
    }
}

fn leaf(rng: &mut Rng, rows: &[Rec]) -> M {
    let r = &rows[rng.below(rows.len() as u64) as usize];
    let ops = ["=", "<", "<=", ">", ">="];
    let op = ops[rng.below(5) as usize];
    match rng.below(12) {
        0 => M::Cmp("status", op, V::I([200, 404, 500, 503, 0][rng.below(5) as usize])),
        1 => M::Cmp("status", op, V::F([200.0, 499.5, 503.0][rng.below(3) as usize])),
        2 => M::Cmp("host", "=", V::S(HOSTS[rng.below(5) as usize].to_string())),
        3 => M::Cmp("lat", op, V::F(rng.below(1000) as f64)),
        4 => M::Cmp("ok", "=", V::B(rng.below(2) == 0)),
        5 => M::Cmp("code", op, if rng.below(2) == 0 { V::I(2) } else { V::S("E2".into()) }),
        6 => match r.values("trace_id").first() {
            Some(V::S(t)) => M::Cmp("trace_id", "=", V::S(t.clone())),
            _ => M::Cmp("trace_id", "=", V::S("0123456789abcdef".into())),
        },
        7 => M::Exists(["host", "lat", "code", "trace_id", "nope", "neg"][rng.below(6) as usize]),
        8 => M::Prefix(
            ["host", "path", "status"][rng.below(3) as usize],
            ["api", "/api/v1", "db"][rng.below(3) as usize].into(),
        ),
        9 => {
            // A piece of a real line, or a word that is nowhere.
            if rng.below(4) == 0 {
                M::Text("zzz-not-there".into())
            } else {
                let b = &r.body;
                let a = rng.below(b.len() as u64) as usize;
                let len = 1 + rng.below(12) as usize;
                let s = String::from_utf8_lossy(&b[a..(a + len).min(b.len())]).into_owned();
                if rng.below(2) == 0 {
                    M::Text(s)
                } else if rng.below(3) == 0 {
                    M::Phrase(s)
                } else {
                    // Whole words of a line.
                    let line = String::from_utf8_lossy(b);
                    let words: Vec<&str> = line.split(' ').collect();
                    let a = rng.below(words.len() as u64) as usize;
                    let n = 1 + rng.below(3) as usize;
                    M::Phrase(words[a..(a + n).min(words.len())].join(" "))
                }
            }
        }
        10 => {
            let s = rng.below(8) as u8;
            if rng.below(2) == 0 { M::Sev(s, s) } else { M::Sev(s, u8::MAX) }
        }
        _ => M::Src(format!("svc-{}", rng.below(7))),
    }
}

fn tree(rng: &mut Rng, rows: &[Rec], depth: u32) -> M {
    if depth == 0 || rng.below(3) == 0 {
        return leaf(rng, rows);
    }
    match rng.below(4) {
        0 => M::Not(Box::new(tree(rng, rows, depth - 1))),
        1 => M::Or(Box::new(tree(rng, rows, depth - 1)), Box::new(tree(rng, rows, depth - 1))),
        _ => M::And(Box::new(tree(rng, rows, depth - 1)), Box::new(tree(rng, rows, depth - 1))),
    }
}

fn filters(rows: &[Rec]) -> Vec<M> {
    let mut v = vec![
        M::All,
        M::Cmp("status", ">=", V::I(500)),
        M::Cmp("status", "=", V::F(503.0)),
        M::Cmp("status", "=", V::S("500".into())),
        M::Cmp("lat", ">", V::I(50)),
        M::Not(Box::new(M::Exists("host"))),
        M::Text("timeout".into()),
        M::Text("imeou".into()),
        M::Text("Timeout".into()),
        M::Not(Box::new(M::Text("upstream".into()))),
        M::Text("connection refused".into()),
        M::And(Box::new(M::Cmp("status", ">=", V::I(500))), Box::new(M::Text("GET".into()))),
        M::Or(Box::new(M::Sev(6, u8::MAX)), Box::new(M::Not(Box::new(M::Text("api".into()))))),
        M::Cmp("neg", "<", V::I(-5)),
        M::Cmp("nan", "=", V::F(f64::NAN)),
        M::Cmp("nan", "<", V::F(1.0)),
        M::Not(Box::new(M::All)),
        M::Text(String::new()),
        M::Phrase("timeout".into()),
        M::Phrase("imeout".into()),
        M::Phrase("connection refused".into()),
        M::Phrase("connection".into()),
        M::Phrase("=".into()),
        M::Phrase("GET /api".into()),
        M::Not(Box::new(M::Phrase("upstream".into()))),
        M::Phrase(String::new()),
    ];
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for _ in 0..60 {
        v.push(tree(&mut rng, rows, 3));
    }
    v
}

fn write_all<E: talus::Env>(db: &Talus<E>, rows: &[Rec], per_batch: usize) {
    let mut b = WriteBatch::new();
    for chunk in rows.chunks(per_batch) {
        b.clear();
        for r in chunk {
            b.push(r.ts, r.src.as_bytes(), r.sev, &r.body).unwrap();
            for (k, v) in &r.fields {
                b.field(k, v.value()).unwrap();
            }
        }
        db.write(&b).unwrap();
    }
}

fn opts(templates: bool, flush_tokens: bool) -> Options {
    Options {
        shards: 2,
        buffer_bytes: 256 << 10,
        buffer_rows: 1500,
        block_rows: 64,
        compaction_target_bytes: 1 << 30,
        compaction_max_small_files: 2,
        background_compaction: false,
        templates_after: if templates { Some(Duration::ZERO) } else { None },
        token_sets_on_flush: flush_tokens,
        id_fields: &["trace_id"],
        wal: talus::WalOptions { segment_size: 256 << 10, recycle: 2, buffer_capacity: 4 << 10 },
        ..Options::default()
    }
}

type Out = Vec<(u64, String, u8, Vec<u8>, Vec<(String, String)>)>;

fn fields_of(r: &Rec) -> Vec<(String, String)> {
    let mut seen: Vec<(String, u8)> = Vec::new();
    let mut out = Vec::new();
    for (k, v) in r.fields.iter().rev() {
        if seen.contains(&(k.to_string(), v.kind())) {
            continue;
        }
        seen.push((k.to_string(), v.kind()));
        out.push((k.to_string(), format!("{:?}", v.value())));
    }
    out.sort();
    out
}

fn model(rows: &[Rec], m: &M, start: u64, end: u64, rev: bool, limit: usize) -> (usize, Out) {
    let mut hits: Vec<&Rec> = rows.iter().filter(|r| r.ts >= start && r.ts < end && m.eval(r)).collect();
    hits.sort_by_key(|r| r.ts);
    if rev {
        hits.reverse();
    }
    let total = hits.len();
    let out = hits.into_iter().map(|r| (r.ts, r.src.clone(), r.sev, r.body.clone(), fields_of(r))).collect();
    let _ = limit;
    (total, out)
}

fn canon(mut v: Out) -> Out {
    v.sort();
    v
}

fn check<E: talus::Env>(db: &Talus<E>, rows: &[Rec], what: &str) -> talus::ScanStats {
    let mut s = db.scanner();
    let lo = rows.iter().map(|r| r.ts).min().unwrap();
    let hi = rows.iter().map(|r| r.ts).max().unwrap() + 1;
    let mut total = talus::ScanStats::default();
    let mut rng = Rng(77);
    for (i, m) in filters(rows).iter().enumerate() {
        let f = m.filter();
        let (start, end) = if i % 3 == 0 {
            (0, u64::MAX)
        } else {
            let a = lo + rng.below(hi - lo);
            (a, a + rng.below(hi - a + 1))
        };
        for rev in [false, true] {
            let limit = [usize::MAX, 1, 7, 100][rng.below(4) as usize];
            let mut q = Query::range(start, end).filter(&f).limit(limit as u64);
            if rev {
                q = q.newest_first();
            }
            let mut got: Out = Vec::new();
            let st = db
                .scan(&q, &mut s, |r| {
                    let mut fs: Vec<(String, String)> = r
                        .fields
                        .iter()
                        .map(|(k, v)| (String::from_utf8_lossy(k).into_owned(), format!("{v:?}")))
                        .collect();
                    fs.sort();
                    // `get` agrees with `iter`.
                    for (k, _) in r.fields.iter() {
                        assert!(r.fields.get(k).is_some());
                    }
                    got.push((
                        r.ts,
                        String::from_utf8_lossy(r.source).into_owned(),
                        r.severity,
                        r.body.to_vec(),
                        fs,
                    ));
                    true
                })
                .unwrap();
            let (n, want) = model(rows, m, start, end, rev, limit);
            // Order: timestamps never go backwards (forwards when newest first).
            for w in got.windows(2) {
                assert!(if rev { w[0].0 >= w[1].0 } else { w[0].0 <= w[1].0 }, "{what}: order");
            }
            if limit == usize::MAX || n <= limit {
                assert_eq!(canon(got), canon(want), "{what}: {f:?} rev={rev} range={start}..{end}");
            } else {
                assert_eq!(got.len(), limit, "{what}: {f:?} limit");
                // The rows returned are the first `limit` in order, up to ties.
                let edge = got.last().unwrap().0;
                for g in &got {
                    assert!(want.contains(g), "{what}: {f:?} returned a row that does not match");
                }
                let before = want.iter().filter(|w| if rev { w.0 > edge } else { w.0 < edge }).count();
                assert!(before < limit, "{what}: {f:?} skipped earlier rows");
            }
            total.blocks += st.blocks;
            total.blocks_skipped += st.blocks_skipped;
            total.files_skipped += st.files_skipped;
        }
        // Projection: one field, no log lines. Same rows, same values of
        // that field; bodies empty (rows still in memory may keep theirs).
        const KEYS: [&str; 5] = ["lat", "host", "code", "trace_id", "nope"];
        let key = KEYS[i % KEYS.len()];
        let sel = [key];
        let q = Query::range(start, end).filter(&f).select(&sel).without_body();
        let mut got: Out = Vec::new();
        db.scan(&q, &mut s, |r| {
            let mut fs: Vec<(String, String)> = r
                .fields
                .iter()
                .filter(|(k, _)| *k == key.as_bytes())
                .map(|(k, v)| (String::from_utf8_lossy(k).into_owned(), format!("{v:?}")))
                .collect();
            fs.sort();
            got.push((r.ts, String::from_utf8_lossy(r.source).into_owned(), r.severity, r.body.to_vec(), fs));
            true
        })
        .unwrap();
        let (_, want) = model(rows, m, start, end, false, usize::MAX);
        let mut want: Out = want
            .into_iter()
            .map(|(ts, src, sev, body, fs)| {
                (ts, src, sev, body, fs.into_iter().filter(|(k, _)| k == key).collect())
            })
            .collect();
        // Bodies: compare only where the scan returned one.
        let got_bodies: Vec<bool> = canon(got.clone()).iter().map(|g| g.3.is_empty()).collect();
        let mut got = canon(got);
        want = canon(want);
        assert_eq!(got.len(), want.len(), "{what}: {f:?} select {key}: row count");
        for ((g, w), empty) in got.iter_mut().zip(want.iter_mut()).zip(got_bodies) {
            if empty {
                w.3.clear();
            }
            assert_eq!(g, w, "{what}: {f:?} select {key}");
        }
    }
    total
}

#[test]
fn filters_match_brute_force_everywhere() {
    let rows = gen_rows(41, 6000);
    for (templates, flush_tokens) in [(false, false), (true, true)] {
        let env = SimEnv::new(41);
        let o = opts(templates, flush_tokens);
        let db = Talus::open_with(env.clone(), &PathBuf::from("/db"), o).unwrap();
        write_all(&db, &rows, 97);
        assert!(db.stats().memory_rows > 0);
        check(&db, &rows, "memory and files");
        db.flush().unwrap();
        let st = check(&db, &rows, "flushed");
        assert!(st.blocks_skipped > 0, "{st:?}");
        assert!(db.compact().unwrap() > 0);
        let st = check(&db, &rows, "compacted");
        assert!(st.blocks_skipped > 0, "{st:?}");
        db.close().unwrap();
        let db = Talus::open_with(env, &PathBuf::from("/db"), o).unwrap();
        check(&db, &rows, "reopened");
    }
}

#[test]
fn series_ordered_files_match_brute_force() {
    // Compacted blocks grouped by source and host (DESIGN.md 13.2.1):
    // scans still come out in time order, and filters and aggregations
    // find the same rows.
    let rows = gen_rows(45, 6000);
    for templates in [false, true] {
        let env = SimEnv::new(45);
        let o = Options { series_fields: Some(&["host", "code"]), ..opts(templates, false) };
        let db = Talus::open_with(env.clone(), &PathBuf::from("/db"), o).unwrap();
        write_all(&db, &rows, 97);
        db.flush().unwrap();
        assert!(db.compact().unwrap() > 0);
        check(&db, &rows, "series, compacted");
        check_aggs(&db, &rows, "series, compacted");
        db.close().unwrap();
        let db = Talus::open_with(env, &PathBuf::from("/db"), o).unwrap();
        check(&db, &rows, "series, reopened");
        // Compacting series-ordered files again keeps every row.
        assert!(db.compact().unwrap() <= 1);
        check_aggs(&db, &rows, "series, reopened");
    }
}

#[test]
fn id_lookups_skip_files_and_blocks() {
    let rows = gen_rows(43, 8000);
    let env = SimEnv::new(43);
    let mut o = opts(false, false);
    o.buffer_rows = 1000;
    let db = Talus::open_with(env, &PathBuf::from("/db"), o).unwrap();
    write_all(&db, &rows, 50);
    db.flush().unwrap();
    let mut s = db.scanner();
    let (mut looked, mut extra_files, mut extra_blocks, mut files) = (0u64, 0, 0, 0);
    for r in rows.iter().step_by(97) {
        let Some(V::S(t)) = r.values("trace_id").first().cloned() else { continue };
        let f = field("trace_id").eq(t.as_str());
        let mut n = 0;
        let st = db
            .scan(&Query::all().filter(&f), &mut s, |_| {
                n += 1;
                true
            })
            .unwrap();
        assert!(n >= 1);
        // Sets have about 1 false positive in 256 lookups.
        extra_files += st.files - st.files_skipped - 1;
        extra_blocks += st.blocks - 1;
        files += st.files;
        looked += 1;
    }
    assert!(looked > 10);
    assert!(extra_files * 30 <= files, "{extra_files} files opened needlessly of {files}");
    assert!(extra_blocks * 10 <= looked, "{extra_blocks} blocks read needlessly in {looked} lookups");
    // Unknown fields and sources skip every file.
    let f = field("nope").eq(1) | source_in(["svc-99"]);
    let st = db.scan(&Query::all().filter(&f), &mut s, |_| true).unwrap();
    assert_eq!((st.rows, st.blocks), (0, 0));
}

#[test]
fn phrases_find_one_line_reading_one_block() {
    for (templates, compact) in [(false, false), (false, true), (true, true)] {
        let env = SimEnv::new(46);
        let o = Options { buffer_rows: 1000, ..opts(templates, true) };
        let db = Talus::open_with(env.clone(), &PathBuf::from("/db"), o).unwrap();
        let mut b = WriteBatch::new();
        let id = |i: u64| format!("{:016x}", i.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 << 63);
        for i in 0..12_000u64 {
            b.push(i, b"api", 3, format!("GET /users request_id={} done in {} ms", id(i), i % 90).as_bytes())
                .unwrap();
            if b.len() == 100 {
                db.write(&b).unwrap();
                b.clear();
            }
        }
        db.flush().unwrap();
        if compact {
            db.compact().unwrap();
        }
        db.close().unwrap();
        let db = Talus::open_with(env, &PathBuf::from("/db"), o).unwrap();
        let (mut s, mut a) = (db.scanner(), db.aggregator());
        let (mut blocks, mut files, mut opened) = (0, 0, 0);
        for i in (0..12_000).step_by(601) {
            let f = phrase(format!("request_id={}", id(i)));
            let mut got = Vec::new();
            let st = db
                .scan(&Query::all().filter(&f), &mut s, |r| {
                    got.push(r.ts);
                    true
                })
                .unwrap();
            assert_eq!(got, [i], "templates {templates} compacted {compact}");
            assert_eq!(db.aggregate(&Aggregate::count(Query::all().filter(&f)), &mut a).unwrap().rows, 1);
            blocks += st.blocks;
            files += st.files;
            opened += st.files - st.files_skipped;
            // Part of the id is no whole word.
            let f = phrase(format!("request_id={}", &id(i)[..12]));
            assert_eq!(db.scan(&Query::all().filter(&f), &mut s, |_| true).unwrap().rows, 0);
        }
        // 20 lookups of up to 188 blocks each; word sets are wrong about
        // once in 256.
        assert!(blocks <= 45, "{blocks} blocks read for 20 lines");
        assert!(opened <= 22, "{opened} of {files} files opened for 20 lines");
    }
}

#[test]
fn newest_first_with_limit_reads_few_blocks() {
    let rows = gen_rows(44, 20_000);
    let env = SimEnv::new(44);
    let db = Talus::open_with(env, &PathBuf::from("/db"), opts(false, false)).unwrap();
    write_all(&db, &rows, 200);
    db.flush().unwrap();
    let mut s = db.scanner();
    let f = field("status").ge(500);
    let mut got = Vec::new();
    let st = db
        .scan(&Query::all().filter(&f).newest_first().limit(10), &mut s, |r| {
            got.push(r.ts);
            true
        })
        .unwrap();
    assert_eq!(got.len(), 10);
    let total_blocks: u64 = 20_000 / 64;
    assert!(st.blocks < total_blocks / 10, "{st:?}");
    let mut want: Vec<u64> = rows
        .iter()
        .filter(|r| r.values("status").iter().any(|v| matches!(v, V::I(x) if *x >= 500)))
        .map(|r| r.ts)
        .collect();
    want.sort_unstable();
    want.reverse();
    assert_eq!(got[..], want[..10]);
}

#[test]
fn field_errors() {
    let mut b = WriteBatch::new();
    assert!(b.field("a", 1).is_err());
    b.push(1, b"s", 0, b"x").unwrap();
    assert!(b.field("k".repeat(256), 1).is_err());
    assert!(b.field("v", "x".repeat(70_000).as_str()).is_err());
    b.field("ok", true).unwrap();
    assert_eq!(b.len(), 1);
    let mut deep = Filter::all();
    for _ in 0..300 {
        deep = !deep;
    }
    let env = SimEnv::new(45);
    let db = Talus::open_with(env, &PathBuf::from("/db"), opts(false, false)).unwrap();
    db.write(&b).unwrap();
    let mut s = db.scanner();
    assert!(db.scan(&Query::all().filter(&deep), &mut s, |_| true).is_err());
    let mut a = db.aggregator();
    assert!(db.aggregate(&Aggregate::count(Query::all().filter(&deep)), &mut a).is_err());
    // A field and a number of the message cannot both be measured.
    let q = Aggregate::count(Query::all()).message("x {}").measure("ok");
    assert!(matches!(db.aggregate(&q, &mut a), Err(talus::Error::InvalidQuery(_))));
    let f = field("ok").eq(true);
    db.aggregate(&Aggregate::count(Query::all().filter(&f)).measure("ok"), &mut a).unwrap();
    let b: Vec<_> = a.buckets().collect();
    assert_eq!((b.len(), b[0].count, b[0].measured, b[0].sum, b[0].avg()), (1, 1, 1, 1, Some(1.0)));
}

// ---------------------------------------------------------------------------
// Aggregations with filters, field groups and measured fields (step 7)

#[derive(Debug, Clone, Copy)]
enum AggGroup {
    Nothing,
    Source,
    Severity,
    Field(&'static str),
}

/// (window, group) to (count, measured, sum, min, max).
type AggOut = std::collections::BTreeMap<(u64, String), (u64, u64, i128, i64, i64)>;

fn group_name(r: &Rec, g: AggGroup) -> String {
    match g {
        AggGroup::Nothing => String::new(),
        AggGroup::Source => r.src.clone(),
        AggGroup::Severity => r.sev.to_string(),
        AggGroup::Field(k) => match r.values(k).first() {
            Some(v) => format!("{:?}", v.value()),
            None => "<missing>".to_string(),
        },
    }
}

fn key_name(k: Key<'_>) -> String {
    match k {
        Key::All => String::new(),
        Key::Source(s) => String::from_utf8_lossy(s).into_owned(),
        Key::Severity(s) => s.to_string(),
        Key::Value(v) => format!("{v:?}"),
        Key::Missing => "<missing>".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn agg_model(
    rows: &[Rec],
    m: &M,
    start: u64,
    end: u64,
    window: u64,
    g: AggGroup,
    measure: Option<&str>,
    min_sev: u8,
) -> AggOut {
    let mut out = AggOut::new();
    for r in rows.iter().filter(|r| r.ts >= start && r.ts < end && r.sev >= min_sev && m.eval(r)) {
        let w = if window == 0 { start } else { r.ts - r.ts % window };
        let e = out.entry((w, group_name(r, g))).or_insert((0, 0, 0, i64::MAX, i64::MIN));
        e.0 += 1;
        let v = measure.and_then(|k| {
            r.values(k).iter().find_map(|v| match v {
                V::I(i) => Some(*i),
                V::B(b) => Some(i64::from(*b)),
                _ => None,
            })
        });
        if let Some(v) = v {
            e.1 += 1;
            e.2 += i128::from(v);
            e.3 = e.3.min(v);
            e.4 = e.4.max(v);
        }
    }
    for e in out.values_mut() {
        if e.1 == 0 {
            (e.3, e.4) = (0, 0);
        }
    }
    out
}

fn check_aggs<E: talus::Env>(db: &Talus<E>, rows: &[Rec], what: &str) -> talus::AggStats {
    let mut a = db.aggregator();
    let lo = rows.iter().map(|r| r.ts).min().unwrap();
    let hi = rows.iter().map(|r| r.ts).max().unwrap() + 1;
    let ms = 1_000_000;
    let groups = [
        AggGroup::Nothing,
        AggGroup::Field("status"),
        AggGroup::Field("host"),
        AggGroup::Field("code"),
        AggGroup::Field("lat"),
        AggGroup::Field("ok"),
        AggGroup::Field("trace_id"),
        AggGroup::Field("nope"),
        AggGroup::Source,
        AggGroup::Severity,
    ];
    let measures = [None, Some("status"), Some("lat"), Some("neg"), Some("ok"), Some("nope")];
    let mut rng = Rng(91);
    let mut total = talus::AggStats::default();
    for (i, m) in filters(rows).iter().enumerate() {
        let f = m.filter();
        let (start, end) = if i % 3 == 0 {
            (0, u64::MAX)
        } else {
            let a = lo + rng.below(hi - lo);
            (a, a + rng.below(hi - a + 1))
        };
        // Without a filter too, every fourth time.
        let filtered = i % 4 != 1;
        let m = if filtered { m.clone() } else { M::All };
        let g = groups[i % groups.len()];
        let measure = measures[rng.below(measures.len() as u64) as usize];
        let window = [0, ms, 33 * ms, 1000 * ms][rng.below(4) as usize];
        let min_sev = [0, 0, 4][rng.below(3) as usize];
        let top = [0, 0, 1, 3][rng.below(4) as usize];
        let mut q = Query::range(start, end);
        if filtered {
            q = q.filter(&f);
        }
        let mut agg = Aggregate::count(q).window(window).min_severity(min_sev).top(top);
        agg = match g {
            AggGroup::Nothing => agg,
            AggGroup::Source => agg.by_source(),
            AggGroup::Severity => agg.by_severity(),
            AggGroup::Field(k) => agg.by_field(k),
        };
        if let Some(k) = measure {
            agg = agg.measure(k);
        }
        let st = db.aggregate(&agg, &mut a).unwrap();
        let want = agg_model(rows, &m, start, end, window, g, measure, min_sev);
        let mut got = AggOut::new();
        let mut per_window: std::collections::BTreeMap<u64, Vec<u64>> = Default::default();
        let mut last: Option<(u64, u64)> = None;
        for b in a.buckets() {
            assert!(b.count > 0);
            if top > 0 {
                // By window, then most rows first.
                if let Some((w, c)) = last {
                    assert!(w < b.window || (w == b.window && c >= b.count), "{what}: top order");
                }
                last = Some((b.window, b.count));
            }
            per_window.entry(b.window).or_default().push(b.count);
            let k = (b.window, key_name(b.key));
            assert!(got.insert(k, (b.count, b.measured, b.sum, b.min, b.max)).is_none(), "{what}: duplicate");
        }
        let ctx = format!(
            "{what}: {f:?} filtered={filtered} group={g:?} measure={measure:?} window={window} top={top}"
        );
        if top == 0 {
            assert_eq!(got, want, "{ctx}");
        } else {
            // Every bucket returned is right, and no bucket left out of a
            // window has more rows than one returned.
            for (k, v) in &got {
                assert_eq!(want.get(k), Some(v), "{ctx}: {k:?}");
            }
            for (w, counts) in &per_window {
                let all: Vec<u64> = want.iter().filter(|(k, _)| k.0 == *w).map(|(_, v)| v.0).collect();
                assert_eq!(counts.len(), all.len().min(top), "{ctx}: groups kept in window {w}");
                let least = counts.iter().min().copied().unwrap_or(0);
                let mut sorted = all.clone();
                sorted.sort_unstable_by(|a, b| b.cmp(a));
                assert!(sorted.get(counts.len()).is_none_or(|&c| c <= least), "{ctx}: not the top groups");
            }
            let windows: std::collections::BTreeSet<u64> = want.keys().map(|k| k.0).collect();
            assert_eq!(windows.len(), per_window.len(), "{ctx}: windows");
        }
        let rows_counted: u64 = want.values().map(|v| v.0).sum();
        assert_eq!(st.rows, rows_counted, "{ctx}: stats");
        total.rows += st.rows;
        total.blocks_skipped += st.blocks_skipped;
        total.blocks_read += st.blocks_read;
    }
    total
}

#[test]
fn aggregations_with_filters_and_field_groups_match_brute_force() {
    let rows = gen_rows(47, 6000);
    for (templates, flush_tokens) in [(false, false), (true, true)] {
        let env = SimEnv::new(47);
        let o = opts(templates, flush_tokens);
        let db = Talus::open_with(env.clone(), &PathBuf::from("/db"), o).unwrap();
        write_all(&db, &rows, 97);
        assert!(db.stats().memory_rows > 0);
        check_aggs(&db, &rows, "memory and files");
        db.flush().unwrap();
        let st = check_aggs(&db, &rows, "flushed");
        assert!(st.blocks_skipped > 0 && st.blocks_read > 0, "{st:?}");
        assert!(db.compact().unwrap() > 0);
        let st = check_aggs(&db, &rows, "compacted");
        assert!(st.blocks_skipped > 0 && st.blocks_read > 0, "{st:?}");
        db.close().unwrap();
        let db = Talus::open_with(env, &PathBuf::from("/db"), o).unwrap();
        check_aggs(&db, &rows, "reopened");
    }
}

#[test]
fn group_by_field_orders_values_and_counts_text() {
    let env = SimEnv::new(48);
    let db = Talus::open_with(env, &PathBuf::from("/db"), opts(false, false)).unwrap();
    let mut b = WriteBatch::new();
    let lines = [
        (503, "api-2", "GET /a upstream timeout", 900),
        (200, "api-1", "GET /a ok", 12),
        (503, "api-1", "POST /b upstream timeout", 1500),
        (-1, "api-1", "GET /c timeout while reading", 30),
        (200, "api-2", "GET /a ok", 8),
    ];
    for (i, (status, host, line, lat)) in lines.iter().enumerate() {
        b.push(1000 + i as u64, b"web", 3, line.as_bytes()).unwrap();
        b.field("status", *status).unwrap();
        b.field("host", *host).unwrap();
        b.field("latency_ms", *lat).unwrap();
    }
    b.push(2000, b"web", 3, b"no fields, timeout").unwrap();
    db.write(&b).unwrap();
    let mut a = db.aggregator();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        let t = text("timeout");
        db.aggregate(
            &Aggregate::count(Query::all().filter(&t)).by_field("status").measure("latency_ms"),
            &mut a,
        )
        .unwrap();
        let got: Vec<_> = a.buckets().map(|b| (b.key, b.count, b.measured, b.sum, b.min, b.max)).collect();
        assert_eq!(
            got,
            vec![
                (Key::Value(Value::Int(-1)), 1, 1, 30, 30, 30),
                (Key::Value(Value::Int(503)), 2, 2, 2400, 900, 1500),
                (Key::Missing, 1, 0, 0, 0, 0),
            ],
            "flushed={flushed}"
        );
        // Top 1 host by rows.
        db.aggregate(&Aggregate::count(Query::all()).by_field("host").top(1), &mut a).unwrap();
        let got: Vec<_> = a.buckets().map(|b| (b.key, b.count)).collect();
        assert_eq!(got, vec![(Key::Value(Value::Str(b"api-1")), 3)]);
    }
}

/// Whoever writes the rows may name fields freely: a log shipper passes on
/// names from requests, say. More names than one block can hold must split
/// the rows over blocks, not stop the database.
#[test]
fn more_field_names_than_a_block_holds() {
    const ROWS: u64 = 12_000;
    let env = SimEnv::new(7);
    let dir = PathBuf::from("/db");
    let opts = || Options {
        shards: 1,
        compaction_max_small_files: 1,
        background_compaction: false,
        ..Options::default()
    };
    let check = |db: &Talus<SimEnv>| {
        let mut n = 0;
        db.scan(&Query::all(), &mut db.scanner(), |row| {
            assert_eq!(row.fields.get(format!("name-{}", row.ts)), Some(Value::Int(row.ts as i64)));
            n += 1;
            true
        })
        .unwrap();
        assert_eq!(n, ROWS);
        let last = field("name-11999").exists();
        let st = db.scan(&Query::all().filter(&last), &mut db.scanner(), |_| true).unwrap();
        assert_eq!(st.rows, 1);
    };
    let db = Talus::open_with(env.clone(), &dir, opts()).unwrap();
    let mut b = WriteBatch::new();
    // Two files, so that compaction meets the names of both.
    for half in 0..2 {
        b.clear();
        for ts in half * ROWS / 2..(half + 1) * ROWS / 2 {
            b.push(ts, b"s", 3, b"line").unwrap();
            b.field(format!("name-{ts}"), ts as i64).unwrap();
        }
        db.write(&b).unwrap();
        db.flush().unwrap();
    }
    check(&db);
    assert!(db.compact().unwrap() > 0);
    check(&db);
    db.close().unwrap();
    check(&Talus::open_with(env, &dir, opts()).unwrap());

    // One row cannot be split, so what a row may hold is checked as it is
    // built.
    b.clear();
    b.push(1, b"s", 3, b"line").unwrap();
    let taken = (0..10_000).take_while(|i| b.field(format!("f{i}"), 1).is_ok()).count();
    assert_eq!(taken, talus::MAX_FIELDS);
}
