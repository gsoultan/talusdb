#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Fields and filters agree with a brute-force model over the rows written:
//! in memory, in flushed files, in compacted files with and without
//! templates and token sets, and after reopening; oldest and newest first,
//! with and without limits.

use std::path::PathBuf;
use std::time::Duration;

use talus::{
    Filter, Options, Query, SimEnv, Talus, Value, WriteBatch, field, severity_at_least, severity_is,
    source_in, source_is, text,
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

impl M {
    fn eval(&self, r: &Rec) -> bool {
        match self {
            M::All => true,
            M::Cmp(k, op, v) => r.values(k).iter().any(|x| cmp_vals(op, x, v)),
            M::Exists(k) => r.fields.iter().any(|(kk, _)| kk == k),
            M::Prefix(k, p) => r.values(k).iter().any(|x| matches!(x, V::S(s) if s.starts_with(p.as_str()))),
            M::Text(t) => r.body.windows(t.len().max(1)).any(|w| w == t.as_bytes()) || t.is_empty(),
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
                M::Text(String::from_utf8_lossy(&b[a..(a + len).min(b.len())]).into_owned())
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
        M::Text("connection refused".into()),
        M::And(Box::new(M::Cmp("status", ">=", V::I(500))), Box::new(M::Text("GET".into()))),
        M::Or(Box::new(M::Sev(6, u8::MAX)), Box::new(M::Not(Box::new(M::Text("api".into()))))),
        M::Cmp("neg", "<", V::I(-5)),
        M::Cmp("nan", "=", V::F(f64::NAN)),
        M::Cmp("nan", "<", V::F(1.0)),
        M::Not(Box::new(M::All)),
        M::Text(String::new()),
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
    // Aggregations refuse filters rather than ignore them.
    let f = field("ok").eq(true);
    let mut a = db.aggregator();
    assert!(db.aggregate(&talus::Aggregate::count(Query::all().filter(&f)), &mut a).is_err());
}
