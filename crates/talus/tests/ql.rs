#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! The text query language: typed queries compile to the same filters,
//! queries and aggregations as the builder API, and run with the same
//! results.

use std::path::PathBuf;

use proptest::prelude::*;
use talus::{
    Aggregate, Filter, GroupBy, Options, ParseError, Query, SimEnv, Talus, TextQuery, WriteBatch, field,
    parse_query, parse_query_at, phrase, severity_at_least, severity_at_most, severity_is, source_in,
    source_is, text,
};

const MIN: u64 = 60_000_000_000;
const HOUR: u64 = 60 * MIN;

fn p(s: &str) -> TextQuery {
    parse_query(s).unwrap_or_else(|e| panic!("{s:?}: {e}"))
}

fn filter_of(s: &str) -> Filter {
    p(s).filter.unwrap_or_else(|| panic!("{s:?} has no filter"))
}

fn fails(s: &str) -> ParseError {
    match parse_query(s) {
        Ok(q) => panic!("{s:?} parsed: {q:?}"),
        Err(e) => e,
    }
}

#[test]
fn terms_compile_to_builder_filters() {
    let cases: Vec<(&str, Filter)> = vec![
        ("timeout", text("timeout")),
        (r#""connection refused""#, text("connection refused")),
        ("'it''s'", text("it") & text("s")),
        ("-debug", !text("debug")),
        ("status = 500", field("status").eq(500)),
        ("status == 500", field("status").eq(500)),
        ("status != 500", field("status").ne(500)),
        ("status>=500", field("status").ge(500)),
        ("latency < 2.5", field("latency").lt(2.5)),
        ("latency <= -3", field("latency").le(-3)),
        ("n > 7", field("n").gt(7)),
        ("ok = true", field("ok").eq(true)),
        ("host = api-1", field("host").eq("api-1")),
        (r#"host = "500""#, field("host").eq("500")),
        ("host in (api-1, api-2)", field("host").eq("api-1") | field("host").eq("api-2")),
        ("status in 500..599", field("status").between(500, 599)),
        ("path ^= /api/v2", field("path").starts_with("/api/v2")),
        ("exists(user_id)", field("user_id").exists()),
        ("missing(user_id)", field("user_id").missing()),
        (r#"phrase("request_id=8f3a")"#, phrase("request_id=8f3a")),
        ("not phrase(timeout)", !phrase("timeout")),
        ("-phrase(timeout)", !phrase("timeout")),
        ("-exists(user_id)", !field("user_id").exists()),
        // Only a word before `(` is the term.
        ("phrase", text("phrase")),
        (r#"exists("level")"#, field("level").exists()),
        (r#""level" = 3"#, field("level").eq(3)),
        ("level >= warn", severity_at_least(4)),
        ("level>=WARNING", severity_at_least(4)),
        ("level = error", severity_is(5)),
        ("severity <= 3", severity_at_most(3)),
        ("level < info", severity_at_most(2)),
        ("level > info", severity_at_least(4)),
        ("level != debug", !severity_is(2)),
        ("level in debug..warn", severity_at_least(2) & severity_at_most(4)),
        ("level in (trace, fatal)", severity_is(1) | severity_is(6)),
        ("level < 0", !Filter::all()),
        ("source != web-1", !source_is("web-1")),
        ("source in (a, b)", source_in(["a", "b"])),
        ("body ~ timeout", text("timeout")),
        (r#"message ~ "a b""#, text("a b")),
        // An `in` not followed by a list or range is just a word.
        ("error in handler", text("error") & text("in") & text("handler")),
    ];
    for (s, want) in cases {
        assert_eq!(filter_of(s), want, "{s:?}");
    }
}

#[test]
fn combinators_and_precedence() {
    let a = || text("a1");
    let b = || text("b1");
    let c = || text("c1");
    assert_eq!(filter_of("a1 b1"), a() & b());
    assert_eq!(filter_of("a1 and b1"), a() & b());
    assert_eq!(filter_of("a1 AND b1"), a() & b());
    assert_eq!(filter_of("a1 or b1"), a() | b());
    assert_eq!(filter_of("a1 or b1 c1"), a() | (b() & c()));
    assert_eq!(filter_of("(a1 or b1) c1"), (a() | b()) & c());
    assert_eq!(filter_of("not a1 b1"), !a() & b());
    assert_eq!(filter_of("!(a1 or b1)"), !(a() | b()));
    assert_eq!(filter_of("-(a1 b1)"), !(a() & b()));
    assert_eq!(filter_of("-\"a1\""), !a());
    assert_eq!(filter_of("a1 or (b1)"), a() | b());
    // Long chains become balanced trees, so they stay under the depth limit.
    let many: Vec<String> = (0..2000).map(|i| format!("w{i}")).collect();
    let f = filter_of(&many.join(" or "));
    let q = Query::all().filter(&f);
    let db = Talus::open_with(SimEnv::new(1), &PathBuf::from("/db"), Options::default()).unwrap();
    let mut s = db.scanner();
    db.scan(&q, &mut s, |_| true).unwrap();
}

#[test]
fn query_parts() {
    let q = p(
        r#"since=2026-12-01 until=2026-12-02 source="api-7/nginx" status>=500 | sort -ts | limit 100 | fields status, host, -body"#,
    );
    assert_eq!(q.start, 1_796_083_200_000_000_000);
    assert_eq!(q.end, 1_796_169_600_000_000_000);
    assert_eq!(q.source.as_deref(), Some(&b"api-7/nginx"[..]));
    assert_eq!(q.filter, Some(field("status").ge(500)));
    assert!(q.newest_first);
    assert_eq!(q.limit, 100);
    assert_eq!(q.fields, ["status", "host"]);
    assert!(!q.body);
    assert!(q.aggregate.is_none());

    // A second source stays in the filter, so both must hold.
    let q = p("source=a source=b");
    assert_eq!(q.source.as_deref(), Some(&b"a"[..]));
    assert_eq!(q.filter, Some(source_is("b")));

    // Time terms intersect.
    let q = p("ts >= 100 ts < 200 ts <= 150 ts > 120");
    assert_eq!((q.start, q.end), (121, 151));
    let q = p("ts in 100..200");
    assert_eq!((q.start, q.end), (100, 201));
    let q = p("ts = 5");
    assert_eq!((q.start, q.end), (5, 6));
    let q = p("range=2026-12-01..2026-12-01T12:00");
    assert_eq!((q.start, q.end), (1_796_083_200_000_000_000, 1_796_126_400_000_000_000));

    // Relative times count back from now.
    let now = 10 * HOUR;
    let q = parse_query_at("range=1h30m", now).unwrap();
    assert_eq!((q.start, q.end), (now - 90 * MIN, u64::MAX));
    let q = parse_query_at("since=2h until=1h", now).unwrap();
    assert_eq!((q.start, q.end), (now - 2 * HOUR, now - HOUR));

    // Empty and match-everything queries.
    assert_eq!(p(""), p("*"));
    assert_eq!(p("").query(), Query::all());
    assert_eq!(p("   | sort ts").query(), Query::all());

    let q = p("level>=error | histogram 1m by source");
    assert_eq!(q.filter, None);
    let agg = q.aggregate().unwrap();
    assert_eq!(agg, Aggregate::count(Query::all()).min_severity(5).window(MIN).by_source());
    let q = p("source=web-1 | count by level");
    assert_eq!(q.aggregate().unwrap(), Aggregate::count(Query::all().source(b"web-1")).by_severity());
    let q = p(r#"| match "GET /api {*} took {}ms""#);
    assert_eq!(q.aggregate().unwrap(), Aggregate::count(Query::all()).message("GET /api {*} took {}ms"));
    let q = p("level=error | count");
    assert_eq!(q.filter, Some(severity_is(5)), "only level >= x becomes the aggregation's minimum");
    assert_eq!("x | head 3".parse::<TextQuery>().unwrap().limit, 3);
}

#[test]
fn errors_say_where() {
    let cases: &[(&str, usize, &str)] = &[
        ("status >= ", 10, "expected a value"),
        ("(a b", 4, "expected ')'"),
        ("a b)", 3, "unbalanced ')'"),
        (r#""abc"#, 0, "unterminated string"),
        (r#""a\q""#, 2, "unknown escape in string"),
        ("level >= loud", 9, "expected a level: trace .. fatal, or 0 to 255"),
        ("since=1h", 6, "a relative time needs the current time (parse_query_at)"),
        ("ts >= yesterday", 6, "expected a time: 2026-12-01T10:00:00Z, nanoseconds or 15m"),
        ("a or ts > 5", 5, "time conditions must apply to the whole query (not under or / not)"),
        ("not ts > 5", 4, "time conditions must apply to the whole query (not under or / not)"),
        ("a | sort up", 9, "sort takes -ts (newest first) or ts"),
        ("a | limit many", 10, "expected a row count"),
        ("a | frobnicate", 4, "unknown stage: sort, limit, head, fields, count, histogram or match"),
        ("a | count | limit 5", 12, "sort, limit and fields do not apply to count or histogram"),
        ("a | limit 5 | count", 14, "sort, limit and fields do not apply to count or histogram"),
        ("a | limit 5 | limit 6", 14, "stage given twice"),
        ("a | histogram 0s", 14, "histogram takes a duration such as 1m"),
        ("a | count by host", 13, "group by source or level (fields come later)"),
        ("host ~ x", 7, "'~' is for body; use ^= for a prefix"),
        ("source > a", 0, "source takes =, != or in"),
        ("source in a..b", 0, "source takes a list, not a range"),
        ("body = x", 0, "body takes '~' (contains)"),
        ("range=5", 6, "range takes a duration (15m) or from..to"),
        ("status in 5..", 10, "a range needs both ends"),
        ("a , b", 2, "expected '|' or the end of the query"),
        ("= 5", 0, "expected a search term"),
        ("|", 1, "expected a stage name"),
        ("exists(", 7, "expected a field name"),
    ];
    for &(s, at, message) in cases {
        assert_eq!(fails(s), ParseError { at, message }, "{s:?}");
    }
    let deep = "(".repeat(1000) + "a" + &")".repeat(1000);
    assert_eq!(fails(&deep).message, "query nested too deeply");
    let nots = "not ".repeat(1000) + "a";
    assert_eq!(fails(&nots).message, "query nested too deeply");
    assert_eq!(fails(&"a ".repeat(40_000)).message, "query text too long");
    assert_eq!(fails("status >=").to_string(), "expected a value (at byte 9)");
}

// ---------------------------------------------------------------------------
// Random queries: the text of a random condition tree parses to the filter
// the builder makes from the same tree.

#[derive(Debug, Clone)]
enum T {
    Word(String, bool),
    Cmp(String, &'static str, Lit),
    In(String, Vec<i64>),
    Between(String, i64, i64),
    Exists(String, bool),
    Prefix(String, String),
    Level(&'static str, u8),
    Source(String),
    And(Box<T>, Box<T>),
    Or(Box<T>, Box<T>),
    Not(Box<T>),
}

#[derive(Debug, Clone)]
enum Lit {
    I(i64),
    F(f64),
    B(bool),
    S(String),
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl T {
    fn text(&self) -> String {
        match self {
            T::Word(w, true) => quote(w),
            T::Word(w, false) => w.clone(),
            T::Cmp(k, op, l) => {
                let v = match l {
                    Lit::I(i) => i.to_string(),
                    Lit::F(x) => format!("{x:?}"),
                    Lit::B(b) => b.to_string(),
                    Lit::S(s) => quote(s),
                };
                format!("{k} {op} {v}")
            }
            T::In(k, v) => {
                format!("{k} in ({})", v.iter().map(i64::to_string).collect::<Vec<_>>().join(", "))
            }
            T::Between(k, lo, hi) => format!("{k} in {lo}..{hi}"),
            T::Exists(k, true) => format!("exists({k})"),
            T::Exists(k, false) => format!("missing({k})"),
            T::Prefix(k, s) => format!("{k} ^= {}", quote(s)),
            T::Level(op, s) => format!("level {op} {s}"),
            T::Source(s) => format!("source = {}", quote(s)),
            T::And(a, b) => format!("({} and {})", a.text(), b.text()),
            T::Or(a, b) => format!("({} or {})", a.text(), b.text()),
            T::Not(a) => format!("not {}", a.text()),
        }
    }

    fn filter(&self) -> Filter {
        match self {
            T::Word(w, _) => text(w),
            T::Cmp(k, op, l) => {
                let f = field(k.as_str());
                let v: talus::Value<'_> = match l {
                    Lit::I(i) => (*i).into(),
                    Lit::F(x) => (*x).into(),
                    Lit::B(b) => (*b).into(),
                    Lit::S(s) => s.as_str().into(),
                };
                match *op {
                    "=" => f.eq(v),
                    "!=" => f.ne(v),
                    "<" => f.lt(v),
                    "<=" => f.le(v),
                    ">" => f.gt(v),
                    _ => f.ge(v),
                }
            }
            T::In(k, v) => field(k.as_str()).is_in(v.iter().copied()),
            T::Between(k, lo, hi) => field(k.as_str()).between(*lo, *hi),
            T::Exists(k, true) => field(k.as_str()).exists(),
            T::Exists(k, false) => field(k.as_str()).missing(),
            T::Prefix(k, s) => field(k.as_str()).starts_with(s),
            T::Level("=", s) => severity_is(*s),
            T::Level(_, s) => severity_at_least(*s),
            T::Source(s) => source_is(s),
            T::And(a, b) => a.filter() & b.filter(),
            T::Or(a, b) => a.filter() | b.filter(),
            T::Not(a) => !a.filter(),
        }
    }
}

fn leaf() -> impl Strategy<Value = T> {
    let key = "k[a-z_]{0,5}";
    let lit = prop_oneof![
        any::<i64>().prop_map(Lit::I),
        (-1e9f64..1e9).prop_map(|x| Lit::F(if x.fract() == 0.0 { x + 0.5 } else { x })),
        any::<bool>().prop_map(Lit::B),
        "\\PC{0,8}".prop_map(Lit::S),
    ];
    prop_oneof![
        ("w[a-z0-9_]{0,8}", any::<bool>()).prop_map(|(w, q)| T::Word(w, q)),
        ("\\PC{1,10}").prop_map(|w| T::Word(w, true)),
        (key, prop::sample::select(vec!["=", "!=", "<", "<=", ">", ">="]), lit)
            .prop_map(|(k, op, l)| T::Cmp(k, op, l)),
        (key, prop::collection::vec(any::<i64>(), 1..=3)).prop_map(|(k, v)| T::In(k, v)),
        (key, any::<i64>(), any::<i64>()).prop_map(|(k, a, b)| T::Between(k, a, b)),
        (key, any::<bool>()).prop_map(|(k, e)| T::Exists(k, e)),
        (key, "\\PC{0,8}").prop_map(|(k, s)| T::Prefix(k, s)),
        (prop::sample::select(vec!["=", ">="]), 1u8..=6).prop_map(|(op, s)| T::Level(op, s)),
        "\\PC{0,8}".prop_map(T::Source),
    ]
}

fn tree() -> impl Strategy<Value = T> {
    leaf().prop_recursive(5, 32, 2, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone()).prop_map(|(a, b)| T::And(Box::new(a), Box::new(b))),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| T::Or(Box::new(a), Box::new(b))),
            inner.prop_map(|a| T::Not(Box::new(a))),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn random_trees_parse_to_builder_filters(t in tree()) {
        // Under a double `not`, nothing is lifted out of the filter into
        // the query's source.
        let s = format!("not not {}", t.text());
        let q = parse_query(&s).map_err(|e| TestCaseError::fail(format!("{s:?}: {e}")))?;
        prop_assert_eq!(q.filter, Some(!!t.filter()), "{}", s);
    }

    #[test]
    fn any_text_parses_or_fails_cleanly(s in "\\PC{0,64}") {
        if let Ok(q) = parse_query_at(&s, 1 << 62) {
            // The same text always gives the same query.
            prop_assert_eq!(parse_query_at(&s, 1 << 62), Ok(q));
        }
    }

    #[test]
    fn query_like_text_parses_or_fails_cleanly(
        parts in prop::collection::vec(prop::sample::select(vec![
            "a", "\"b c\"", "-d", "status", ">=", "500", "in", "(", ")", ",", "1..5", "level", "warn",
            "source", "=", "x", "not", "or", "and", "!", "|", "sort", "-ts", "limit", "3", "count",
            "by", "histogram", "1m", "match", "fields", "exists", "ts", "since", "2026-12-01",
            "range", "15m", "^=", "~", "body", "*", "head", "missing",
        ]), 0..24),
    ) {
        let s = parts.join(" ");
        if let Ok(q) = parse_query_at(&s, 1 << 62)
            && let Some(f) = &q.filter
        {
            // Whatever parses can be shown and handed to a query.
            let _ = format!("{f:?}");
            prop_assert_eq!(q.query().filter, Some(f));
        }
    }
}

// ---------------------------------------------------------------------------
// End to end: typed queries return what the same builder query returns.

struct RowRec {
    ts: u64,
    source: String,
    sev: u8,
    body: String,
    status: i64,
    host: String,
}

fn rows() -> Vec<RowRec> {
    (0..3000u64)
        .map(|i| {
            let status = [200, 200, 200, 404, 500, 503][(i % 6) as usize];
            let ms = (i * 37) % 900;
            RowRec {
                ts: 1_000 * HOUR + i * MIN / 10,
                source: format!("web-{}", i % 3),
                sev: (i % 6 + 1) as u8,
                body: format!(
                    "GET /api/{} {status} took {ms}ms{}",
                    i % 7,
                    if i % 11 == 0 { " timeout" } else { "" }
                ),
                status: status as i64,
                host: format!("api-{}", i % 4),
            }
        })
        .collect()
}

fn open(rows: &[RowRec]) -> Talus<SimEnv> {
    let opts = Options { buffer_rows: 700, block_rows: 128, ..Options::default() };
    let db = Talus::open_with(SimEnv::new(7), &PathBuf::from("/db"), opts).unwrap();
    for chunk in rows.chunks(200) {
        let mut b = WriteBatch::new();
        for r in chunk {
            b.push(r.ts, r.source.as_bytes(), r.sev, r.body.as_bytes()).unwrap();
            b.field("status", r.status).unwrap();
            b.field("host", r.host.as_str()).unwrap();
        }
        db.write(&b).unwrap();
    }
    db.flush().unwrap();
    db
}

fn scan_text(db: &Talus<SimEnv>, s: &str) -> Vec<(u64, Option<i64>, usize)> {
    let q = p(s);
    let mut sc = db.scanner();
    let mut out = Vec::new();
    db.scan_text(&q, &mut sc, |r| {
        let status = match r.fields.get("status") {
            Some(talus::Value::Int(i)) => Some(i),
            _ => None,
        };
        out.push((r.ts, status, r.body.len()));
        true
    })
    .unwrap();
    out
}

#[test]
fn typed_queries_match_a_model() {
    let rows = rows();
    let db = open(&rows);
    let t0 = rows[0].ts;
    let model = |pred: &dyn Fn(&RowRec) -> bool| -> Vec<u64> {
        rows.iter().filter(|r| pred(r)).map(|r| r.ts).collect()
    };
    let ts = |v: Vec<(u64, Option<i64>, usize)>| v.into_iter().map(|r| r.0).collect::<Vec<_>>();

    assert_eq!(ts(scan_text(&db, "")), model(&|_| true));
    assert_eq!(
        ts(scan_text(&db, "level>=error status>=500 timeout")),
        model(&|r| r.sev >= 5 && r.status >= 500 && r.body.contains("timeout"))
    );
    assert_eq!(
        ts(scan_text(&db, r#"source=web-1 (host in (api-1, api-3) or "/api/2 ") -timeout"#)),
        model(&|r| r.source == "web-1"
            && (r.host == "api-1" || r.host == "api-3" || r.body.contains("/api/2 "))
            && !r.body.contains("timeout"))
    );
    let since = t0 + 100 * MIN;
    let q = format!("ts >= {since} host ^= api- status != 200 | sort -ts | limit 25");
    let mut want = model(&|r| r.ts >= since && r.status != 200);
    want.reverse();
    want.truncate(25);
    assert_eq!(ts(scan_text(&db, &q)), want);

    // Projection: only `status` is read, and bodies are left out.
    let got = scan_text(&db, "level=fatal | fields status, -body | limit 10");
    assert_eq!(got.len(), 10);
    assert!(got.iter().all(|r| r.1.is_some() && r.2 == 0));

    // An aggregation query cannot be scanned, and the other way round.
    let mut sc = db.scanner();
    assert!(db.scan_text(&p("| count"), &mut sc, |_| true).is_err());
    let mut a = db.aggregator();
    assert!(db.aggregate_text(&p("a"), &mut a).is_err());
}

#[test]
fn typed_aggregations_match_builder_ones() {
    let rows = rows();
    let db = open(&rows);
    let collect = |a: &talus::Aggregator<SimEnv>| {
        a.buckets()
            .map(|b| (b.window, format!("{:?}", b.key), b.count, b.sum, b.min, b.max))
            .collect::<Vec<_>>()
    };
    let cases: Vec<(&str, Aggregate<'_>)> = vec![
        ("| count", Aggregate::count(Query::all())),
        ("level >= error | count by source", Aggregate::count(Query::all()).min_severity(5).by_source()),
        (
            "source = web-2 | histogram 10m by level",
            Aggregate::count(Query::all().source(b"web-2")).window(10 * MIN).by_severity(),
        ),
        (
            r#"| match "GET /api/{*} {*} took {}ms" | histogram 1h"#,
            Aggregate::count(Query::all()).window(HOUR).message("GET /api/{*} {*} took {}ms"),
        ),
    ];
    for (s, want) in cases {
        let q = p(s);
        let mut a = db.aggregator();
        db.aggregate_text(&q, &mut a).unwrap();
        let got = collect(&a);
        let mut b = db.aggregator();
        db.aggregate(&want, &mut b).unwrap();
        assert_eq!(got, collect(&b), "{s:?}");
        assert!(!got.is_empty(), "{s:?}");
    }
    let total: u64 = {
        let mut a = db.aggregator();
        db.aggregate_text(&p("level>=error | count"), &mut a).unwrap();
        a.buckets().map(|b| b.count).sum()
    };
    assert_eq!(total, rows.iter().filter(|r| r.sev >= 5).count() as u64);
    let _ = GroupBy::Nothing;
}
