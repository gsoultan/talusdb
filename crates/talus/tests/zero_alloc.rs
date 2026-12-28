#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Steady-state writes and repeated scans allocate nothing (DESIGN.md 10).

use talus::{
    Aggregate, Durability, Options, Query, RealEnv, Talus, WriteBatch, field, severity_at_least, text,
};
use talus_testkit::{CountingAllocator, LogGen};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn writes_and_scans_do_not_allocate() {
    let dir = std::env::temp_dir().join(format!("talus-zero-alloc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // The counter sees every thread; background compaction (which reuses its
    // buffers but is not on the write or scan path) is off here.
    let opts = Options { shards: 1, buffer_rows: 10_000, compaction_target_bytes: 0, ..Options::default() };
    let db = Talus::open_with(RealEnv::new(), &dir, opts).unwrap();
    let mut g = LogGen::new(1, 20);
    let mut body = Vec::new();
    let mut src = Vec::new();
    let mut id = Vec::new();
    let mut b = WriteBatch::with_capacity(64 << 10);
    let mut write = |db: &Talus, batches: usize, d: Durability| {
        for _ in 0..batches {
            b.clear();
            for _ in 0..100 {
                let r = g.next_into(&mut body);
                src.clear();
                src.extend_from_slice(b"service-");
                src.push(b'a' + r.source as u8);
                b.push(r.ts, &src, r.severity, &body).unwrap();
                // Fields: an integer, a low-cardinality string, a unique id.
                b.field("status", 200 + i64::from(r.severity) * 50).unwrap();
                b.field("host", &src[..]).unwrap();
                id.clear();
                id.extend_from_slice(b"trace-");
                id.extend_from_slice(&r.ts.to_le_bytes()[..6]);
                b.field("trace_id", &id[..]).unwrap();
            }
            db.write_with(&b, d).unwrap();
        }
    };
    // Warm up: every buffer in circulation fills and flushes a few times, so
    // pools and tables reach their working size.
    for _ in 0..4 {
        write(&db, 150, Durability::Written);
        db.flush().unwrap();
    }

    // Measure within one buffer: the counter sees every thread, and a buffer
    // swap would count the background flusher's work too.
    for d in [Durability::Buffered, Durability::Written] {
        let ((), allocs) = ALLOC.count(|| write(&db, 30, d));
        assert_eq!(allocs, 0, "{d:?} writes allocated");
    }

    let mut s = db.scanner();
    let q = Query::all();
    let mut rows = 0u64;
    db.scan(&q, &mut s, |_| true).unwrap();
    let (st, allocs) = ALLOC.count(|| {
        db.scan(&q, &mut s, |r| {
            rows += r.body.len() as u64;
            true
        })
        .unwrap()
    });
    assert!(st.rows > 50_000 && st.memory_rows > 0, "{st:?}");
    assert_eq!(allocs, 0, "repeated scan allocated");
    filtered_scans_do_not_allocate(&db, &mut s);
    drop(db);

    // Compacted files store bodies as templates; rebuilding lines while
    // scanning them must not allocate either.
    let opts = Options {
        compaction_target_bytes: 1 << 30,
        compaction_max_small_files: 2,
        background_compaction: false,
        ..opts
    };
    let db = Talus::open_with(RealEnv::new(), &dir, opts).unwrap();
    db.flush().unwrap();
    assert!(db.compact().unwrap() > 0);
    let mut s = db.scanner();
    db.scan(&q, &mut s, |_| true).unwrap();
    let (st, allocs) = ALLOC.count(|| db.scan(&q, &mut s, |_| true).unwrap());
    assert!(st.rows > 50_000, "{st:?}");
    assert_eq!(allocs, 0, "repeated scan of compacted files allocated");
    filtered_scans_do_not_allocate(&db, &mut s);

    // Repeated aggregations reuse their tables and buffers.
    let mut a = db.aggregator();
    let minute = 60_000_000_000;
    let pattern = "10.0.{*}.{*} - - \"GET /health HTTP/1.1\" 200 {*} {}ms";
    // Filters, field groups and measured fields (step 7) too.
    let errors = field("status").ge(400) | text("/health");
    let qf = Query::all().filter(&errors);
    // Letters only: answered from the word index.
    let health = text("health");
    let qw = Query::all().filter(&health);
    let aggs = [
        Aggregate::count(q),
        Aggregate::count(q).window(minute).by_source(),
        Aggregate::count(q).min_severity(5).by_severity(),
        Aggregate::count(q).window(minute).message(pattern),
        Aggregate::count(qf),
        Aggregate::count(qf).window(minute).by_field("host").measure("status"),
        Aggregate::count(q).by_field("status").top(2),
        Aggregate::count(qf).by_field("trace_id"),
        Aggregate::count(qw).by_source(),
    ];
    for agg in &aggs {
        db.aggregate(agg, &mut a).unwrap();
        // Threads take blocks as they get to them, so one may meet its
        // biggest block, and grow a buffer for it, only after a few runs.
        let mut allocs = 0;
        for _ in 0..100 {
            let (st, n) = ALLOC.count(|| db.aggregate(agg, &mut a).unwrap());
            assert!(st.rows > 0, "{agg:?} {st:?}");
            allocs = n;
            if n == 0 {
                break;
            }
        }
        assert_eq!(allocs, 0, "repeated aggregation {agg:?} allocated");
    }
    drop(db);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Filtered scans, oldest and newest first, reuse the scanner's buffers once
/// they have run once.
fn filtered_scans_do_not_allocate(db: &Talus, s: &mut talus::Scanner<RealEnv>) {
    let filters = [
        field("status").ge(400),
        field("host").eq("service-c") & !text("health"),
        text("timeout") | severity_at_least(6),
        field("trace_id").eq("trace-nothere"),
        field("host").starts_with("service") & field("status").between(200, 300),
    ];
    for f in &filters {
        let sel = ["status"];
        for q in [
            Query::all().filter(f),
            Query::all().filter(f).newest_first().limit(500),
            Query::all().filter(f).select(&sel).without_body(),
        ] {
            db.scan(&q, s, |_| true).unwrap();
            let (st, allocs) = ALLOC.count(|| {
                db.scan(&q, s, |r| {
                    let _ = r.fields.get("status");
                    true
                })
                .unwrap()
            });
            assert_eq!(allocs, 0, "repeated filtered scan {f:?} allocated ({st:?})");
        }
    }
}
