# TalusDB

An embedded storage engine for log data, written in Rust. It uses LSM-tree ideas
from Pebble and RocksDB, specialized for append-only, time-ordered log records
at the scale of billions of records.

## What TalusDB is for

TalusDB stores and searches **log records**: the timestamped lines programs
write as they run, such as `GET /api/orders 500 in 230ms` or
`payment failed for user 42`. It is built for data that arrives nonstop, never
changes once written, is searched by time and fields, and is deleted when it
gets old.

Typical uses:

- **Application and server logs.** Collect logs from many services and answer
  "every error from the API in the last hour" or "everything that happened for
  request X".
- **Debugging with traces.** Look up a `trace_id` or `user_id` across months of
  logs in under a second.
- **Monitoring and dashboards.** Counts, error rates and time histograms
  ("500 errors per minute by host") computed straight from the logs.
- **Security and audit trails.** Login events, access logs and audit records,
  each kept as long as policy requires (for example, debug logs 3 days, audit
  logs 1 year).
- **SIEM.** Security events with tamper evidence, real-time detection rules
  and fast indicator lookups.
- **IoT and metrics.** Device events and sensor readings, numeric time series,
  edge-to-cloud sync.

Two ways to run it:

- **Embedded:** a Rust library inside your own program, the way apps embed
  SQLite or RocksDB.
- **Server (planned):** `talus-server`, built on kinetio, which applications
  and log shippers send logs to and query over HTTP or gRPC.

Not a fit for data that is updated or edited (users, orders, balances) or for
joins across tables. Use a general database such as Postgres for those.

Status: early. Writes, crash recovery, time-range scans, retention (by age
and by disk size), background compaction into zstd files, log templates
for data older than a day, fast aggregations (counts, histograms, group by
source or severity, sum / min / max / avg of a number in a message), and
structured fields with filters and indexes work end to end (build steps 3
to 6 of [docs/DESIGN.md](docs/DESIGN.md)); filtered aggregations and the
text query language come next.

Rows can carry typed fields (`status`, `host`, `trace_id`, ...), stored as
columns. Filters combine fields, severity, source and text
(`field("status").ge(500) & field("host").eq("api-7") & text("timeout")`),
skip files and blocks with per-block value filters, token filters of log
lines and per-file sets of trace ids, and run on every core. Newest-first
scans with a limit read only the newest blocks.

Race on 10 million log rows with four fields each, against ClickHouse,
VictoriaLogs and RocksDB: TalusDB finds every row of one trace in 2.3 ms
(ClickHouse 4.1, VictoriaLogs 3.4, RocksDB 1.9 s), the last 100 server
errors of one host in 5 ms (10.5, 82 and 40 ms), and slow requests in a
time range in 7.8 ms (10, 45 and 258 ms), with 41% less disk than
ClickHouse and 22% less than VictoriaLogs (62% and 50% less for data older
than a day). Full-text substring search is slower than ClickHouse (232
against 108 ms, every block has matches) and level with VictoriaLogs.
Aggregations are fastest of the four on every query: a count over 1 M rows
in 0.1 ms from the file index (ClickHouse 2.9 ms, VictoriaLogs 21 ms) and
errors by source in 10 ms (40 and 56 ms). Against RocksDB and Pebble
without fields: 2 to 8x faster ingest with 1.6 to 3.5x less CPU, 2.4x less
disk and 1.9 to 4.5x faster time-range scans. Details and caveats in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

```rust
use talus::{Aggregate, Query, Talus, WriteBatch, field, text};

let db = Talus::open("/var/lib/myapp/logs")?;
let mut batch = WriteBatch::new();
batch.push(ts_nanos, b"web-1", 5, b"GET /api/orders 503 upstream timeout")?;
batch.field("status", 503)?;
batch.field("host", "api-7")?;
batch.field("trace_id", "4bf92f3577b34da6")?;
db.write(&batch)?;

let mut scanner = db.scanner();
db.scan(&Query::range(start, end).source(b"web-1"), &mut scanner, |row| {
    println!("{} {}", row.ts, String::from_utf8_lossy(row.body));
    true // keep going
})?;

// The last 100 server errors of one host that mention a timeout.
let errors = field("status").ge(500) & field("host").eq("api-7") & text("timeout");
db.scan(&Query::all().filter(&errors).newest_first().limit(100), &mut scanner, |row| {
    println!("{} {:?} {}", row.ts, row.fields.get("status"), String::from_utf8_lossy(row.body));
    true
})?;

// Every row of one trace, reading only the field we need.
let trace = field("trace_id").eq("4bf92f3577b34da6");
db.scan(&Query::all().filter(&trace).select(&["host"]).without_body(), &mut scanner, |row| {
    println!("{} {:?}", row.ts, row.fields.get("host"));
    true
})?;

// Errors per minute and source, and the average request time per minute.
let minute = 60_000_000_000;
let mut agg = db.aggregator();
db.aggregate(&Aggregate::count(Query::range(start, end)).min_severity(5).window(minute).by_source(), &mut agg)?;
for b in agg.buckets() {
    println!("{} {:?} {}", b.window, b.key, b.count);
}
db.aggregate(&Aggregate::count(Query::range(start, end)).window(minute).message("GET /api {*} took {}ms"), &mut agg)?;
for b in agg.buckets() {
    println!("{} {} requests, avg {:?} ms", b.window, b.count, b.avg());
}
```

## Collecting many nodes on a hub

A database can stream everything written to it to a central hub, with no
change to application code: a `SYNC` file in the database folder (or the
`TALUS_HUB` and `TALUS_HUB_TOKEN` environment variables) switches it on.
The node resumes exactly where it stopped after restarts and outages, keeps
unsent data up to a size cap while offline, and the hub stores nothing
twice. See [docs/SYNC.md](docs/SYNC.md).

```sh
TALUS_HUB_TOKENS=s3cret talus-hub serve --dir /var/lib/talus-hub --listen 0.0.0.0:7070
TALUS_HUB_TOKEN=s3cret talus-hub enable /var/lib/myapp/logs --hub tcp://hub:7070 --node web-7
```

## Building and testing

```sh
cargo test --workspace                     # unit, property and zero-allocation tests
cargo clippy --workspace --all-targets     # includes the no-panic lints
cargo bench -p talus --bench ingest         # end-to-end ingest and scan throughput
cargo bench -p talus-format --bench format # block encode/decode/seek throughput
cargo bench -p talus-wal --bench wal       # write-ahead log throughput (TALUS_BENCH_DIR picks the disk)
cd fuzz && cargo +nightly fuzz run pattern_match  # fuzzing (needs cargo-fuzz; also block_decode, file_open, fields_decode, ...)
```

Head-to-head against RocksDB, Pebble, ClickHouse and VictoriaLogs: see `bench/race` and
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

Crates so far:

- `talus`: the engine (sharded writes, background flush, recovery, scans, filters, aggregations, retention, compaction)
- `talus-format`: column encoders, blocks, field columns, binary fuse filters and data files (no I/O)
- `talus-wal`: segmented write-ahead log with group commit and crash-safe replay
- `talus-env`: file/clock layer with a simulated environment for crash and fault tests
- `talus-testkit`: allocation counter and log generator for tests and benchmarks
- `talus-ship`: wire protocol and TCP transport for shipping a database's log to a hub
- `talus-hub`: the hub that collects many nodes, as a library and the `talus-hub` binary
