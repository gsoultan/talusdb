# TalusDB

An embedded storage engine for log data, written in Rust. It uses LSM-tree ideas
from Pebble and RocksDB, specialized for append-only, time-ordered log records
at the scale of billions of records. Measured so far up to 1 billion.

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
for data older than a day, structured fields with filters and indexes,
fast aggregations (counts and histograms, group by source, severity or any
field, top N, sum / min / max / avg of a field or of a number in a message,
with any filter, text included), and a text query language for typing
queries instead of building them in code work end to end (build steps 3 to
7 of [docs/DESIGN.md](docs/DESIGN.md)).

Rows can carry typed fields (`status`, `host`, `trace_id`, ...), stored as
columns. Filters combine fields, severity, source and text
(`field("status").ge(500) & field("host").eq("api-7") & text("timeout")`),
skip files and blocks with filters of the values, ids and words in them, and
run on every core. `phrase("request_id=8f3a")` finds one id in the text of
any amount of data. Newest-first
scans with a limit read only the newest blocks.

Race on 10 million log rows with four fields each, against ClickHouse,
VictoriaLogs and RocksDB (TalusDB is fastest or level on every query
with threads): TalusDB finds every row of one trace in 2.5 ms
(ClickHouse 3.7, VictoriaLogs 2.9, RocksDB 1.9 s), the last 100 server
errors of one host in 3.7 ms (7.6, 62 and 40 ms), and slow requests in a
time range in 1.0 ms (5.1, 35 and 258 ms), with 25% less disk than
ClickHouse and 16% less than VictoriaLogs (47% and 41% less for data older
than a day). Counting rows that contain a word takes 30 ms, read from a
per-block word index (ClickHouse 103 ms, VictoriaLogs 223 ms), and 19 ms
for data older than a day. A count over 1 M rows takes 0.1 ms from the
file index (ClickHouse 2.5 ms, VictoriaLogs 23 ms) and errors by source
6 ms (18 and 55 ms). Grouping by a field reads only the columns it needs:
rows per host in 11 ms (ClickHouse 12 ms, VictoriaLogs 214 ms) and rows
per minute and status in 9 ms (27 and 179 ms); on one thread ClickHouse
still leads on two of three group-bys. On metrics (1,000 series, 8.6 M
samples), with compacted files sorted by series, TalusDB answers
PromQL-style sums and maxima across all series 5 to 7x faster than
Prometheus, reads back one series in 1.5 ms (Prometheus 1.8 ms) and
stores 1.26 bytes per sample (Prometheus 1.89). At 1 billion rows on the
same small machine (4 vCPU, 15 GB), one trace takes 4.2 ms, one request id
in the text 4.4 ms and a sum per host over all rows 1.2 s. At 100 million
rows TalusDB is faster than or level with ClickHouse and VictoriaLogs on 14
of 15 queries;
ClickHouse finds the 10 hosts with most errors 1.5x faster, and takes in
rows 1.3x faster until merging is counted. Against RocksDB and Pebble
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

// The 10 hosts with the most server errors that mention a timeout, with
// their slowest request.
let slow = field("status").ge(500) & text("timeout");
db.aggregate(&Aggregate::count(Query::all().filter(&slow)).by_field("host").measure("latency_ms").top(10), &mut agg)?;
for b in agg.buckets() {
    println!("{:?} {} errors, max {} ms", b.key, b.count, b.max);
}
```

### Reading while another program writes

Only one program at a time can open a database for writing. Any number of
others can query it meanwhile with a `Reader`, for example a dashboard or a
command line tool next to the running application:

```rust
use talus::{Query, Reader};

let reader = Reader::open("/var/lib/myapp/logs")?;
let mut scanner = reader.scanner();
loop {
    reader.refresh()?; // show everything written up to now
    reader.scan(&Query::all().newest_first().limit(100), &mut scanner, |row| { println!("{}", row.ts); true })?;
    std::thread::sleep(std::time::Duration::from_secs(1));
}
```

A reader changes nothing on disk, takes no lock and never makes the writer
wait; read permission on the folder is enough. Its queries see the database
as of the last `refresh`. It also works on a database nobody has open, for
example after a crash. See DESIGN.md 9.1.

### Typed queries

The same queries can be typed, for a command line, a server or a search
box. `parse_query_at(text, now)` turns the text into the filter, query
and aggregation above, so a typed query runs as fast as a built one:

```rust
use talus::parse_query_at;

let q = parse_query_at(r#"range=1h level>=warn status>=500 host in (api-1, api-7) "timeout" | sort -ts | limit 100"#, now)?;
db.scan_text(&q, &mut scanner, |row| { println!("{}", String::from_utf8_lossy(row.body)); true })?;

let q = parse_query_at("since=2026-12-01 level>=error | histogram 1m by source", now)?;
db.aggregate_text(&q, &mut agg)?;
```

| Write | Means |
|---|---|
| `timeout`, `"connection refused"`, `-debug` | the log line contains (or, with `-`, lacks) the text |
| `status >= 500`, `env != dev`, `ok = true`, `latency < 2.5` | a field compared with a value (`=` `!=` `<` `<=` `>` `>=`) |
| `host in (api-1, api-2)`, `status in 500..599` | one of a list, or a range with both ends included |
| `phrase("request_id=8f3a")` | lines with these whole words; the fast way to find an id |
| `path ^= /api/v2`, `exists(user_id)`, `missing(user_id)` | a string prefix, a field present or absent |
| `level >= warn`, `level in (error, fatal)` | severity: `trace` `debug` `info` `warn` `error` `fatal` or 0 to 255 |
| `source = "api-7/nginx"`, `source in (a, b)` | the row's source |
| `range=15m`, `since=2026-12-01`, `until=1h`, `ts in A..B` | time: RFC 3339 times, dates, nanoseconds or a duration ago |
| `a b`, `a and b`, `a or b`, `not a`, `!a`, `( )` | combinations; `and` binds tighter than `or` |
| `\| sort -ts`, `\| limit 100`, `\| fields status, -body` | newest first, at most 100 rows, read only these fields (and no log lines) |
| `\| count`, `\| count by source`, `\| histogram 1m by level` | count rows instead of returning them |
| `\| match "GET /api {*} took {}ms"` | count lines matching a message pattern, with sum / min / max / avg of `{}` |

A quoted key (`"level" = 3`) is a field even when its name is special.
Errors give the byte offset of the problem. The grammar is in
`crates/talus/src/ql.rs` and DESIGN.md 8.3.

## Collecting many nodes on a hub

A database can stream everything written to it to a central hub, with no
change to application code: a `SYNC` file in the database folder (or the
`TALUS_HUB` and `TALUS_HUB_TOKEN` environment variables) switches it on.
The node resumes exactly where it stopped after restarts and outages, keeps
unsent data up to a size cap while offline, and the hub stores nothing
twice. The connection is encrypted with TLS 1.3. See [docs/SYNC.md](docs/SYNC.md).

```sh
TALUS_HUB_TOKENS=s3cret talus-hub serve --dir /var/lib/talus-hub --listen 0.0.0.0:7070 --tls-cert cert.pem --tls-key key.pem
TALUS_HUB_TOKEN=s3cret talus-hub enable /var/lib/myapp/logs --hub tls://hub:7070 --ca cert.pem --node web-7
```

## Building and testing

```sh
cargo test --workspace                     # unit, property and zero-allocation tests
cargo clippy --workspace --all-targets     # includes the no-panic lints
cargo bench -p talus --bench ingest         # end-to-end ingest and scan throughput
cargo bench -p talus-format --bench format # block encode/decode/seek throughput
cargo bench -p talus-wal --bench wal       # write-ahead log throughput (TALUS_BENCH_DIR picks the disk)
cd fuzz && cargo +nightly fuzz run pattern_match  # fuzzing (needs cargo-fuzz; also block_decode, file_open, fields_decode, query_parse, ...)
```

Head-to-head against RocksDB, Pebble, ClickHouse, VictoriaLogs and Prometheus: see `bench/race` and
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

Crates so far:

- `talus`: the engine (sharded writes, background flush, recovery, scans, filters, the text query language, aggregations, retention, compaction)
- `talus-format`: column encoders, blocks, field columns, binary fuse filters and data files (no I/O)
- `talus-wal`: segmented write-ahead log with group commit and crash-safe replay
- `talus-env`: file/clock layer with a simulated environment for crash and fault tests
- `talus-testkit`: allocation counter and log generator for tests and benchmarks
- `talus-ship`: wire protocol and TLS/TCP transport for shipping a database's log to a hub
- `talus-hub`: the hub that collects many nodes, as a library and the `talus-hub` binary
