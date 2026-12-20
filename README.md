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
for data older than a day, and fast aggregations (counts, histograms, group
by source or severity, sum / min / max / avg of a number in a message) work
end to end (build steps 3 to 5c of [docs/DESIGN.md](docs/DESIGN.md)); field
filters and the query language come next. Data older than a day takes 11
bytes per row in the race (RocksDB and Pebble: 46 to 49). Race against RocksDB and Pebble on 10
million log rows, compaction included: 2 to 8x faster ingest with 1.6 to 3.5x
less CPU, 2.4x less disk (19.6 bytes per row against 46 to 49), and 1.9 to 4.5x
faster time-range scans. Aggregations on the same data, against
ClickHouse and VictoriaLogs too, where TalusDB is fastest on every query: a
count over 1 M rows in 0.1 ms from the file index (ClickHouse 3.1 ms,
VictoriaLogs 23 ms), a per-second histogram of all 10 M rows in 15 ms (29
and 59 ms), errors by source in 12 ms (37 and 61 ms), and average request
time per minute in 134 ms on recent data and 85 ms on data older than a
day (164 and 293 ms).
Details and caveats in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

```rust
use talus::{Aggregate, Query, Talus, WriteBatch};

let db = Talus::open("/var/lib/myapp/logs")?;
let mut batch = WriteBatch::new();
batch.push(ts_nanos, b"web-1", 3, b"GET /health 200")?;
db.write(&batch)?;

let mut scanner = db.scanner();
db.scan(&Query::range(start, end).source(b"web-1"), &mut scanner, |row| {
    println!("{} {}", row.ts, String::from_utf8_lossy(row.body));
    true // keep going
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

## Building and testing

```sh
cargo test --workspace                     # unit, property and zero-allocation tests
cargo clippy --workspace --all-targets     # includes the no-panic lints
cargo bench -p talus --bench ingest         # end-to-end ingest and scan throughput
cargo bench -p talus-format --bench format # block encode/decode/seek throughput
cargo bench -p talus-wal --bench wal       # write-ahead log throughput (TALUS_BENCH_DIR picks the disk)
cd fuzz && cargo +nightly fuzz run pattern_match  # fuzzing (needs cargo-fuzz; also block_decode, file_open, ...)
```

Head-to-head against RocksDB and Pebble: see `bench/race` and
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

Crates so far:

- `talus`: the engine (sharded writes, background flush, recovery, scans, aggregations, retention, compaction)
- `talus-format`: column encoders, blocks and data files (no I/O)
- `talus-wal`: segmented write-ahead log with group commit and crash-safe replay
- `talus-env`: file/clock layer with a simulated environment for crash and fault tests
- `talus-testkit`: allocation counter and log generator for tests and benchmarks
