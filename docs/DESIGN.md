# TalusDB design

TalusDB is an embedded storage engine for log data, written in Rust. It borrows
the LSM-tree ideas behind Pebble and RocksDB, then specializes them for logs:
records arrive in roughly time order, are never updated, are read as time
ranges, and are deleted in bulk when they age out.

Status: design draft. Nothing here is implemented yet. All performance numbers
are **targets** to be checked by the benchmark suite (section 15), not measured
results.

---

## 0. What TalusDB is for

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
  and fast indicator lookups (section 13.3).
- **IoT and metrics.** Device events and sensor readings, numeric time series,
  edge-to-cloud sync (sections 13.2 and 13.4).

Two ways to run it:

- **Embedded:** a Rust library inside your own program, the way apps embed
  SQLite or RocksDB.
- **Server (planned, optional):** `talusdb-server`, built on kinetio. Engines
  embedded in applications can stream their data to it in the background
  (section 13.5), and log shippers can send to it directly.

Not a fit for data that is updated or edited (users, orders, balances) or for
joins across tables. Use a general database such as Postgres for those.

---

## 1. Goals and targets

| Goal | Target (single node, NVMe, 8 cores) | Main mechanism |
|---|---|---|
| Scale | 10+ billion records per database, 100 TB+ raw (goal; measured to 1 billion, BENCHMARKS.md) | Size-based files with time ranges in an in-memory manifest, sparse indexes, retention by dropping whole files (6.1, 6.4) |
| Ingest speed | ≥ 1M records/s per core, ≥ 5M/s per node with 200-byte lines | Append-only arenas, group commit, sharded writers |
| Zero allocation | 0 heap allocations per record on the write path and scan path in steady state | Pooled arenas, reused buffers, borrowed views |
| Low CPU | ≤ 1 µs of CPU per ingested record, all work included (WAL, flush, compaction) | Write amplification ~1.1–2x, no per-record syscalls, hardware CRC |
| Low storage | 15–40x smaller than raw text on typical app logs | Columnar blocks, delta timestamps, log templates, dictionary zstd |
| Query latency | Time-range scan of 1 hour out of 1 year: first row < 10 ms. Field filter or trace-id lookup over 1 year: < 1 s | Partition pruning, field columns, block min/max and filters (section 8) |
| Durability | No acknowledged write lost on process crash; configurable on power loss | Segmented WAL with group fsync |
| Latency | Writes in microseconds, new logs searchable instantly, p99.9 close to p50 | Section 12 |
| Reliability | No panics, no hangs, bounded memory, errors instead of crashes; no global lock | Section 11 |

### Non-goals (v1)

- Updates or point deletes of single records. Logs are immutable; deletion is by retention or by dropping whole partitions.
- Transactions across records, snapshots with MVCC sequence numbers per key.
- A network server, replication, or distributed queries. TalusDB is a library; a server can wrap it later.
- A full inverted index over every word. Per-block token and field filters (sections 7.4 and 8) cover field search and "grep for an ID" queries at a fraction of the write and storage cost.

---

## 2. Why not a general LSM

A Pebble/RocksDB-style engine assumes random keys and overwrites. That costs a
lot for logs:

| General LSM | Cost for logs | TalusDB choice |
|---|---|---|
| Skiplist memtable, one node per key | 1 allocation and ~40 bytes overhead per record, cache misses on insert | Append-only arena, sort once at flush |
| Leveled compaction | Write amplification 10–30x, the biggest CPU and disk cost | Time-window compaction, ~1.1–2x |
| Row-oriented blocks with full keys | Timestamps and source names repeated in every record | Columnar blocks with delta and dictionary encoding |
| Tombstones for deletes | Retention means writing billions of tombstones | Delete whole partition directories |
| Bloom filter per key | Useless for range queries | Min/max per block plus source and token filters |

---

## 3. Data model

```text
Record {
    ts:       u64        // nanoseconds since Unix epoch
    source:   SourceId   // u32, interned from a string like "api-7/nginx"
    severity: u8         // TRACE..FATAL, or 0 for unknown
    fields:   [(KeyId, Value)]  // structured attributes, stored as columns (section 8)
    body:     &[u8]      // the log line itself
}
```

The engine key is `(ts, source, seq)` where `seq` is a per-shard u32 counter that
makes duplicates distinct. Keys are never stored as byte strings; each part is a
column.

**Source interning.** Source names go through a `SourceRegistry` that maps
string to `u32` once and stores the mapping in the manifest. Writers call
`db.source("api-7/nginx")` once and keep the `SourceId`, so the hot path never
hashes a string.

### Public API sketch

```rust
let db = Talus::open("/var/lib/talus", Options::default())?;
let src = db.source("api-7/nginx")?;            // once, at startup

// Write path: caller-owned batch, reused forever.
let mut batch = db.batch();                       // preallocated
batch.push(ts, src, Severity::Info, b"GET /health 200 1ms")
     .field(status_key, 200)
     .field(host_key, "api-1");
db.write(&mut batch, Durability::GroupCommit)?;  // batch is cleared, capacity kept

// Read path: iterator yields borrowed rows, valid until next().
let mut it = db.scan(
    Query::time(t0..t1)
        .filter(f("status").ge(500).and(body().contains("timeout")))
        .newest_first()
        .limit(100),
)?;
while let Some(row) = it.next()? {
    handle(row.ts, row.source, row.body);         // row.body: &[u8], no copy
}
```

`scan` returns a lending iterator (`next(&mut self) -> Option<Row<'_>>`) so rows
can point into decode buffers that are reused for the next block.

---

## 4. Architecture

Diagrams of the components, write and read paths, threads, disk layout and
crates are in [ARCHITECTURE.md](ARCHITECTURE.md). In short:

```text
            write(batch)
                 │
      ┌──────────┴───────────┐  source % N
      ▼                      ▼
  ┌────────┐            ┌────────┐
  │ Shard 0│    ...     │Shard N │   N = number of cores (configurable)
  │  WAL   │            │  WAL   │   segmented, group commit
  │ Arena  │            │ Arena  │   active + immutable, recycled from pool
  └───┬────┘            └───┬────┘
      │ flush (sort + encode columns + compress)
      ▼
  ┌────────────────────────────────────────────────┐
  │ data/  one flat folder of size-based files     │
  │   small flush files → merged per time window   │
  │   → appended into ~1 GiB cold files            │
  └────────────────────────────────────────────────┘
      ▲
      │ MANIFEST (in memory: file time ranges + summaries;
      │           append-only edit log + periodic snapshot)
```

### Sharding

Writes are split into N shards by `source % N`. Each shard has its own WAL,
arenas and flush thread, so writers on different cores never share a lock or a
cache line. A shard is a single-writer structure; a batch that spans shards is
split by a cheap counting sort into per-shard sub-batches (no allocation:
sub-batches are views into one scratch buffer per writer).

Within a time window, files from all shards sit side by side. Readers merge them
by timestamp.

---

## 5. Write path

### 5.1 Batches

`WriteBatch` is a flat byte buffer plus a fixed-width index:

```text
index: [ts u64 | source u32 | severity u8 | body_off u32 | body_len u32 ] * n
data:  bodies and fields, back to back
```

It grows to the largest batch seen and is then reused, so steady-state writes
do no allocation. `push` is a bounds check and two `memcpy`s.

### 5.2 Write-ahead log

- One WAL per shard, split into 64 MiB segment files, **preallocated** with
  `fallocate` and reused after their data is flushed (rename to the next
  segment number). Reusing files avoids filesystem metadata updates on every
  rotation, which otherwise dominates `fdatasync` cost.
- Record framing: `[len u32][crc32c u32][batch bytes]`. CRC32C uses the
  SSE4.2/ARMv8 CRC instructions (≈ 20+ GB/s per core), so checksumming is far
  below 1% of the CPU budget.
- The batch is written in its in-memory layout, so logging it is one copy into
  the WAL buffer, then one `write` per group commit.
- **Group commit:** concurrent writers append to the shard's WAL buffer; one of
  them becomes leader and issues a single `write` + `fdatasync` for the whole
  group. Thousands of records share one syscall.
- Durability levels per write: `None` (WAL buffer only, lost on crash),
  `Process` (written to the OS, survives a process crash), `GroupCommit`
  (fdatasync, amortized), `Sync` (fdatasync before return).
- Option `wal: false` for users who can replay from upstream (Kafka, files):
  this removes the WAL write entirely and halves disk write bandwidth.
- **Changing segments does not wait for the disk.** A full segment is synced by
  a background thread (`Wal::settle`) while writers go on in the next one. Until
  that is done the next one has a provisional name, `<n>-after-<end>.wal`, which
  says where the segment before it ends. After a power loss, replay uses it only
  if the segment before it is there up to that point, so what comes back is
  always all that was appended up to some moment. A synced append, a third
  segment and releasing segments all wait for this step. Segment numbers are
  never used twice, also not that of a provisional segment that vanished.

### 5.3 Memtable: append-only arena

Logs arrive almost in time order, so a sorted structure on insert is wasted
work. Each shard writes into an **arena**:

- A fixed-size region (default 64 MiB) taken from a `ArenaPool`. Records are
  appended to a column-shaped layout: a `ts` array, a `source` array, a
  `severity` array, `body_off`/`body_len` arrays, and a body byte region. Appends
  are plain stores; no pointers, no per-record headers.
- The arena tracks `max_ts_seen` and an `in_order` flag. If records come in
  order (the common case) the flush skips sorting entirely.
- When full, the arena becomes immutable, a fresh arena comes from the pool, and
  the flush thread takes the old one. After flush the arena's memory goes back
  to the pool. The pool is sized at startup (`shards × 3` arenas by default), so
  arenas are never allocated or freed in steady state.
- An arena is a list of chunks of up to 1,024 rows or 128 KiB. A full chunk
  never changes again, so a query shares it (one `Arc` clone) and copies only
  the chunk still being filled. That is all it does under the shard's lock;
  filters run afterwards, on several threads. Chunks are cursors of the merge
  like data files, loaded in time order, so a query with a limit filters only
  a few. A chunk that a query still reads when its arena is recycled is
  replaced by a new one.

### 5.4 Flush

1. If not `in_order`, compute a sort permutation with an LSD radix sort on
   `(ts, source)` into a preallocated `u32` index buffer. Radix sort is
   O(n), branch-free, and about 5–10x faster than comparison sort for u64 keys.
2. Split rows by time partition (section 6). Late records land in their own
   partition, not the current one.
3. Encode columns into blocks (section 7), compress, write the SST with one
   sequential write, `fdatasync` it, then append a manifest edit.
4. Mark the WAL segment free.

All scratch buffers used by the flush (permutation, encode buffers, compression
output, zstd contexts) belong to the flush thread and are reused.

---

## 6. Files, time windows and compaction

### 6.1 Layout on disk: size-based files in one folder

All data files live in **one flat folder** (`data/`), named by a sequence number
(`000123.tsst`). There are no per-hour folders. A file is closed when it reaches
the target size (default 1 GiB compressed), so the number of files follows the
amount of data, not the number of hours: 1 TB on disk is about 1,000 files,
whether it covers a day or a year, and quiet hours create no files at all.

Every file records its `min_ts` / `max_ts`, retention class, row count and
field summaries in the **manifest**, which is fully in memory. Speed comes from
that, not from the folder layout:

- **Pruning:** a time-range query binary-searches the in-memory file list
  (sorted by `min_ts`, with an interval tree for overlapping late files) and
  opens only files that overlap. Cost depends on the data in range, not the
  data in the database.
- **Retention is O(1) per file:** a file whose `max_ts` is older than the
  retention cutoff is removed with one manifest edit plus `unlink`. No
  tombstones, no rewrite.

**Time windows** (default 1 hour) still exist, but only as a logical grouping in
the manifest used to decide what compacts together. In the rest of this
document, a "partition" means one such time window in the manifest, never a
directory. Large files are cut at window boundaries when the window has enough
data, so retention can drop whole files cleanly; small windows share a file.

### 6.2 Time-window compaction

Each flush writes a small file for the active window. Because flushes come from
N shards in time order, files overlap only slightly. Compaction is:

- While a window is active: when it has more than `k` files (default 8), merge
  them into one sorted file. This is an N-way merge of already-sorted inputs,
  done block by block with fixed buffers.
- When the window closes (wall clock passes `end + late_grace`, default 5
  minutes): merge its files and append them to the current **large file**
  until that file reaches its target size, re-compressing with the cold-tier
  codec and log templates (sections 7.3 and 7.5).

A merge runs in rounds. In each, one thread copies rows in time order into
new output blocks while others compress the blocks of the round before and
decode the input blocks of the next, so all but the copying and the file's
index is spread over the cores (at most 8). Blocks are written in order, and
the file is the same byte for byte whatever the number of threads. Blocks held
at once are bounded, and their memory is freed when the merge ends.

Each record is written about **twice** (flush, final merge). Compare 10–30x for
leveled compaction. This is where most of the CPU and disk savings come from.

Late records (older than the active window) are written to small "late" files
that are merged lazily into the next large file covering that time. Severe
out-of-order data is the one case where write amplification rises, and the
metrics expose it.

### 6.3 Very long retention

At 1 GiB per file, 100 TB of compressed data is ~100,000 files. That is still a
small manifest (tens of MB) and fine for one folder on ext4 / XFS, but the
target file size grows automatically (up to 4 GiB) for databases over 10 TB,
and at most `Options::max_open_files` data files (default 128) are open at
once: a handle is opened when a read needs it and the least recently used one is
closed, so open-handle limits are never a problem. If the process still runs out
of handles, half of them are given up. A file deleted while a scan is reading it
stays open until that scan is done.

### 6.4 Retention

Retention is the main way data leaves a log database, so it is designed to cost
almost nothing at any scale.

**Time-based retention.** `Options::retention(30.days())` deletes every
partition whose window ends before `now - retention`. A background task checks
once a minute. Deleting a partition is one manifest edit plus `unlink` of its
files: deleting 1 billion expired records takes milliseconds and writes no
tombstones, so it causes no compaction and no extra CPU.

**Size-based retention.** `Options::max_disk(2.tb())` deletes the oldest
partitions first until the database is under the cap. Both limits can be set;
whichever is hit first wins. A soft limit (default 90% of the cap) starts
deleting early so writes never stall on a full disk.

**Retention classes.** Different logs usually need different lifetimes (debug
logs 3 days, app logs 30 days, audit logs 1 year). Rows are routed to a
**retention class** by rules on source, severity or a field:

```rust
Options::default()
    .retention_class("debug", 3.days(),   rule().level_le(Severity::Debug))
    .retention_class("audit", 365.days(), rule().source_prefix("audit/"))
    .retention(30.days())                 // everything else
```

Each class has its own files (the class is recorded per file in the manifest;
classes never share a file), so every class still expires by dropping whole
files, never by rewriting them. Queries
read all classes and merge them by time; the class is invisible to readers
unless filtered on. The rule is evaluated once per row at write time on
already-parsed values (severity, interned source id, field id), so it adds no
allocation and only a few nanoseconds per record.

**Downsampling before delete (optional).** A class can keep a summary after its
rows expire: `.rollup_to("metrics", 1.minutes(), ["host", "status"])` stores
per-minute counts grouped by the listed fields for a longer period, so
dashboards and histograms over old time ranges still work after the raw lines
are gone.

**Manual deletion.** `db.drop_range(t0..t1)` drops the whole partitions inside the
range at once and rewrites the (at most two) partitions at the edges without the
deleted rows. `db.drop_class("debug")` removes a class. Deleting single records
by field (for example, removing one user's data on request) is the one costly
case: it rewrites only the blocks whose filters may contain the value, and runs
as a background job.

**Safety.** Readers hold a reference to the manifest version they started with,
so a partition dropped while a query runs is unlinked only when the last reader
using it finishes.

---

## 7. SST file format (columnar)

### 7.1 Layout

```text
┌─────────────────────────────────────────────┐
│ Block 0  (column chunks for ~8–64K rows)    │
│ Block 1                                     │
│ ...                                         │
├─────────────────────────────────────────────┤
│ Filter section (per-block source + token filters) │
├─────────────────────────────────────────────┤
│ Block index: per block {min_ts, max_ts,     │
│   row_count, offset, len, severity_mask}    │
├─────────────────────────────────────────────┤
│ Dictionaries (zstd dict id, field key dict) │
├─────────────────────────────────────────────┤
│ Name tables: source / field / template ids  │
│   → names, plus origin (node id, file seq)  │
├─────────────────────────────────────────────┤
│ Footer: format version, section offsets,    │
│   file min/max ts, row count, crc32c        │
└─────────────────────────────────────────────┘
```

A block covers a target of 1 MiB of uncompressed body data or 64K rows,
whichever comes first. Large blocks compress better; the block index and filters
keep reads selective.

**Format version 3 (step 6)** adds a fields section between the blocks and
the block summaries: one index entry per block (8.4.1) with its own
checksum, then a tail with the entry offsets and the file's id sets. The
footer's old index-offset slot holds the section and tail lengths instead.
Version 2 files (no fields) still open; older readers refuse version 3.

**Format version 4** is version 3 with series-ordered blocks (13.2.1).
Only compaction with `Options::series_fields` writes it; older readers
refuse it, and version 3 files still open.

**Self-describing files.** Source, field-key and template ids are interned per
database, so a file also stores the name of every id it uses and the node and
sequence number that wrote it. A hub collecting files from many nodes adopts a
file as is: it builds a file-id → hub-id map once per file (kept in the
manifest) and applies it when reading, with no decode or re-encode. The same
tables let `db.verify()` and offline tools read a file without the manifest.

### 7.2 Column encodings

| Column | Encoding | Typical cost |
|---|---|---|
| `ts` | Delta-of-delta, then bit-packed in frames of 128 (FastPFor-style) | < 1 byte/row for steady streams |
| `source` | Run-length, then bit-packed dictionary index | ~0 bytes/row after a sort by (ts, source) |
| `severity` | Run-length on 3 bits | ~0 bytes/row |
| `seq` | Delta, bit-packed | < 0.5 byte/row |
| field keys | Interned `KeyId`, bit-packed | small |
| field values | One column per key and type; see 8.1 | varies |
| `body` | Length column (bit-packed) + concatenated bytes, then compressed (7.3) | dominates file size |

All bit-packing and unpacking use fixed 128-value frames so the inner loops
auto-vectorize (SSE/AVX2/NEON) without unsafe intrinsics; an explicit SIMD path
can come later behind a feature flag.

### 7.3 Compression

| Tier | When | Codec | Why |
|---|---|---|---|
| Hot | Flush of active partition | LZ4, or zstd level 1 | Flush must keep up with ingest; ~GB/s per core |
| Cold | Final merge of closed partition | zstd level 3–9 with a **trained dictionary** | Log lines from one source repeat heavily; a dictionary trained on a sample typically adds 1.5–3x over plain zstd on short lines |

Dictionaries: during the final merge of a partition, sample bodies (up to
~1 MiB per source group), train a 64–112 KiB zstd dictionary, store it in the
file's dictionary section and reuse it for every block. The dictionary is reused
from the previous partition when its ratio is still good, so training is rare.

zstd compression and decompression contexts are created once per thread and
reused (`zstd::bulk::Compressor` / `Decompressor` with preallocated output), so
compression does no allocation.

Expected storage (to be checked by benchmark): typical JSON or nginx-style lines
of ~200 bytes reduce to ~10–25 bytes each including metadata. 10 billion such
records: ~2 TB raw → ~100–250 GB on disk.

### 7.4 Filters

Per block:

- **Source filter**: if the block has ≤ 64 distinct sources, a sorted list of
  ids; otherwise a binary fuse (xor) filter. Tells a source-filtered query to
  skip the block without decompressing it.
- **Token filter** (optional, on by default for the cold tier): body text is
  split on non-alphanumeric bytes; tokens of 4+ bytes are hashed into a binary
  fuse filter (~9 bits per distinct token). A query like `contains("req-8f3a")`
  checks the filter of each block in range and decompresses only matching
  blocks. Cost is ~1–3% of compressed size on typical logs.
- **Severity mask**: one byte per block in the index (bit per level present).

Binary fuse filters are smaller and faster than Bloom filters at the same false
positive rate (~0.4% at 9 bits/key), and they are built once per immutable block,
which fits their static nature.

### 7.5 Log templates

Most log lines are a fixed template with a few changing values:
`user 42 logged in from 10.0.0.7` is the template
`user <num> logged in from <ip>` plus the values `42` and `10.0.0.7`.
TalusDB stores the body of each row as a **template id plus its variables**
(the approach of Uber/YScope's CLP), instead of raw text.

**Extraction (as built in step 5b).** Each line is split into literal text
and variables: maximal runs of `[0-9a-f]` that contain a digit. Decimal runs
of up to 19 digits and hex runs of up to 16 characters are stored as
integers, with a width column for leading zeros (`06`), so `12:06` and
`12:15` share a template; longer runs are stored as bytes. Splitting runs at
other characters means `130ms`, `10.0.3.7` and `v1` all keep their text in
the template and their numbers in columns. Each block has its own template
table (most blocks have tens of templates), found with an open-addressing
hash table that is reused, so encoding does not allocate after warm-up.
Word-level variables (Drain-style clustering of templates that differ in one
word) are a later step; they matter for logs whose variable parts are names.

**Storage.** A block stores, instead of the raw body column:

- the template table and a `template_id` column (bit-packed),
- **one column per (template, slot)**: the values of `latency=<num>` sit
  together, not mixed with ids and addresses (the μSlope layout); each
  integer column is stored as is or as deltas, whichever is smaller, picked
  per column, then frame-of-reference bit-packed or run-length encoded,
- lines that contain the placeholder bytes, or have more than 255 variables,
  as raw text,
- all of it compressed with the block codec (zstd in the cold tier).

When a block's lines share too few templates (more than half the rows would
need their own template), it is stored as a plain body column instead.

**Scans.** Rebuilding a line costs more than decompressing it, so a scan
first decodes timestamps and sources, then rebuilds only the rows it returns
(time range and source filter applied first).

Reconstruction is exact: `template + variables` gives back the original bytes,
checked by property tests on every encoder change. If a line can't be
reproduced exactly (unusual whitespace, encodings), it is stored raw.

**Search on templates.** A text query is first run against the template
dictionary (thousands of entries, not billions of rows):

- `"logged in"` matches a handful of templates → the query becomes
  `template_id in (…)`, an integer filter on the encoded column (8.4), with no
  text decompression.
- `"10.0.0.7"` matches variable values → checked against the variable columns'
  dictionaries and filters.
- Only rows that need both are reconstructed.

**When it runs.** Never on the write path. Flushes write LZ4 files;
compaction merges them into zstd files; once a file's newest row is older
than `Options::templates_after` (default 1 day), compaction rewrites it once
with templates and marks it cold in its footer. Recent data, which most
queries read, keeps the fastest scans; older data, which is most of the
disk, gets the smallest encoding. `templates_after: Some(0)` templates
everything at compaction; `None` never does.

**Measured effect** (docs/BENCHMARKS.md): 1.42x smaller than zstd alone over
the 16 Loghub samples (up to 2.6x on Spark, about 1x on Mac and Proxifier,
whose variables are words), and 11.0 against 19.6 bytes per row on the race
data set.

---

## 8. Search and filtering

Every query has a **time range** (open-ended is allowed) plus an optional
**filter** on fields, severity, source and text, an optional **projection**, a
**sort order** (newest or oldest first), a **limit**, and optionally an
**aggregation**. The engine pushes as much of the filter as possible down into
the pruning steps so that most data is skipped without being read.

### 8.1 Fields are columns

Structured fields (`status`, `host`, `user_id`, `trace_id`, `latency_ms`, …) are
stored as **columns**, not inside the body. This is what makes field search fast
and cheap:

- **Schemaless.** A writer adds fields with `batch.field(key, value)`. Field
  keys are interned to a `KeyId` (u32) once. A block stores one column per key
  that appears in it, plus a presence bitmap when not every row has the key, so
  sparse fields cost almost nothing.
- **Typed values.** `Value` is one of `I64`, `U64`, `F64`, `Bool`, `Str`, `Bytes`.
  A key that receives several types gets one column per type, so `status=500`
  and `status="500"` both work.
- **Optional JSON parsing.** `Options::parse_json_body = true` extracts the
  top-level (and dotted nested, `http.status`) fields of JSON log lines at write
  time with a non-allocating parser, removing them from the stored body. Plain
  text lines keep the body as is.

Per-column encodings (extends 7.2):

| Value kind | Encoding | Per-block metadata used for pruning |
|---|---|---|
| Integers, floats, timestamps | Delta or frame-of-reference, bit-packed | min / max |
| Low-cardinality strings (≤ 4,096 distinct per block: `host`, `env`, `method`) | Block dictionary + bit-packed ids | the dictionary itself (exact set of values) |
| High-cardinality strings (`trace_id`, `user_id`, `ip`) | Length + bytes, zstd | binary fuse filter of values; min / max for prefix and range |
| Bool | Bitmap | count of true / false |

### 8.2 Indexes, from coarse to fine

There is no global B-tree or inverted index to maintain (that would cost CPU,
write amplification and storage on every insert). Instead each level of the
storage carries small summaries that let a query skip data:

| Level | Summary | Skips when… |
|---|---|---|
| Partition (manifest, in memory) | time window; per field: min / max, and a fuse filter of values for fields marked `id` | the window misses the time range, or an exact `trace_id = X` lookup misses the filter |
| File (footer, cached) | same as partition, per file | same, per file |
| Block (index + filter section) | min / max ts, severity mask, source set, per-field dictionary or min / max or fuse filter, token filter | any filter term is impossible in the block |
| Row | the encoded columns | evaluated in vector form (8.4) |

Fields can be tuned with `Options::fields`:

```rust
Options::default()
    .field("trace_id", FieldIndex::Id)      // fuse filter at block, file and partition level
    .field("latency_ms", FieldIndex::MinMax) // the default for numbers
    .field("message", FieldIndex::Tokens)   // token filter for text search
```

Unlisted fields get the default for their type (`MinMax` for numbers,
dictionary or `Id` chosen automatically for strings by cardinality).

The `Id` filters are what make "find every log line for this trace across a
year of data" fast: the query checks ~9,000 in-memory partition filters and
opens only the few partitions that can contain the id. Cost: about 9–10 bits per
distinct value per level.

### 8.2.1 Word indexes: text search without reading lines

Token filters (7.4) only say a block *may* hold a word; every row of a
block that passes still has its line decompressed and searched. For
recent data, where lines are zstd, that decompression is most of the cost
of `text("timeout")`. So each block also carries a **word index**
(`talus_format::textindex`): every word of the block's lines, in
byte order, and the rows each word is in.

A word is a maximal run of ASCII letters and bytes of 0x80 or more (UTF-8
letters count), at least 3 bytes long. A needle made only of such bytes, at
least 3 long, cannot cross a digit, space or punctuation mark, so it lies
inside one word, and the rows that contain it are exactly the rows of the
words that contain it. Such a needle is answered from the index alone:
the query reads the word column (through the column map, 8.5.1) instead of
the lines, finds the words holding the needle (a substring check on each
distinct word, not on each line) and ORs their rows. Other needles (with a
digit, a space or punctuation, or shorter than 3) read lines as before.
Matching stays exact and case-sensitive; the index never changes an
answer, only how it is found.

Words of the same messages share their rows, so the rows of a frequent word
are not stored one by one. The rows are split into at most 256 **classes**,
such that a frequent word is in all rows of a class or in none (in log data,
about one class per message). Each row's class is stored once, as a byte that
then compresses well, and a frequent word is a bitmap of classes. Rare words
keep a list of rows, and words that would need too many classes a bitmap.

```text
column:  n varint | lens intcol (n) | words byte column (n)
         form of each word intcol (classes, bitmap, list of k rows)
         classes: class of each row, class set of each word (compressed)
         gaps of all lists intcol | bitmaps
```

On generated logs the index costs 1.0 byte a row, against 3.2 for the form
before it (block column 7: a bitmap or list for every word), and is as fast or
faster to search. In that form it cost 2.4 bytes a row on recent data and 3.3
in the cold tier on the race data (10 M access-log rows), and made
`text("timeout")` 4 to 6x faster. The index is written by compaction, not at
flush (there it cost another 10% of the peak write rate);
`Options::word_index` (on by default) turns it off. It is block column 8. Older readers skip it and search the lines, new
ones read both forms, and files without either are searched as before.

### 8.3 Filter language

Supported filter terms:

| Term | Example | Index used |
|---|---|---|
| Equals / not equals | `status = 500`, `env != "dev"` | dictionary, fuse filter, min / max |
| In a set | `host in ("a", "b")` | dictionary, fuse filter |
| Range | `latency_ms >= 250`, `status in 500..599` | min / max |
| Exists / missing | `exists(user_id)` | column presence per block |
| Prefix | `path ^= "/api/v2"` | min / max on string, dictionary |
| Contains | `body ~ "timeout"`, `message ~ "req-8f3a"` | word index, or token filters for the words inside it |
| Contains as whole words | `phrase("req-8f3a")` | token filters of files and blocks |
| Substring / regex | `body =~ "conn.*refused"` | none (scan), but runs after every other term has cut the rows down; literal parts of the regex are pulled out and checked against the token filter first |
| Severity, source | `level >= warn`, `source = "api-7/nginx"` | severity mask, source set |
| Combinators | `and`, `or`, `not`, parentheses | each branch pruned on its own |

Two ways to write a query.

Rust builder (typed, no parsing):

```rust
let q = Query::time(now - 1.hours()..now)
    .filter(f("status").ge(500).and(f("host").is_in(["api-1", "api-2"])))
    .filter(body().contains("timeout"))
    .select(["ts", "host", "status", "body"])
    .newest_first()
    .limit(100);
```

Text syntax (for a CLI or server; compiled to the same plan):

```text
range=1h  level>=warn  status>=500  host in (api-1, api-2)  "timeout"
| sort -ts | limit 100
```

Bare words and quoted strings are token searches on the body. `| count`,
`| count by host`, `| histogram 1m` and `| top 10 path` add an aggregation.

**Built in step 7** (`talus/src/ql.rs`): the text syntax above, parsed by
`parse_query` / `parse_query_at(text, now)` into a `TextQuery` that holds
the very `Filter`, `Query` and `Aggregate` the builder makes, so typed
queries and built ones run the same plan. `Talus::scan_text` and
`Talus::aggregate_text` run it.

```text
query  = [filter] { "|" stage }
filter = and { "or" and }
and    = unary { ["and"] unary }              -- terms side by side are and-ed
unary  = ("not" | "!" | "-") unary | "(" filter ")" | term
term   = "*" | word | "string" | -word
       | key op value                         -- = != < <= > >= ^= (prefix) ~ (body only)
       | key "in" "(" value {"," value} ")" | key "in" lo..hi
       | "exists(" key ")" | "missing(" key ")"
       | "phrase(" text ")"                      (text as whole words)
stage  = "sort" ("-ts" | "ts") | ("limit" | "head") n | "fields" name {"," name}
       | ("count" | "histogram" duration) ["by" ("source" | "level")]
       | "match" "pattern"
```

- **Values** are typed as written: `true` / `false`, integers, floats,
  else strings; a quoted value is always a string (`host = "500"`).
- **Special keys**: `level` / `severity` (names `trace`..`fatal` = 1..6, or
  numbers), `source`, `ts` / `time`, `range`, `since`, `until`, and `body` /
  `message` with `~`. A quoted key (`"level" = 3`) is a plain field.
- **Time** takes RFC 3339 (`2026-12-01T10:00:00.5+07:00`), dates
  (midnight UTC), nanoseconds, or a duration ago (`15m`, `1h30m`, which
  needs `parse_query_at`). Time terms must apply to the whole query (not
  under `or` / `not`); they become the query's range, intersected. Named
  time zones, `today` and calendar filters (8.7) are not in yet.
- **Lifting.** A top-level `source = x` becomes `Query::source`; in an
  aggregation a top-level `level >= x` becomes `min_severity`. Everything
  else goes into the filter, which aggregations refuse until filtered
  aggregations land.
- **Shape.** `and` / `or` chains and `in` lists become balanced trees, so a
  2000-term `or` is 12 levels deep, inside `MAX_DEPTH`; parentheses and
  `not` nest at most 128 deep, and texts are at most 64 KiB, so parsing
  never recurses without bound. Errors carry the byte offset.
- **Not yet:** `top N`, group by fields, `=~` regular expressions, `sort`
  on anything but time.
- **Tests:** a table of texts against builder filters, error positions, a
  property test that prints random condition trees and checks they parse
  to the builder's filter, typed scans and aggregations against a model and
  the builder API, and a `query_parse` fuzz target.

### 8.4 Query execution

1. **Compile.** The filter is normalized (`not` pushed down, constant terms
   folded) and each term is bound to its field id and index kind. String
   literals are converted to dictionary ids once per block, so the row loop
   compares integers, not strings.
2. **Prune** partitions → files → blocks using the table in 8.2. For `or`, a
   block is kept if any branch might match.
3. **Order terms by cost.** Cheap, selective terms run first (severity, source,
   dictionary equality, integer ranges); the body is decompressed last and only
   for blocks with at least one surviving row; regex runs last of all.
4. **Vectorized evaluation.** Each term turns an encoded column into a bitmap of
   matching rows (128 rows per loop step, auto-vectorized). Bitmaps are combined
   with `and` / `or`. A block where the bitmap becomes empty stops right there.
5. **Late materialization.** Only the projected columns of matching rows are
   decoded. A query that returns `ts` and `status` never touches the body.
6. **Limit and order.** With `newest_first().limit(n)`, blocks are visited from
   the newest, and the query stops as soon as `n` rows are found, so "last 100
   errors" reads a handful of blocks however large the database is.

### 8.4.1 Built in step 6

What exists now (`talus-format/src/fields.rs`, `fuse.rs`,
`talus/src/filter.rs`, `scan.rs`):

- **Fields.** `batch.field(key, value)` adds a field to the row just
  pushed. Values are `Int` (i64), `Float` (f64), `Bool` and `Str` (bytes;
  `&str`, `&[u8]` and the integer and float types convert). Keys up to 255
  bytes, strings up to 64 KiB, up to 1 MiB of fields per row; a key that is
  set twice with the same type keeps the last value. Fields travel through
  the write-ahead log with the row and can be read back from scan results
  (`row.fields.get("status")`, `row.fields.iter()`).
- **Columns.** Each block has one column per (key, type), with a presence
  bitmap or row list when not every row has the key. Integers are stored as
  ids into a sorted list when a block has at most 16 distinct values
  (status codes: 3 bits a row), otherwise frame-of-reference bit-packed.
  Strings use a block dictionary when values are few (at most 256) or
  repeat often (8 times on average), otherwise length + bytes, compressed
  with the block codec.
- **Block index entries.** Per block, kept in a new fields section of the
  data file (format version 3): min / max of every integer and float
  column, the count of trues of a bool column, a binary fuse filter (or an
  exact list for 16 values or fewer) of the values of every string column,
  and a token filter of the log lines (`Options::token_sets`, on by
  default; `token_sets_on_flush`, also on, has it in flush files too, for
  about 5% of the peak write rate). Tokens are runs of letters, digits, `_` and
  non-ASCII bytes of 3 bytes or more; tokens that start with a digit are
  indexed only from 8 bytes, since short numbers make most of the distinct
  tokens of a log block and are searched as fields, not text (this cut
  token filters about 4x on the race data).
- **Lookup pages.** For the fields named in `Options::id_fields` (default
  `trace_id`, `span_id`, `request_id`), each file also stores filters of
  every value in the file, and of every token of its log lines, so
  `trace_id = X` skips whole files and then whole blocks: in the race, a
  trace lookup over 10 M rows opens 1 of 14 files and reads 4 of 821 blocks.
  These filters need 9 bits per distinct value. Held in memory for every
  file, as they first were, that was about 280 MB per billion rows with a
  trace id each. They are now cut into pages of 4,096 values (about 5 KB,
  each with its own checksum) in a section of the file between the blocks
  and the column map. The value's hash says which page would hold it, so
  a lookup reads one page per file, on every core, and memory holds 4 bytes
  per page. A page that cannot be read or fails its checksum rules nothing
  out: the blocks are then checked one by one. Files written before still
  open, with their filters in memory as before; versions before this one
  read the new files, and check their blocks one by one.
- **Substrings and phrases.** `text("time")` finds `timeout`, so the first and
  last word of its needle may be parts of longer ones and can skip nothing:
  `text("request_id=8f3a...")` reads every line there is.
  `phrase("request_id=8f3a...")` asks for whole words: what touches the
  needle at either end must not continue a word. Then every token of it is
  looked up in the lookup pages and block token filters, and finding one id
  in the lines costs about as much as finding a trace.
- **Filters.** `field("status").ge(500) & field("host").eq("api-1")`,
  `ne`, `lt`, `le`, `gt`, `between`, `is_in`, `exists`, `missing`,
  `starts_with`, `text("timeout")` (substring of the log line),
  `phrase("req-8f3a")` (the same, as whole words),
  `severity_at_least / at_most / is`, `source_is / source_in`, combined
  with `&`, `|`, `!` (or `and`, `or`, `not`). `Query::filter(&f)`.
- **Pruning** returns none / some / all per block from the block summary
  (sources, severities) and the index entry (min / max, value filters,
  token filter), and per file from the name tables (a key or source the
  file never saw) and the lookup pages. An aggregation whose filter learns
  nothing from the index entries of 8 blocks in a row reads only every
  eighth from then on, until one settles a block again.
- **Evaluation** runs one filter node at a time over the whole block, into
  64-row bitmaps, with the rows still possible passed down so `and`
  branches look only at surviving rows. String equality on a dictionary
  column compares ids. Text runs last, with a `bytehunt` substring search
  over the whole body buffer of a plain block, and only on candidate rows.
  Bodies are decompressed only for blocks with rows left; in the cold tier,
  only the selected rows are rebuilt from templates.
- **Newest first and limits.** `Query::newest_first()` walks blocks from
  the end, and `limit(n)` stops after `n` rows. Files are opened lazily: a
  file's first block is read only when the merge reaches its time range,
  so "the last 100 errors" reads the newest few blocks. Index entries are
  read up to 256 KiB at a time in the scan direction.
- **Projection.** `Query::select(&["latency_ms"])` decodes only those
  field columns (plus the ones the filter reads); the others are skipped
  without decoding. `Query::without_body()` leaves log lines compressed
  unless a text filter needs them.
- **Parallel loading.** Scans load blocks on the looma pool: each file
  cursor loads 1, then 2, 4, ... blocks at a time (up to one per thread),
  so small limits read few blocks and large scans use every core, while
  rows still come out in time order. The scanner holds two slots per
  thread, at most one thread's worth per cursor, so two files that
  overlap in time both load in parallel; a cursor with no free slot loads
  one block at a time.
- **Cost.** Scans with filters allocate nothing after warm-up (tested,
  both directions), and a filter is a flat node vector, at most
  `MAX_DEPTH` (256) deep, so evaluation never recurses without bound.

Not yet: regular expressions, JSON body parsing,
per-field index settings, and a block cache (DESIGN 9: the OS page
cache already holds compressed blocks; a cache of decompressed blocks will
be measured with the server, where the same queries repeat).

### 8.5 Aggregations

Log search mostly asks "how many" and "over time". These run without returning
rows:

- `count`, `count by <field>`, `histogram <interval>` (counts per time bucket,
  for the chart above a log viewer), `top N <field>`, and `min / max / avg / p50
  / p99` of numeric fields.
- When no row-level filter applies to a block, counts come straight from block
  metadata (row count, dictionary counts, severity counts) without decoding.
- Group-by uses dictionary ids as keys inside a block and a fixed-capacity hash
  table across blocks, allocated once per query.

Built in step 5c (`Talus::aggregate`, `crates/talus/src/agg.rs`):

- Filters: time range, source, minimum severity, and a **message pattern**.
  A pattern is split into words and numbers like a log line (7.5): `{}` marks
  the number to measure, `{*}` matches any value, and other numbers must be
  equal as written. `GET /api {*} took {}ms` counts those lines and sums their duration.
- Grouping: a time window (aligned to multiples of its width), and nothing,
  source or severity. Buckets carry `count`, `sum`, `min`, `max` and `avg`.
- Whole blocks inside the range and inside one window, with no row filter,
  are counted from the file index without being read. Otherwise only the
  timestamp, source and severity columns are decoded; a count with no
  filter counts runs of timestamps per window with binary search.
- Templated (cold) blocks are matched against the pattern template by
  template, and numbers come from the variable columns without rebuilding a
  line. Plain blocks are decompressed; the longest literal of the pattern is
  searched first (`bytehunt`), and only lines containing it are split.
- Blocks are shared out to the looma pool in fixed shares of a few blocks
  (so a repeated query gives each thread the same blocks). Each thread has
  its own buffers and group table; tables merge at the end. Repeated
  aggregations with one `Aggregator` do not allocate (tested), and more than
  `MAX_BUCKETS` buckets is an error rather than unbounded memory.
- Block summaries: each data file has a section with, per block, the row
  count of each (source, severity) pair (`talus-format/src/summary.rs`),
  written at flush and compaction. Whole blocks in one window are counted
  from it for any source or severity filter and grouping. Blocks with a
  severity of 8 or more, or source ids of 2^16 or more, have none and are
  read. The section sits before the name tables, so older readers skip it.
- Plain blocks: numbers in a pattern match as written, so every piece of
  the pattern between `{}` and `{*}` appears verbatim in a matching line.
  The longest piece is searched across all the block's lines at once, and
  only lines containing it are matched, in one pass that walks the
  template and the line together.

Built in step 7:

- **Filters** (8.4.1) inside aggregations: blocks are pruned by the file
  and block indexes like a scan, then filtered 64 rows at a time, and
  matching rows are counted in parallel without being ordered. A block
  the filter matches whole, with no grouping or measure that needs rows,
  is still counted from its summary.
- **Group by any field** (`Aggregate::by_field`): one bucket per value in
  each window, with rows that lack the field in a `Key::Missing` bucket
  (sorted last). Values are interned once per query; inside a block,
  dictionary ids map to group slots once, and rows add into a per-block
  array that is merged into the query table once per group.
- **Measure a field** (`Aggregate::measure`): sum, min, max and avg of an
  integer (or bool) field, instead of a number from a message pattern;
  asking for both is an error. Rows without it, or with a float value, are
  counted but not measured (`Bucket::measured`).
- **Top N** (`Aggregate::top`): the N groups with the most rows in each
  window, ties broken by key.
- **Text from templates.** A text filter on a templated (cold) block is
  first checked against the templates: a needle with no digit, whose
  first and last bytes are not hex letters, cannot overlap a variable
  (a run of hex digits with at least one digit), so it is in a row's line
  exactly when it is in the row's template literal text. Each template is
  checked once; rows of templates that cannot tell (and other needles) are
  rebuilt as before. Scans use the same path.
- Only the columns the query needs are decoded: fields by key, and no
  source or severity column unless filtered or grouped on.
- Not yet: percentiles and grouping by two fields at once.

### 8.5.1 Column maps: reading only the columns a query uses

A block keeps all its columns together (timestamps, sources, severities,
log lines, fields), which suits returning rows. An aggregation over one or
two fields used to read the whole block (about 250 KB) and check its
CRC32C to use a few KB of it. Data files now carry a **column map**: for
each block, where every column lies in it, with its own CRC32C, and each
field column inside the field column separately (format in
`talus-format/src/colmap.rs`).

- Aggregations that do not read log lines fetch only the columns they
  need, with one positioned read per run of nearby columns, and check each
  against its own checksum. Group by `host` with a sum of `latency_ms`
  reads 22 KB of a 250 to 320 KB block. Queries that read log lines (text
  filters, message patterns) still read whole blocks.
- The map sits between the last block and the fields section, flagged in
  the footer; its last 8 bytes give its length. Readers that do not know
  it never read those bytes (blocks are found from the index), so files
  stay readable by older versions, and older files are read whole as
  before. It adds about 0.04% to a file and is kept in memory per open
  file (about 120 bytes per block).
- Dictionaries of string fields are written in byte order, so blocks with
  the same set of values (the 200 hosts of every block in the race) have
  the same entries; a group-by maps the entries to groups once and reuses
  that for every following block with equal entries.
- Integer columns stored as ids into a short list (`status`) keep the ids
  after decoding: grouping takes a group per id, and a comparison
  (`status >= 500`) is decided once per listed value, then looked up by id.
- Bit-unpacking is specialized per width (values of up to 16 bits come out
  eight at a time from one 128-bit load), and rows whose group and
  measured number are both present add to per-group counters without
  per-row branches.

### 8.6 Cost and zero allocation

- Query compilation allocates once (the plan). Evaluation reuses per-query
  bitmaps, decode buffers and the aggregation table, so scanning millions of
  rows does not allocate per row or per block.
- Summaries add an estimated 2–5% to storage with the default settings, mostly
  from token filters and `Id` fields. Each can be turned off per field.
- Queries run on the [looma](https://github.com/gsoultan/looma) pool (16.1).
  A large query is split by partition and blocks are evaluated in parallel with
  `par_iter` / `fold`; results merge in time order. `find_any` and a
  `CancelToken` stop all threads as soon as a `limit` is reached.

### 8.7 Date and time filtering

Time is the most common filter, so it gets the fastest path in the engine. A
date filter never scans rows to find where a range starts.

**How a time range is found, step by step**

| Step | Structure | Cost |
|---|---|---|
| 1. Files in range | In-memory list of files sorted by `min_ts`, plus an interval tree for overlapping (late-data) files | Binary search, < 1 µs even with 100k files |
| 2. Blocks in range | Block index in each file footer (min / max ts per block), cached in memory | Binary search |
| 3. First row in a block | The `ts` column is sorted and stored in frames of 128; each block header keeps the first timestamp of every frame | Binary search over frame heads, then decode one 128-value frame |
| 4. Rows in the middle | Every row between the first and last matching row is in range | No per-row time check at all |

So a range query touches only the two edge frames to find its bounds. Rows in
between are returned without comparing timestamps, and blocks fully inside the
range skip time decoding entirely when the query does not return `ts`.

**Time filter features**

- **Absolute and relative ranges:** `2026-12-01..2026-12-08`, `last 15m`,
  `today`, `yesterday`, `this week`. Relative ranges resolve once per query.
- **Time zones:** dates in the text syntax are read in a configured or
  per-query time zone (IANA names, DST-aware) and converted to UTC nanoseconds
  once, at compile time. Storage is always UTC.
- **Calendar filters:** `hour in 9..17`, `weekday in (mon..fri)`,
  `day_of_month = 1`. These are converted into a list of UTC intervals for the
  query's range (for example, business hours over 30 days becomes 22 intervals),
  and each interval uses the fast path above. No per-row date math.
- **Multiple ranges in one query:** `(t1..t2) or (t3..t4)` runs as a merged
  interval list in one pass.
- **Nanosecond precision**, with second / millisecond / microsecond input
  accepted and normalized at write time.

**Time histograms without decoding.** Each block stores a small count-per-minute
array (at most 1 entry per minute the block covers, bit-packed). A histogram
query (`| histogram 1m` or coarser) over blocks with no other filter is answered
from these arrays alone, which is how the "logs over time" chart above a log
viewer stays instant over months of data.

---

## 9. Read path

1. **Partition pruning** using the in-memory manifest (sorted by start time;
   binary search).
2. **File pruning** with each file's footer min/max ts (cached in memory).
3. **Block pruning** using the block index (min/max ts, severity mask) and
   filters.
4. **Decode only needed columns.** A query that returns only `ts` and `body`
   never decodes field columns. Filters on `severity` or `source` run on the
   encoded columns before the body is decompressed.
5. **Merge** across files and the live arenas with a loser-tree k-way merge on
   `(ts, source, seq)`. If files don't overlap in time (the common case after
   compaction), the merge degrades to concatenation with no comparisons.

### I/O

- Files are immutable, so reads use `pread` into a per-iterator buffer, or
  `mmap` (configurable). `mmap` gives true zero-copy for uncompressed columns;
  `pread` gives predictable memory use under very large data sets. Default:
  `pread` with a block cache.
- **Block cache**: a fixed-capacity cache of decompressed blocks, CLOCK-Pro
  eviction, sharded by block id. Memory is allocated up front in slabs; entries
  are reference counted handles into the slabs, so cache hits do not allocate.
- Readahead: aggregations ask for the columns of the next blocks (4 per
  thread) while the current ones are decoded (`posix_fadvise`, built; Linux only), so
  the disk always has requests queued. On data not in memory this made full
  scans about 2x faster. Scans read whole blocks and leave it to the system.
  io_uring through kinetio behind the `uring` feature (16.1) may follow.

### Reverse scans

"Latest N records" is the most common log query, so the iterator supports
`reverse()` natively: blocks are visited from the end, and each block decodes
to buffers that are walked backward. No full-range read is needed.

### 9.1 Reading from another program

`Reader` (`talus/src/reader.rs`) queries a database that another program may
have open. It only ever opens files for reading: no lock, no `RESERVE` file,
no manifest rewrite, no clean-up. The writer does not know it is there.

What it can see is decided by the order in which a writer does things:

1. A data file is complete under its final name before the manifest lists it.
2. One manifest record both adds the file and moves the shard's replay
   position past the file's rows; one record both adds a merged file and
   removes its inputs.
3. Only after that record are old files deleted and old log segments
   released.

So the files of one manifest state plus each shard's log from its replay
position on hold every row exactly once. A refresh reads what is new in the
manifest, opens the files that are new, and reads what is new in the logs
(from the replay position, if it moved). If something is gone meanwhile, 3
says the manifest has moved on:

- A listed file does not exist: read the manifest again and start over. If
  it is still listed, it really is missing and is reported as damage.
- A log may have been released while it was read: segment numbers are not
  consecutive (which also happens where a writer restarted), or the open
  file has another segment's header, since files are used again. If the
  manifest then has a new replay position for that shard, start over;
  otherwise nothing was missed.

Each time round there is only the writer's unflushed rows to read, which a
reader does faster than writers write them. After 100 rounds a refresh gives
up with an error and the last view stays. It also reads no further than the
segment that was the newest when it began, so a fast writer cannot keep it
busy for ever.

A refresh builds the new view on the side and swaps a pointer; queries hold
the view they started with. A half-written log record fails its checksum and
is read next time, so part of a batch is never visible. After a power loss,
a reader stops at the same record as recovery does (5.2).

Files a view needs are kept open, so they stay readable after the writer
deletes them, and their space is freed at the next refresh. With more files
than `ReadOptions::max_open_files`, the largest ones are closed when not in
use; if one of those is gone when a query needs it, the query fails with
`Error::Stale` rather than leaving its rows out.

---

## 10. Zero allocation: what it means and how it is enforced

"Zero allocation" here means: **after warm-up, writing a batch and scanning
records perform no heap allocations.** Startup, opening files, compaction
planning, and manifest updates may allocate, because they happen rarely and are
not per record.

How:

| Area | Technique |
|---|---|
| Write batch | Caller-owned `WriteBatch`, cleared and reused |
| WAL | Fixed ring buffer per shard; preallocated segments |
| Memtable | Arenas from a fixed-size pool; columns are pre-sized arrays |
| Flush and compaction | Per-thread scratch buffers sized to the largest block, reused; zstd contexts reused |
| Sorting | Radix sort into a preallocated permutation buffer |
| Scan | Lending iterator; decode buffers per iterator reused for every block; rows are borrowed `&[u8]` |
| Block cache | Slab-allocated at open; handles are indices, not `Box`es |
| Strings | Sources and field keys interned once to `u32` |
| Errors | Error enum is `Copy`-friendly in hot paths; no `String` formatting unless an error is returned |

Enforcement:

- A test-only global allocator (`#[global_allocator]` wrapper that counts
  allocations per thread) is used in a test suite that writes 1M records and
  scans them, asserting **0 allocations** after warm-up. CI fails on any
  regression.
- `#![deny(clippy::...)]` lints on hot-path modules for `to_vec`, `clone` of
  buffers, and `format!`.

---

## 11. Reliability: no panics, no hangs, no data loss, no bottlenecks

Speed is worthless if the database crashes, loses data or freezes under load.
These rules apply to every crate, from the first commit.

### 11.1 What is promised, precisely

No software can promise that a disk never fails or never fills up. TalusDB
promises how it behaves when that happens:

| Promise | Meaning |
|---|---|
| **No panics** | No code path in the library panics, whatever the input, file contents or OS errors. Every failure is a returned `Error`. |
| **No crashes take data** | A write acknowledged at `Process` durability survives a process crash; at `GroupCommit` / `Sync` it also survives power loss. Verified by crash tests, not assumed. |
| **No corruption is served** | Every WAL record, block, filter, index and manifest edit has a CRC32C. A bad checksum is reported as `Error::Corruption` with the file and offset; it is never decoded into wrong rows. |
| **No hangs** | Every wait is bounded or cancellable. Writers see backpressure (11.4), never an unbounded block. Queries take a deadline and a cancel token. |
| **No bottleneck** | No global lock on the write or read path. Each shard is single-writer and shared-nothing; readers never take a lock to read files (11.5). |
| **Errors are recoverable** | Disk full, I/O errors and corrupt files put the database into a clear, documented state (11.3) instead of an undefined one. |

### 11.2 No panics, enforced by the compiler and CI

- Crate-level lints, failing the build: `clippy::unwrap_used`,
  `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`,
  `clippy::arithmetic_side_effects` (in decoders), `clippy::unreachable`,
  `clippy::todo`. Slices are read with `get()` and checked arithmetic; decoders
  validate every length and offset against the buffer before using it.
- `unsafe` is allowed only in a small `talus-sys` module (I/O, SIMD), each block
  with a `// SAFETY:` comment, and tested under Miri.
- A release-mode link check (in the style of the `no-panic` crate) on the
  decoders and write path proves that no panic code is linked into them.
- Fuzzing: `cargo-fuzz` targets for the block decoder, SST footer, WAL replay,
  manifest replay and the query parser run in CI on every PR (short) and nightly
  (long). Any panic or wrong result found by fuzzing becomes a regression test.

### 11.3 Failure handling

| Failure | Behaviour |
|---|---|
| Disk full | Nothing is lost and no reopen is needed. Writes fail with an error for which `Error::is_disk_full()` is true, and work again once there is space. A log write that ran out of space is taken back and repeated at the same place; a failed *sync* still stops the log for good. The flusher keeps its buffer in memory, applies size retention if set, and tries again every 50 ms to 1 s. A 1 MiB `RESERVE` file is given up when it is needed to log file deletions, which free far more, or to open the database. Reads keep working. |
| I/O error on write or fsync | The shard stops accepting writes and returns `Error::Io`. After an fsync error, data is never assumed durable (the "fsyncgate" lesson): the shard reopens and replays from its WAL. |
| Corrupt SST block | With `Options::skip_damaged` (the default), queries leave the block out, count it in `ScanStats::damaged_blocks` / `AggStats::damaged_blocks`, and `db.health()` lists the file. A damaged index entry costs only its pruning: the rows are still read. Off, the query fails with an error for which `Error::is_damage()` is true. Compaction works around damaged files and never rewrites them, since that would drop the unreadable rows for good. Damage is found when something reads it; a background scrubber is not built yet. |
| Data file that cannot be opened, or is missing | With `skip_damaged`, the database opens without it and `db.health()` lists it on every open. The file stays in the manifest and on disk. A file of a newer format version still stops the open. |
| Torn WAL tail after power loss | Replay stops at the last valid record of that segment, which is exactly what was durable. |
| Corrupt manifest edit | Recovery uses the last good snapshot plus the valid prefix of edits, then lists files not referenced by it. |
| Background thread failure | Flush or compaction errors are retried with backoff and reported via `db.health()` and an `on_error` callback; they never kill the process. |

### 11.4 Heavy traffic and backpressure

Ingest can always burst faster than disks can sustain. TalusDB handles that
with explicit limits instead of growing memory until the process dies:

- Each shard has a fixed number of arenas (default 3). If all are full because
  flush is behind, the writer gets backpressure according to
  `Options::on_overload`:
  - `Block { max_wait }` (default 100 ms): wait for a free arena, then return
    `Error::Overloaded`. Never waits forever.
  - `Reject`: return `Error::Overloaded` at once, so a server can answer 429/503.
  - `Shed { min_severity }`: drop records below a severity (for example DEBUG)
    and count them in metrics, keeping errors flowing.
- Compaction is rate-limited and yields to flushes, so background work never
  starves ingest. Because time-window compaction writes each record about twice
  (6.2), it needs little bandwidth to keep up.
- Memory use is fixed at open: arenas + block cache + per-thread scratch. Under
  any load, RSS stays within `Options::memory_budget`.

### 11.5 No bottlenecks

| Shared thing | How contention is avoided |
|---|---|
| Write path | Shard per core, single writer per shard, no shared lock; batches split by source without locking |
| WAL fsync | Group commit per shard: one fsync per group, not per write |
| Manifest | Readers load an immutable `Arc` snapshot with one atomic load (RCU style); only the background thread writes new versions |
| Block cache | Sharded by block id; CLOCK eviction needs no lock on hit |
| Counters and metrics | Per-thread, cache-line padded, summed on read |
| Query threads | looma pool with thread budgets, so one heavy query cannot take every core |

### 11.6 Testing to find bugs before users do

"No bugs" is a goal reached by testing, so the test suite is part of the design:

1. **Unit and property tests** (`proptest`): every encoder round-trips; every
   query matches a simple reference implementation (a `Vec<Record>` filtered
   in memory) on random data and random queries.
2. **Deterministic simulation testing.** All I/O, time and thread scheduling go
   through a `Env` trait. In tests, a simulated `Env` runs the whole database
   in one thread from a random seed, injecting I/O errors, torn writes, full
   disks, slow fsyncs and crashes at any point, then checks that recovery keeps
   every acknowledged write and nothing else. Any failing seed replays exactly.
   Millions of simulated hours run nightly.
3. **Real crash tests.** A harness kills the process with `SIGKILL` at random
   moments during heavy ingest and compaction, and runs on a VM with
   power-cut simulation (`dm-flakey` / `dm-log-writes`), checking durability.
4. **Concurrency checks** with `loom` for the group commit, arena hand-off and
   manifest snapshot code; ThreadSanitizer and Miri in CI.
5. **Fuzzing** as in 11.2.
6. **Soak tests**: 24-hour ingest at peak rate with queries and retention
   running, checking flat memory, no latency creep and no stalls longer than
   the configured limits.
7. **Allocation test** from section 10.

---

## 12. Latency: as close to zero as hardware allows

Nothing has literally zero latency: an NVMe flush takes tens of microseconds
and light needs time to cross a network. "Zero latency" in TalusDB means three
concrete things: writes return in microseconds, new logs are searchable the
moment they are written, and the **worst case** stays close to the typical case
(no pauses, no spikes, no stalls).

### 12.1 Targets

| Operation | p50 target | p99.9 target |
|---|---|---|
| `write` at `Durability::None` / `Process` (batch of 1,000) | < 5 µs | < 50 µs |
| `write` at `GroupCommit` on NVMe | < 50 µs | < 1 ms |
| Time from `write` returning to the row being visible in search (freshness) | 0 (same call) | 0 |
| "Last 100 errors for service X" | < 1 ms | < 10 ms |
| Field filter over 1 hour | < 10 ms | < 50 ms |
| Trace-id lookup over 1 year | < 100 ms | < 1 s |

As with all numbers here, these are targets for the benchmark suite (section 15).

### 12.2 Zero freshness delay

Many log systems batch data for seconds before it can be searched (Elasticsearch
refresh interval, Loki chunk flush). In TalusDB a record is searchable as soon
as `write` returns: the arena (5.3) is append-only, readers see rows up to a
published row count stored with release ordering, so a reader never waits for
a writer and never sees a half-written row. No refresh interval exists.

### 12.3 Removing latency spikes

Tail latency comes from a few known causes. Each one is designed out:

| Cause of spikes | How TalusDB avoids it |
|---|---|
| Garbage collection pauses | Rust has no GC |
| Allocator locks and page faults on `malloc` | Zero allocation on hot paths (section 10) |
| Page faults on first touch of new memory | Arenas and caches are pre-faulted at open (`MAP_POPULATE` / touching each page); optional `mlock` and huge pages so they are never swapped or split |
| Compaction stealing CPU and disk from writes (the classic RocksDB "write stall") | Time-window compaction writes ~2x (6.2); compaction runs on its own looma thread budget at low I/O priority (`ioprio` idle/best-effort) and is rate-limited; flush always wins over compaction |
| Flush blocking writers | Writers switch to a fresh pre-allocated arena in one pointer swap; flush runs on another thread |
| fsync stalls | Group commit with adaptive batching; WAL segments preallocated so fsync touches no filesystem metadata; WAL on its own device optionally |
| Lock convoys | No global lock; single-writer shards; readers use RCU manifest snapshots (11.5) |
| False sharing between cores | Per-core data is cache-line padded (`#[repr(align(128))]`) |
| OS scheduler moving threads | Shard and kinetio threads pinned to cores; background threads pinned to separate cores when configured |
| Large queries starving small ones | looma thread budgets per query; `limit` queries stop early; each query has a deadline |
| Reading cold data from disk | Block cache, readahead, and the newest data (the most queried) kept in memory and in the page cache |
| Retention and deletion | Deleting files is O(1) and done off the write path |

### 12.4 Measuring it honestly

- Latency benchmarks record every operation into an HdrHistogram and report
  p50 / p99 / p99.9 / p99.99 / max, not averages.
- Open-loop load (fixed arrival rate) is used so results are not hidden by
  coordinated omission.
- The soak test (11.6) fails if p99.9 grows over 24 hours or any single stall
  exceeds the configured limit.

---

## 13. Use cases and extensions: metrics, SIEM, IoT

The core engine (sections 3–12) is a time-series store for log events. Three
neighbouring use cases need only a few additions on top of it. They share
building blocks, so they are designed together and built after the core
(section 17).

### 13.1 Shared building blocks

| Extension | Used by | Design |
|---|---|---|
| **Numeric series type** | Metrics, IoT | A record kind with `(ts, series_id, f64 or i64)` and no body. Floats use Gorilla XOR encoding, integers delta-of-delta + bit-packing; regular intervals cost ~1–2 bytes per point. Series are identified by an interned `series_id` (metric name + sorted labels). Query functions: `rate`, `avg / min / max / sum over <window>`, `last`, downsampling. |
| **High-cardinality entity index** | SIEM (users, hosts, IPs), IoT (devices) | Interned ids scale to tens of millions using a sharded on-disk registry (key → u32/u64) with an in-memory hash for hot ids. A per-file fuse filter of entity ids (like `Id` fields, 8.2) makes "all data for device X / user Y" open only the files that contain it. |
| **Latest-value table** | IoT, metrics, SIEM (asset state) | An in-memory map `entity → (ts, row pointer, selected fields)` updated on write with a fixed-size open-addressing table (no allocation per update). Persisted at flush. "Current state of all devices" is one table scan, no data scan. |
| **Standing queries (rules)** | SIEM detections, IoT alerts, metric alerts | Compiled filters evaluated against each write batch as it lands in the arena, using the same vectorized evaluator (8.4). Windowed counters (`count > N in 5m by key`) are fixed-size ring buffers per key. Matches go to a callback or an alert stream. No re-scanning of stored data. |
| **Late and offline data** | IoT, SIEM (agents that reconnect) | Every record keeps event time (`ts`) and arrival time. Data older than the active window is written as separate "late" files and merged lazily, so a device uploading a day of backlog never forces rewrites of existing files. |
| **IP and CIDR types** | SIEM, IoT networking | IPv4/IPv6 stored as fixed-width integers with min / max per block; `src_ip in 10.0.0.0/8` is a range check. Large indicator lists (millions of IPs, hashes, domains) are compiled into one fuse filter plus a sorted array, checked per block before per row. |

### 13.2 Metrics

- Logs and metrics in one engine: a metric can come from outside (Prometheus
  remote-write style in the server) or from log rollups (6.4).
- Storage target: ~1–2 bytes per sample for regular series.
- Retention classes apply: for example raw samples 15 days, 1-minute rollups 1
  year.

#### 13.2.1 Series-ordered compaction

Metrics are stored as ordinary rows (source = host, fields such as
`metric` and `value`); `Options::series_fields` names the fields that,
with the source, identify a series. Compaction then writes **series
files** (format version 4) instead of rows in time order:

- **Stretches sorted by series.** Compaction holds up to 64 blocks of
  input rows (at most 1M rows, 32 MiB of log lines), sorts them by
  (source, series fields, time), and cuts them into blocks. A block ends
  when it is full, or at a new source once it is a quarter full, so a
  query for one host reads blocks that hold mostly that host.
- **Lanes.** The blocks of one stretch overlap in time, and stretches
  follow each other. Each block therefore extends a *lane*: a chain of
  blocks in time order (`file::Lanes`, at most 1024 per file). Scans and
  compaction read each lane like a file in time order and merge them;
  aggregations need no order across blocks. Finding the blocks of a time
  range uses the running maximum and minimum of block bounds.
- **Blocks** (block version 2) hold rows grouped by series, each series a
  run in time order. Timestamps are encoded run by run: run lengths, then
  delta-of-delta within each run in units of the greatest common step (10
  s steps cost nothing; a missing sample costs a few bits, not a 64-bit
  jump). Source and series fields become long runs, so they cost almost
  nothing.
- **Reads.** A query whose filter requires one source (`source_is(..) &
  ...`) narrows like a query source: blocks without it are skipped by
  their summary, and within a block only the source's stretch is read.
  Aggregations go window by window across the runs of a block.

On the metrics race (BENCHMARKS.md) this takes TalusDB from 3.24 to about
1.3 bytes per sample (Prometheus: 1.89) and one series' per-minute sums
from 22–34 ms to 1–2.6 ms (Prometheus: 1.8 ms) on the same machine,
while scans across all series stay about as fast as with blocks in time
order.

### 13.3 SIEM

| Need | Design |
|---|---|
| Tamper evidence | Each block stores the hash (BLAKE3) of the previous block in the same file; each file footer stores its root hash; the manifest records file hashes in a hash chain and is signed (Ed25519) at each snapshot. `db.verify()` proves no record was changed, removed or reordered. Hashes can be exported to an external notary. |
| Write-once mode | `Options::worm(true)` refuses `drop_range`, `drop_class` and field deletes until retention expires; retention is the only path that removes data, and each removal is recorded in the manifest chain. |
| Encryption at rest | Per-file data keys (AES-256-GCM or ChaCha20-Poly1305) wrapped by a master key from a pluggable key provider; blocks are encrypted after compression; key rotation re-wraps keys without rewriting data. |
| Detections | Standing queries (13.1), including sequence rules: `A then B by user within 10m` compiles to a small per-key state machine with fixed memory and timeouts. |
| Threat-intel matching | Indicator lists via the IP/CIDR and fuse-filter design (13.1), applied at ingest (tag matching events) and at query time (search history for new indicators). |
| Schemas | Field-name mapping profiles for ECS and OCSF at write time, so existing shippers and detection content work. |
| Access control, tenancy, search audit | In `talus-server`: tenants map to separate databases or retention classes; every query is itself logged to an audit class. |

### 13.4 IoT

| Need | Design |
|---|---|
| Sensor readings | Numeric series type (13.1) |
| Millions of devices | Entity index and latest-value table (13.1) |
| Offline devices and backlog | Event time vs arrival time, late files (13.1) |
| Edge devices with little RAM | `Options::small()`: one shard, 1–4 MiB arenas, small block cache, no looma pool (single thread). Target: < 32 MiB RSS. |
| Flash wear | Low write amplification (~2x), large sequential writes, WAL segment reuse, optional "no WAL" mode when the device can re-send |
| Power cuts | WAL checksums and torn-tail recovery (section 14) |
| Edge-to-cloud sync | Files are immutable, so a gateway uploads finished files as-is and the cloud database **adopts** them with one manifest edit (after checksum and hash verification). No decode / re-encode, minimal bandwidth because files are already compressed. |
| CPU targets | ARMv8 (NEON, CRC32 instructions) and x86-64 are both first-class |

### 13.5 Optional streaming to a TalusDB server

TalusDB is an embedded engine first. An application appends logs to its local
database and can stop there. If a server (`talusdb-server`, a hub that
collects many nodes) is configured, the engine also streams its data there in
the background. The server is optional: with no server configured, none of
this code runs and nothing changes on the write path.

**No code in the application.** Applications call only `Talus::open` and
`db.write`; they never call a sync API. Sync is switched on outside the
application, and the engine checks for it when it opens the database:

- a `SYNC` file in the database folder, written by
  `talus sync enable <dir> --hub URL --token …`, or
- the environment variables `TALUS_HUB` and `TALUS_HUB_TOKEN`.

If either is present, the engine syncs in the background; otherwise it runs
standalone. Once connected, the hub pushes routing and local retention
settings to the node, so they are managed centrally rather than in each
application.

```rust
// The application's code is the same with or without a hub:
let db = Talus::open("/var/lib/talus", Options::default())?;
db.write(&mut batch, Durability::GroupCommit)?;
```

How it works:

| Part | Design |
|---|---|
| Live stream | A shipper thread tails the WAL (`talus_wal::replay` from its last acknowledged position, then waits for new frames) and sends frames as they are, so the hub appends them without parsing. Delay: about 1–5 s. |
| File sync | When a data file is finished, a file-finished hook queues it; the shipper uploads it unchanged. The hub adopts it using the file's own name tables and origin (7.1). |
| Checkpoints | The hub acknowledges per node `(last WAL position, last file sequence)`. The engine stores the acknowledged checkpoint in its manifest, so a restart or reconnect resumes exactly where it stopped and nothing is sent twice. |
| Offline | Shipping never blocks writes. While the server is unreachable, WAL segments and files not yet acknowledged are kept (released only when both flushed locally **and** acknowledged), up to `Ship::max_backlog` bytes. Past that, the configured policy applies: keep writing and drop the oldest unshipped data (default), or apply backpressure. |
| Transport | A `Shipper` trait in the engine; the network implementation lives in a separate `talus-ship` crate (kinetio, TLS, the native protocol), so the core engine keeps no network or async dependencies. |
| Cost | One background thread, sequential reads of data that is usually still in the page cache, no extra encoding. Zero allocation per record still holds on the write path. |

**As built.** Live streaming, checkpoints, the offline backlog and the hub
are in place; see [SYNC.md](SYNC.md) for use. Differences from the plan
above: the transport (`talus-ship`) is blocking TCP with
TLS 1.3 (rustls), not kinetio; the checkpoint is kept in its own small log (`ship/acks`) rather than
the manifest, so sync never touches manifest records; the hub
(`talus-hub`) re-encodes shipped rows into its own database and tags them
with a `node` field; and file sync, pushed settings and the backpressure
policy are not built yet.


---

## 14. Manifest and recovery

- `MANIFEST-<n>`: an append-only log of edits (`AddFile`, `RemoveFile`,
  `AddPartition`, `DropPartition`, `RegisterSource`, `WalSegmentFlushed`),
  each framed with length + crc32c. When it passes 64 MiB, a full snapshot is
  written to a new manifest and `CURRENT` is atomically renamed to point at it.
- A compaction writes new files first, then one manifest edit that adds the new
  files and removes the old ones, then deletes old files. A crash at any point
  leaves either the old or the new state, and orphan files are deleted at open.
- Recovery: read `CURRENT` → manifest → in-memory state; then replay each
  shard's WAL segments after the last flushed position into fresh arenas. A torn
  tail record (bad crc) ends replay for that segment.

- **One opener.** Open first takes an exclusive lock on the `LOCK` file in the
  database folder and holds it until the last background thread has stopped. A
  second open, from the same process or another, fails with `Error::Locked`
  before it reads or writes anything: recovery rewrites the manifest and deletes
  files it does not list, which would destroy a database in use. The operating
  system releases the lock when the process ends, so a crash leaves nothing to
  clean up. Programs that only query use a `Reader` (9.1), which needs no lock.

Scale note: with hourly partitions, 1 year is ~8,760 partitions and a few tens of
thousands of files. The in-memory manifest is a few MB, and open time is
dominated by reading it, well under a second.

---

## 15. Benchmarks and how the targets are checked

A `talus-bench` binary and `criterion` micro-benchmarks:

| Benchmark | Measures |
|---|---|
| `ingest` | records/s and CPU-µs per record, with 1, 4, N writer threads; in-order and 5% out-of-order data |
| `ingest-10b` | 10 billion synthetic records end to end: total bytes written (write amplification), final disk size, peak RSS |
| `scan-range` | time to first row and rows/s for 1-hour ranges at random points in a 1-year data set |
| `scan-latest` | latency of "last 100 records for source X" |
| `grep` | `contains(token)` over 1 day with token filters on and off |
| `field-filter` | `status >= 500 and host = X` over 1 day and 30 days; trace-id lookup over 1 year |
| `aggregate` | `count by host` and `histogram 1m` over 1 day |
| `compression` | bytes/record on real corpora (nginx, JSON app logs, syslog, k8s) |
| `alloc` | allocation count per record (must be 0) |
| `latency` | p50 / p99.9 / max of writes and queries under open-loop load, with compaction and retention running |

Data sets: synthetic generators with realistic templates plus public log
corpora (for example the Loghub collection) for compression numbers.

### 15.1 Head-to-head comparison

The goal is for TalusDB to beat general-purpose engines (RocksDB, Pebble) and
log databases on log workloads, on the same machine and the same data, with
the results and scripts published in the repository so anyone can rerun them.

**Contenders**

| Group | Systems | How they run in the harness |
|---|---|---|
| Embedded LSM engines | RocksDB (`rust-rocksdb`), Speedb (RocksDB fork), Pebble (small Go driver), Badger (Go), fjall (Rust) | Library calls in-process, same thread counts |
| Embedded B-tree engines | LMDB (`heed`), redb (Rust) | Library calls in-process, same thread counts; one writer, since both allow a single write transaction at a time |
| Log / analytics databases | ClickHouse (MergeTree), Grafana Loki, VictoriaLogs, OpenObserve, Elasticsearch / OpenSearch, Quickwit | Docker on the same host, bulk ingest API, same CPU and memory limits |
| Time-series / observability databases | QuestDB, GreptimeDB | Docker on the same host, ILP / bulk ingest of the same log rows; compared on logs now and on numeric series later |
| Metrics / time-series databases | Prometheus (TSDB), VictoriaMetrics, InfluxDB 3 | Docker on the same host, remote-write ingest; compared once the numeric series type (13.1) exists. Prometheus stores only numeric samples, so it is compared on the metrics workload, not on log lines |

**Fairness rules**

- Same hardware, same disk, same CPU and memory limits, page cache dropped
  before each cold-read run.
- Same durability: every system runs once with WAL + group fsync and once
  with its fastest "no sync" setting; results are reported side by side.
- Each engine uses the key layout its own docs recommend for time-series logs
  (for RocksDB / Pebble: `(ts, source, seq)` big-endian keys, body as value,
  zstd compression, bloom filters, tuned block cache). Tuning is in the repo
  and maintainers of each project are invited to improve it.
- Every number is a median of 5 runs, with p99 / p99.9 for latency, and the
  run configuration is committed with the result.

**Workloads**

| Workload | Metric | What "beating" means |
|---|---|---|
| Ingest 1B records (200-byte lines) | records/s, CPU-seconds, bytes written to disk | Higher throughput **and** lower CPU and write amplification |
| Final storage size | bytes on disk per record | Smaller |
| Time-range scan (1 hour out of 30 days) | time to first row, rows/s | Faster |
| Latest 100 records for one source | p50 / p99 latency | Faster |
| Field filter (`status >= 500 and host = X`) over 1 day | latency, bytes read | Faster (RocksDB / Pebble need a full range scan + decode for this) |
| Text search for one request id over 7 days | latency | Faster |
| Retention: delete the oldest day | time, write amplification, impact on ingest p99 | Faster, no ingest stall |
| Mixed: ingest at 80% of max while queries run | ingest p99.9, query p99 | Lower tail latency |
| Metrics: 1M active series, 10 s scrape interval (vs Prometheus and others) | samples/s ingested, bytes per sample, memory per series, `rate()` / `avg over 5m` query latency | Higher ingest, ≤ Prometheus's ~1.3 bytes/sample, less memory per series |

**Why TalusDB should win, and where it may not.** On log workloads the
general LSM engines pay for features logs do not use: per-key skiplist
inserts, leveled compaction (10–30x write amplification), row-oriented blocks
and tombstone-based deletes. TalusDB avoids all of these by design. RocksDB and
Pebble will still be strong on random point lookups by key and on updates,
which TalusDB does not target; the report will show those cases honestly
rather than leave them out. Against ClickHouse and VictoriaLogs, the expected
edge is lower ingest CPU, zero freshness delay and smaller memory use; their
query engines are mature, so query results there will be the real test.

**When.** The ingest and storage comparisons run as soon as the write path is
end to end (build step 3); query comparisons follow step 6; the full report
is build step 9.


---

## 16. Crates and project layout

```text
talusdb/
  Cargo.toml          (workspace)
  crates/
    talus/            public API: Talus, Options, WriteBatch, Query, Iter
    talus-format/     block and SST encode/decode, bit-packing, filters
    talus-wal/        segmented WAL, group commit
    talus-env/        Env trait: real I/O and simulated I/O with fault injection
    talus-testkit/    counting allocator, reference model for tests
    talus-bench/      benchmark binary and data generators
    talus-server/     (later) HTTP / gRPC ingest and query server on kinetio
  docs/DESIGN.md, docs/ARCHITECTURE.md
```

Planned dependencies (kept small on purpose): `zstd`, `lz4_flex`, `bytesum`, `bytehunt`,
`xorf` (binary fuse filters), `memmap2`, `parking_lot`, `thiserror`; dev:
`criterion`, `proptest`, `tempfile`. No Tokio.

### 16.1 kinetio and looma

Two in-house crates fit TalusDB's goals because both are zero-allocation on
their hot paths, have no dependencies, and were built for low CPU:

| Crate | What it is | Where TalusDB uses it | Where it does not |
|---|---|---|---|
| [looma](https://github.com/gsoultan/looma) | Zero-allocation data-parallel runtime (rayon-like `par_iter`, `join`, `fold`) | **Core dependency.** Parallel query evaluation over blocks and partitions, parallel aggregations, parallel column encoding and compression during flush and compaction, radix-sort passes on large arenas. Thread budgets keep background compaction from starving queries. | `collect`, stable `par_sort` and `scope` allocate; hot paths use `for_each` / `fold` into preallocated buffers instead. |
| [kinetio](https://github.com/gsoultan/kinetio) | Thread-per-core async runtime on io_uring (epoll / kqueue / IOCP fallbacks) | **Optional `uring` feature** in the core: WAL group commit and SST readahead submit batched `write_at` / `read_at` / `sync_data` with registered `FixedBuf`s, one `io_uring_enter` per tick. **Required by `talus-server`**, where each kinetio core owns one TalusDB shard (same shared-nothing model, so a write never crosses cores). | The core API stays synchronous and runtime-free, so TalusDB can be embedded in any program, including Tokio ones. Without the feature it uses plain `pwrite` / `pread` / `fdatasync`. |

This keeps the default build small and portable, and gives the server build
io_uring end to end (network and disk) without writing a second io_uring layer
inside TalusDB.

---

## 17. Build order

0. Test foundations first: the `Env` trait and simulated I/O, no-panic lints,
   allocation-counting allocator, fuzz targets set up in CI.
1. `talus-format`: column encoders, block writer/reader, SST footer, with
   property tests (encode → decode round trip).
2. `talus-wal`: segments, framing, group commit, replay with torn-tail tests.
3. Arena memtable, flush, and single-partition reads: the first end-to-end
   write → read path, plus the zero-allocation test.
4. Manifest, partitions, retention (time, size, classes), recovery; crash tests that kill the process
   at random points and check no acknowledged record is lost.
   Done: manifest with removals and replay points, retention by age and by
   size, `drop_before`, `SIGKILL` crash tests, full-disk handling (11.3). Moved to later steps:
   retention classes and rollups (with field rules, step 6), partial-file
   drops at range edges (with compaction, step 5).
5. Time-window compaction, the cold-tier codec with trained dictionaries, and
   log templates (7.5).
   Done in 5a: background compaction merges small flush files, oldest first,
   into large zstd files; when files pile up faster than they fill a target
   file, it merges only files of similar size, so each row is rewritten a
   bounded number of times. The output and the removal of its inputs are one
   manifest record, so a crash leaves either the inputs or the output live,
   never both or neither. Writes never wait on compaction (a test checks the
   slowest write during a 2 s compaction stays under a quarter of it).
   Done in 5b: log templates with one column per template variable and an
   encoding picked per column (7.5), only for data older than a day; scans
   rebuild only the rows they return. Rows stay in time order inside cold
   blocks: grouping the variable columns by template already puts similar
   values together. Sorting rows by source too waits for real multi-source
   data to measure it on (step 9): the race data's sources are random, and
   each Loghub sample has one source. Trained
   zstd dictionaries, word-level template variables and partial-file drops
   at range edges follow.
5c. Fast aggregations, right after templates: filter by time range, source,
   severity and template; group by any of those plus a time window
   (`histogram 1m`); `count`, and `sum / min / max / avg` over numeric
   template variables (for example the latency in `request took <num> ms`).
   Counts come from block metadata without decoding rows wherever a whole
   block matches; per-block partial results are cached in each file footer at
   compaction, so a 30-day histogram reads footers, not rows. Fixed-capacity
   group tables allocated once per query, blocks evaluated in parallel on
   looma. Raced against ClickHouse, VictoriaLogs and the `GROUP BY` of the
   other databases in 15.1. Group by arbitrary fields comes with step 7.
   Done in 5c: count, histograms and group by source or severity, and
   sum / min / max / avg of a number matched by a message pattern (8.5).
   Whole blocks are counted from the file index; templated blocks are
   matched template by template without rebuilding lines; blocks run in
   parallel on looma with no allocation per query after warm-up. Raced
   against RocksDB and Pebble with ClickHouse- and VictoriaLogs-style
   queries (BENCHMARKS.md): 7 to 600x faster with the pool; on one thread,
   the queries that read rows are 2 to 40x faster. Then block summaries
   (rows per source and severity, per block, in each file) and a race
   against ClickHouse 26.11 and VictoriaLogs 1.121 on the same queries:
   TalusDB is fastest on every query, with threads and on one thread:
   count (26x and up), histograms (1.6x and up), errors by source (3x and
   up) and latency (1.1 to 1.9x over ClickHouse, 1.7x and up over
   VictoriaLogs).
6. Field columns, filters (field, source, token), the query compiler and
   vectorized evaluation, reverse scans, block cache.
   Done in 6: everything in 8.4.1. Typed field columns, block index
   entries with min / max and value filters, token filters of log lines,
   file-level id sets (lookup pages since), filters with pruning per file and block and
   vectorized evaluation, newest-first scans with limits, and file format
   version 3 (version 2 files still open). The block cache is deferred
   (8.4.1). Raced on 10 M rows with four
   fields against ClickHouse, VictoriaLogs and RocksDB (BENCHMARKS.md):
   fastest on trace lookups (2.3 ms; 1.5 to 1.8x), the last 100 errors of
   a host (5 ms; 2x ClickHouse) and a field range filter (7.8 ms; 1.3x
   ClickHouse), with 41% less disk than ClickHouse; substring search over
   all rows is 2.1x slower than ClickHouse (zstd against LZ4, rows
   returned in order against a count) and level with VictoriaLogs.
7. Aggregations (count, count by, histogram, top N) and the text query syntax,
   with step 6 filters inside aggregations (counted in parallel, without
   ordering rows).
   Done in 7: filters inside aggregations, group by any field, measures of
   a field, top N per window, text counted from templates in the cold
   tier (8.5), and the text query syntax (8.3), compiled to the builder's
   filters, queries and aggregations. Raced against ClickHouse 26.12 and
   VictoriaLogs 1.121 (BENCHMARKS.md): counting rows that contain a word
   takes 30 ms in the cold tier (ClickHouse 113 ms, 3.7x) and 112 ms on
   recent data (level); grouping by a field trails ClickHouse by 1.2 to
   3.5x (whole blocks read for one column) and beats VictoriaLogs by 1.6
   to 5.4x.
8. Extensions (section 13): numeric series, entity index and latest-value
   table, standing queries, then SIEM (hash chain, WORM, encryption) and IoT
   (small mode, file adoption for sync).
9. Head-to-head report against RocksDB, Pebble and log databases (15.1), and
   benchmarks at the 1B and 10B record scale; tune block size, arena size,
   compression levels.

---

## 18. Open questions

- **Text query syntax:** built as proposed in 8.3. A LogQL- or SQL-like
  front end could compile to the same `TextQuery` later if users ask.
- **Default partition width:** 1 hour suits 1M–100M records/hour. Very high or
  very low volume may want auto-sizing.
- **Platform:** Linux first (fallocate, io_uring via kinetio). macOS and
  Windows use the portable `pread` / `pwrite` path (or kinetio's kqueue / IOCP
  backends in the server).
