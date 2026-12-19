# TalusDB architecture

This is the architecture overview: the components, how data flows through
them, which threads run what, and how the code is split into crates. The
details and reasons behind each choice are in [DESIGN.md](DESIGN.md); section
numbers below point there.

---

## 1. System context

TalusDB is a library. It can be embedded directly in a program, or run inside
`talus-server` (planned), which exposes it over the network.

```mermaid
flowchart LR
    subgraph Producers
        A1[Applications]
        A2[Log shippers<br/>Vector, Fluent Bit, OTel]
        A3[Security agents]
        A4[IoT gateways]
    end

    subgraph Server["talus-server (kinetio, thread-per-core)"]
        API[HTTP / gRPC<br/>ingest + query API]
        AUTH[Tenants, access control,<br/>query audit]
    end

    subgraph Engine["talus (embedded engine)"]
        CORE[(TalusDB)]
    end

    subgraph Consumers
        C1[Log viewer / dashboards]
        C2[Alerting]
        C3[SIEM rules]
    end

    A1 -- embedded API --> CORE
    A2 --> API
    A3 --> API
    A4 --> API
    API --> AUTH --> CORE
    CORE -- query results --> API --> C1
    CORE -- standing-query matches --> C2
    CORE -- detections --> C3
    DISK[(Local NVMe / SSD)]
    CORE <--> DISK
```

---

## 2. Layers and components

```mermaid
flowchart TB
    subgraph L1["API layer"]
        WB[WriteBatch]
        Q[Query builder +<br/>text query parser]
        ADM[Admin: retention,<br/>drop_range, health, verify]
    end

    subgraph L2["Ingest layer (per shard, one per core)"]
        ROUTE[Shard router<br/>source % N]
        WAL[Segmented WAL<br/>group commit]
        ARENA[Append-only arenas<br/>from a fixed pool]
        RULES[Standing queries<br/>detections, alerts]
        LATEST[Latest-value table]
    end

    subgraph L3["Storage layer"]
        FLUSH[Flusher<br/>radix sort, encode, LZ4]
        COMP[Compactor<br/>time-window merge,<br/>zstd + dictionaries,<br/>log templates]
        RET[Retention<br/>time, size, classes]
        MAN[Manifest<br/>in-memory, RCU snapshots]
    end

    subgraph L4["Query layer"]
        PLAN[Planner<br/>normalize, bind fields,<br/>order terms by cost]
        PRUNE[Pruner<br/>files, blocks, frames]
        EVAL[Vectorized evaluator<br/>128-row bitmaps]
        AGG[Aggregator<br/>count, histogram, top N]
        MERGE[k-way merge by time]
        CACHE[Block cache<br/>slab-allocated]
    end

    subgraph L5["Format layer (talus-format)"]
        ENC[Column encoders<br/>bit-pack, delta-of-delta,<br/>dictionary, RLE, Gorilla]
        BLK[Block + file format<br/>CRC32C, footer, index]
        FIL[Filters<br/>binary fuse, min/max,<br/>token, template dict]
    end

    subgraph L6["Platform layer (talus-env)"]
        ENV[Env trait: files, time, threads]
        REAL[Real: pread/pwrite,<br/>io_uring via kinetio]
        SIM[Simulated: fault injection<br/>for tests]
    end

    WB --> ROUTE --> WAL --> ARENA
    ARENA --> RULES
    ARENA --> LATEST
    ARENA --> FLUSH --> MAN
    FLUSH --> ENC
    COMP --> ENC
    COMP --> MAN
    RET --> MAN
    ADM --> RET
    Q --> PLAN --> PRUNE --> EVAL --> AGG
    EVAL --> MERGE
    PRUNE --> MAN
    PRUNE --> FIL
    EVAL --> CACHE --> BLK
    EVAL -- unflushed rows --> ARENA
    ENC --> BLK
    FIL --> BLK
    BLK --> ENV
    WAL --> ENV
    MAN --> ENV
    ENV --> REAL
    ENV --> SIM
```

| Component | Responsibility | Design |
|---|---|---|
| Shard router | Splits a batch by source into per-core shards, no locks | 4 |
| WAL | Durability before data is flushed; one fsync per group of writes | 5.2 |
| Arenas | In-memory append-only buffers; searchable immediately | 5.3, 12.2 |
| Flusher | Turns a full arena into a sorted, compressed file | 5.4 |
| Compactor | Merges small files per time window, applies cold compression and templates | 6.2, 7.3, 7.5 |
| Retention | Deletes whole files by time, size and class | 6.4 |
| Manifest | List of files with time ranges and summaries; readers get lock-free snapshots | 14 |
| Planner / pruner / evaluator | Turns a query into skipped files, skipped blocks, then bitmaps over encoded columns | 8 |
| Block cache | Decompressed blocks, no allocation on hit | 9 |
| talus-format | All on-disk encodings, checksums, filters | 7 |
| Env | Every file, clock and thread call goes through it, so tests can simulate faults | 11.6 |

---

## 3. Write path

```mermaid
sequenceDiagram
    autonumber
    participant App as Writer thread
    participant Sh as Shard (core k)
    participant W as WAL
    participant A as Active arena
    participant F as Flusher thread
    participant M as Manifest
    participant D as Disk

    App->>Sh: write(batch)
    Sh->>W: append batch bytes (one memcpy)
    Note over W: group commit: one leader<br/>writes + fdatasync for all waiting writers
    W->>D: write + fdatasync
    Sh->>A: append rows to columns
    Sh->>Sh: run standing queries on the batch
    Sh-->>App: Ok (rows already searchable)

    Note over A: arena full
    Sh->>A: swap to a fresh arena from the pool (pointer swap)
    A->>F: hand off full arena
    F->>F: radix sort if out of order<br/>encode columns, LZ4
    F->>D: write file, fdatasync
    F->>M: append AddFile edit
    F->>W: mark WAL segment reusable
    F->>A: return arena to the pool
```

Steady state: no heap allocation, one syscall per group commit, and the writer
never waits for the flush (section 11.4 covers what happens when it falls
behind).

---

## 4. Read path

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant P as Planner
    participant M as Manifest snapshot
    participant B as Blocks (cache / disk)
    participant E as Evaluator (looma threads)
    participant R as Arenas (unflushed rows)

    C->>P: scan(query)
    P->>P: normalize filter, bind field ids,<br/>resolve time zone + calendar ranges
    P->>M: load snapshot (one atomic load)
    M-->>P: files overlapping the time range<br/>(binary search + interval tree)
    P->>P: drop files by field / id / token filters
    loop each remaining file, in parallel
        P->>B: block index → binary search time range
        B-->>E: candidate blocks (min/max, filters pass)
        E->>E: template dictionary + cheap terms first<br/>128-row bitmaps over encoded columns
        E->>E: decode only projected columns of matching rows
    end
    P->>R: same evaluation on unflushed rows
    E-->>C: rows merged by time (lending iterator, no copies)
    Note over C,E: newest_first().limit(n) stops<br/>as soon as n rows are found
```

---

## 5. Threads and cores

```mermaid
flowchart LR
    subgraph Core0["Core 0"]
        S0[Shard 0 writer +<br/>WAL group commit]
    end
    subgraph Core1["Core 1"]
        S1[Shard 1 writer +<br/>WAL group commit]
    end
    subgraph CoreN["Core N-1"]
        SN[Shard N-1 writer +<br/>WAL group commit]
    end
    subgraph Bg["Background (own thread budget, low I/O priority)"]
        FL[Flushers]
        CO[Compactors]
        RT[Retention + scrubber]
    end
    subgraph Qp["Query pool (looma)"]
        QT[Query threads<br/>budget per query]
    end
    S0 --> FL
    S1 --> FL
    SN --> FL
    FL --> CO
```

- **Shared-nothing writes:** each shard is owned by one core. In `talus-server`,
  the kinetio core that accepts a connection writes to its own shard, so a log
  line never crosses cores.
- **Background work never blocks writes:** flush always wins over compaction;
  compaction is rate-limited at low I/O priority (section 12.3).
- **Queries share a looma pool** with per-query thread budgets, so one large
  query can't take every core.
- **No global lock anywhere** on the write or read path (section 11.5).

---

## 6. On-disk layout

```text
/var/lib/talus/
├── CURRENT                 → name of the live manifest
├── MANIFEST-000042         append-only edit log + periodic snapshot
├── wal/
│   ├── shard-0/000017.wal  64 MiB, preallocated and reused
│   └── shard-1/000009.wal
├── data/                   one flat folder, size-based files (~1 GiB)
│   ├── 000120.tsst
│   ├── 000121.tsst
│   └── ...
└── RESERVE                 preallocated space for disk-full recovery
```

One data file:

```text
┌──────────────────────────────────────────────────────────┐
│ Block 0 … Block n   columns: ts, source, severity, seq,   │
│                     template_id + variables, fields, body │
├──────────────────────────────────────────────────────────┤
│ Filters             source set, binary fuse (ids, tokens) │
│ Block index         min/max ts, frame heads, row count,   │
│                     severity mask, minute counts          │
│ Dictionaries        zstd dict, template dict refs         │
│ Footer              offsets, min/max ts, class, BLAKE3,   │
│                     CRC32C, format version                │
└──────────────────────────────────────────────────────────┘
```

---

## 7. Crates

```mermaid
flowchart TB
    SERVER[talus-server<br/>planned]
    TALUS[talus<br/>public API, shards, manifest,<br/>compaction, query engine]
    WAL[talus-wal<br/>segments, group commit]
    FORMAT[talus-format<br/>encoders, blocks, filters]
    ENV[talus-env<br/>Env trait, real + simulated I/O]
    TEST[talus-testkit<br/>counting allocator,<br/>reference model]
    BENCH[talus-bench]

    SERVER --> TALUS
    TALUS --> WAL
    TALUS --> FORMAT
    TALUS --> ENV
    WAL --> ENV
    WAL --> FORMAT
    BENCH --> TALUS
    TEST -.dev.-> TALUS
    TEST -.dev.-> FORMAT

    LOOMA([looma]):::ext --> TALUS
    KIN([kinetio]):::ext -.optional uring.-> ENV
    KIN --> SERVER
    classDef ext fill:#eef,stroke:#88a
```

`talus-format` has no I/O at all: it encodes into and decodes from byte
slices. That keeps it easy to fuzz and lets the same code run on servers, edge
devices and in the simulator.
