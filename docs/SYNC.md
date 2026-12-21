# Hub sync

A TalusDB database can stream everything written to it to a **hub**: a
TalusDB database on another machine that collects many nodes. Typical
setups are edge devices or application servers (nodes) that each keep a
local database, and one central hub that the whole fleet can be searched
on. The design is in [DESIGN.md 13.5](DESIGN.md#135-optional-streaming-to-a-talusdb-server);
this page is how to use it and what it guarantees.

## Running a hub

```sh
export TALUS_HUB_TOKENS=token-for-fleet-a,token-for-fleet-b
talus-hub serve --dir /var/lib/talus-hub --listen 0.0.0.0:7070
```

The hub is an ordinary TalusDB database in `--dir`, so everything the
engine does (fields, filters, aggregations, retention, compaction) works on
it. Each row gets a `node` field with the id of the node it came from;
`--no-node-field` turns that off. Embed a hub in your own program with
`talus_hub::Hub` (see its crate docs).

## Switching a node on

No application code changes. The engine checks for a hub when it opens the
database, in this order:

1. A `SYNC` file in the database folder:

   ```sh
   export TALUS_HUB_TOKEN=token-for-fleet-a
   talus-hub enable /var/lib/myapp/logs --hub tcp://hub.internal:7070 --node web-7
   ```

   The file is readable by its owner only, since it holds the token.
   `talus-hub disable DIR` removes it. Both take effect at the next open.
2. The environment variables `TALUS_HUB` (`tcp://host:port`),
   `TALUS_HUB_TOKEN` and optionally `TALUS_NODE`.

Without a node name, the database generates a random one once and keeps it
in `ship/ID`. From Rust, `talus::sync::enable` writes the same file, and
`Talus::sync_stats()` reports progress (connected, records and bytes
acknowledged, positions, last error).

`SYNC` file keys: `hub`, `token`, `node`, `max_backlog` (bytes, default
1 GiB over all shards) and `poll_ms` (default 200).

## How it works

- One background thread per node database follows each shard's
  write-ahead log as it is written and sends the records, unchanged and
  LZ4-compressed, to the hub. It adds no work to the write path: it reads
  the log files with its own handles, usually from the page cache.
- The hub writes the rows into its own database, syncs them, then stores a
  checkpoint per node and shard: the log position before which it has every
  record. It acknowledges that position.
- The node keeps a log segment until it is both flushed to a data file and
  acknowledged by the hub. After a lost connection or a restart of either
  side, the node asks the hub for its checkpoints and resends from there.
  The hub skips records before its checkpoint, so nothing is stored twice.
- Delay from write to searchable at the hub is the poll interval plus one
  round trip, typically well under a second.

## Offline nodes and the backlog cap

While the hub is unreachable the node keeps writing normally and retries
with backoff (100 ms up to 30 s). Unacknowledged log segments stay on disk
up to `max_backlog` bytes. Past that the oldest are released, writes never
stop, and the loss is visible on both sides: `SyncStats::lost_segments` on
the node and `NodeState::lost` at the hub.

A database that already had data before sync was switched on sends what is
still in its log; data already moved to data files and released from the
log is not sent (the hub counts that as a gap).

## Guarantees and limits

| | |
|---|---|
| Ordering | Per shard, records arrive in log order. |
| Duplicates | None after a lost acknowledgment or a node restart. One gap: if the hub crashes after syncing a message's rows but before syncing its checkpoint, that message is resent and stored twice. |
| Loss | None while the backlog fits `max_backlog`. Records that were written but not yet synced on the node when it lost power can reach the hub even though the node itself loses them. |
| Recreated node database | Detected by a random incarnation number; the hub starts that node over. |
| Security | Plain TCP. The token is checked in constant time but travels unencrypted: use a private network or a tunnel (WireGuard, SSH, stunnel) until TLS lands. |

## Not built yet

From DESIGN.md 13.5 and the server architecture, still to come:

- TLS for the transport, and running the hub inside `talusdb-server`
  (kinetio, shared auth and tenants).
- **File sync**: uploading finished, compressed data files for the hub to
  adopt as they are, instead of re-encoding rows from the log. This needs
  the hub to map each file's source and field ids to its own and to drop the
  streamed rows a file replaces.
- The hub pushing routing and local retention settings to nodes.
- A backpressure policy (slow writers instead of dropping the oldest
  backlog).
- Exactly-once across a hub crash (the checkpoint written in the same log
  record as the rows).
