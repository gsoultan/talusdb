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
talus-hub serve --dir /var/lib/talus-hub --listen 0.0.0.0:7070 \
  --tls-cert /etc/talus-hub/cert.pem --tls-key /etc/talus-hub/key.pem
```

Without `--tls-cert` and `--tls-key` nothing is encrypted; see
[Encryption](#encryption) for how to make them.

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
   talus-hub enable /var/lib/myapp/logs --hub tls://hub.internal:7070 \
     --ca /etc/myapp/hub-cert.pem --node web-7
   ```

   Leave out `--ca` if the hub's certificate comes from an authority the
   operating system trusts. The file is readable by its owner only, since it holds the token.
   `talus-hub disable DIR` removes it. Both take effect at the next open.
2. The environment variables `TALUS_HUB` (`tls://host:port`),
   `TALUS_HUB_TOKEN` and optionally `TALUS_HUB_CA` and `TALUS_NODE`.

Without a node name, the database generates a random one once and keeps it
in `ship/ID`. From Rust, `talus::sync::enable` writes the same file, and
`Talus::sync_stats()` reports progress (connected, records and bytes
acknowledged, positions, last error).

`SYNC` file keys: `hub`, `token`, `ca` (absolute path), `node`, `max_backlog` (bytes, default
1 GiB over all shards) and `poll_ms` (default 200).

## Encryption

A `tls://` hub address encrypts the connection with TLS 1.3. The node checks
the hub's certificate before it sends its token, and stays disconnected if
the check fails: it never falls back to plain TCP, and there is no setting
to skip the check. Meanwhile its data waits in the log, and
`SyncStats::last_error_message` says what is wrong.

The certificate must name the host that is in the hub address. One from a
public authority (such as Let's Encrypt) or your company's own works. To make
one yourself:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
  -keyout key.pem -out cert.pem -subj "/CN=hub.internal" \
  -addext "subjectAltName=DNS:hub.internal" -addext "basicConstraints=critical,CA:FALSE"
```

Use `IP:10.0.0.5` in place of `DNS:hub.internal` if nodes connect to an
address. Keep `key.pem` on the hub, and copy `cert.pem` to each node for
`--ca`. With `--ca`, a node trusts only the certificates in that file. It
reads the file at every connect; to replace a certificate, first put the old
and the new one together in that file on the nodes, then restart the hub with
the new one.

A `tcp://` address (or one without a scheme) is not encrypted: anyone on the
path can read the token and the data. Use it only inside a tunnel such as
WireGuard.

**Moving from `tcp://` to `tls://`:** restart the hub with a certificate, then
run `talus-hub enable` with the new address on each node and reopen its
database. Nodes keep their data while they cannot connect, up to
`max_backlog`. Give the nodes new tokens at the same time, because the old
ones have crossed the network in plain text.

Programs that never sync can leave the TLS library out by building `talus`
with `default-features = false`. A `tls://` address is then an error at open.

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
| Security | TLS 1.3 with `tls://` addresses; nothing is encrypted with `tcp://`. Tokens are checked in constant time. |

## Not built yet

From DESIGN.md 13.5 and the server architecture, still to come:

- **File sync**: uploading finished, compressed data files for the hub to
  adopt as they are, instead of re-encoding rows from the log. This needs
  the hub to map each file's source and field ids to its own and to drop the
  streamed rows a file replaces.
- The hub pushing routing and local retention settings to nodes.
- A backpressure policy (slow writers instead of dropping the oldest
  backlog).
- Exactly-once across a hub crash (the checkpoint written in the same log
  record as the rows).
