"""ClickHouse side of the aggregation and field races (BENCHMARKS.md, steps
5c, 6 and 7).

Runs the ClickHouse engine in process with chdb (`pip install chdb`), on a
MergeTree table ordered by time with ClickHouse's default LZ4 compression.

    python clickhouse.py <export dir> <db dir> [max_threads]

<export dir> comes from `talus-race export <data.bin> <dir> 4`. Prints one
JSON line with ingest time, disk use, the four aggregation queries, the
field queries and the group-by-field queries; each query reports (n, sum) checksums like
../src/main.rs. The field columns get the skip indexes the OpenTelemetry
ClickHouse exporter uses: a bloom filter on trace_id and a token bloom
filter on the body.
"""

import json
import os
import shutil
import sys
import time

from chdb import session

export, dbdir = sys.argv[1], sys.argv[2]
threads = int(sys.argv[3]) if len(sys.argv) > 3 else 0
shutil.rmtree(dbdir, ignore_errors=True)
s = session.Session(dbdir)
settings = f" SETTINGS max_threads={threads}" if threads else ""


def q(sql):
    return s.query(sql, "TabSeparated").bytes().decode()


q("CREATE DATABASE IF NOT EXISTS race")
q(
    "CREATE TABLE race.logs (ts UInt64, severity UInt8, source LowCardinality(String), body String, "
    "status UInt16, host LowCardinality(String), latency_ms UInt32, trace_id String, "
    "INDEX idx_trace trace_id TYPE bloom_filter(0.001) GRANULARITY 1, "
    "INDEX idx_body body TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 1) "
    "ENGINE = MergeTree ORDER BY ts"
)
t0 = time.perf_counter()
q(
    f"INSERT INTO race.logs SELECT * FROM file('{os.path.abspath(export)}/data.rowbinary', RowBinary, "
    "'ts UInt64, severity UInt8, source String, body String, status UInt16, host String, "
    "latency_ms UInt32, trace_id String')"
)
ingest = time.perf_counter() - t0
t1 = time.perf_counter()
q("OPTIMIZE TABLE race.logs FINAL")
optimize = time.perf_counter() - t1
rows, data_bytes = map(int, q("SELECT sum(rows), sum(bytes_on_disk) FROM system.parts WHERE active AND table = 'logs'").split())

lo, hi = map(int, q("SELECT min(ts), max(ts) FROM race.logs").split())
span = hi - lo
mid = lo + span // 2
SEC = 1_000_000_000

QUERIES = {
    "count": f"SELECT count(), 0 FROM race.logs WHERE ts >= {mid} AND ts < {mid + span // 10}",
    "hist": f"SELECT count(), sum(c) FROM (SELECT intDiv(ts, {SEC}) AS w, count() AS c FROM race.logs GROUP BY w)",
    "errors": f"SELECT count(), sum(c) FROM (SELECT intDiv(ts, {10 * SEC}) AS w, source, count() AS c "
    "FROM race.logs WHERE severity >= 5 GROUP BY w, source)",
    "latency": "SELECT sum(c), sum(s) FROM (SELECT intDiv(ts, {w}) AS w, count() AS c, "
    "sum(toUInt64(extract(body, ' ([0-9]+)ms$'))) AS s FROM race.logs "
    "WHERE startsWith(body, '10.0.') AND position(body, '\"GET /api/v1/users HTTP/1.1\" 200 ') > 0 "
    "AND match(body, ' [0-9]+ [0-9]+ms$') GROUP BY w)".format(w=60 * SEC),
}
P = json.load(open(os.path.join(export, "queries.json")))
FIELD = "SELECT count(), sum(latency_ms) FROM "
QUERIES.update(
    {
        "trace": f"{FIELD}race.logs WHERE trace_id = '{P['trace_id']}'",
        "last_errors": f"{FIELD}(SELECT latency_ms FROM race.logs WHERE status >= 500 AND host = '{P['host']}' "
        "ORDER BY ts DESC LIMIT 100)",
        # Substring, like TalusDB's text filter; text_token is the
        # whole-word form the token index serves.
        "text": f"{FIELD}race.logs WHERE position(body, '{P['text']}') > 0",
        "text_token": f"{FIELD}race.logs WHERE hasToken(body, '{P['text']}')",
        "slow": f"{FIELD}race.logs WHERE ts >= {P['span_lo']} AND ts < {P['span_hi']} "
        "AND status = 200 AND latency_ms > 1900",
        # Group by fields (step 7): (groups, checksum).
        "by_host": "SELECT count(), sum(s) FROM (SELECT host, sum(latency_ms) AS s FROM race.logs GROUP BY host)",
        "top_hosts": "SELECT count(), sum(c) FROM (SELECT host, count() AS c FROM race.logs WHERE status >= 500 "
        "GROUP BY host ORDER BY c DESC LIMIT 10)",
        "text_by_status": "SELECT count(), sum(s) FROM (SELECT status, sum(latency_ms) AS s FROM race.logs "
        f"WHERE position(body, '{P['text']}') > 0 GROUP BY status)",
        "status_per_min": f"SELECT count(), sum(c) FROM (SELECT intDiv(ts, {60 * SEC}) AS w, status, count() AS c "
        "FROM race.logs GROUP BY w, status)",
    }
)

out = {
    "engine": "clickhouse" if not threads else f"clickhouse-{threads}t",
    "version": q("SELECT version()").strip(),
    "rows": rows,
    "ingest_s": round(ingest, 3),
    "ingest_rows_per_s": round(rows / ingest),
    "optimize_s": round(optimize, 3),
    "data_bytes": data_bytes,
    "bytes_per_row": round(data_bytes / rows, 2),
}
for name, sql in QUERIES.items():
    best = None
    for _ in range(3):
        t = time.perf_counter()
        res = q(sql + settings)
        dt = time.perf_counter() - t
        best = dt if best is None else min(best, dt)
    n, total = (int(x or 0) for x in res.split())
    out[f"{name}_s"] = round(best, 4)
    out[f"{name}_rows"] = n
    out[f"{name}_sum"] = total
print(json.dumps(out))
