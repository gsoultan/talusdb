"""ClickHouse side of the aggregation race (BENCHMARKS.md, step 5c).

Runs the ClickHouse engine in process with chdb (`pip install chdb`), on a
MergeTree table ordered by time with ClickHouse's default LZ4 compression.

    python clickhouse.py <export dir> <db dir> [max_threads]

<export dir> comes from `talus-race export <data.bin> <dir> 4`. Prints one
JSON line with ingest time, disk use and the four aggregation queries; each
query reports (n, sum) checksums like ../src/main.rs.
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
    "CREATE TABLE race.logs (ts UInt64, severity UInt8, source LowCardinality(String), body String) "
    "ENGINE = MergeTree ORDER BY ts"
)
t0 = time.perf_counter()
q(
    f"INSERT INTO race.logs SELECT * FROM file('{os.path.abspath(export)}/data.rowbinary', RowBinary, "
    "'ts UInt64, severity UInt8, source String, body String')"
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
