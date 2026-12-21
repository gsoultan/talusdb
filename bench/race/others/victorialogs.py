"""VictoriaLogs side of the aggregation and field races (BENCHMARKS.md,
steps 5c, 6 and 7).

Start VictoriaLogs, load the JSON lines from `talus-race export` (see
BENCHMARKS.md), then run:

    python victorialogs.py <data.bin> [url] [label] [export dir]

Prints one JSON line with the four aggregation queries in LogsQL, plus the
field and group-by-field queries when <export dir> (with its queries.json)
is given; each
reports (n, sum) checksums like ../src/main.rs.
"""

import json
import struct
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

data_path = sys.argv[1]
url = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:9428"
label = sys.argv[3] if len(sys.argv) > 3 else "victorialogs"

# First and last timestamps of the data set (rows are in time order).
data = open(data_path, "rb").read()
lo = struct.unpack_from("<Q", data, 0)[0]
p = 0
while p < len(data):
    hi = struct.unpack_from("<Q", data, p)[0]
    sl, bl = struct.unpack_from("<HI", data, p + 9)
    p += 15 + sl + bl
span = hi - lo
mid = lo + span // 2


def rfc3339(ns):
    s = datetime.fromtimestamp(ns // 10**9, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{s}.{ns % 10**9:09d}Z"


def query(q):
    body = urllib.parse.urlencode({"query": q}).encode()
    with urllib.request.urlopen(url + "/select/logsql/query", body) as r:
        return [json.loads(line) for line in r.read().splitlines() if line.strip()]


QUERIES = {
    "count": (f"_time:[{rfc3339(mid)}, {rfc3339(mid + span // 10)}) | stats count() c", lambda rs: (int(rs[0]["c"]), 0)),
    "hist": ("* | stats by (_time:1s) count() c", lambda rs: (len(rs), sum(int(r["c"]) for r in rs))),
    "errors": (
        "severity:>=5 | stats by (_time:10s, source) count() c",
        lambda rs: (len(rs), sum(int(r["c"]) for r in rs)),
    ),
    "latency": (
        '"GET /api/v1/users HTTP/1.1\\" 200" | extract "HTTP/1.1\\" 200 <bytes> <ms>ms" '
        '| filter ms:~"^[0-9]+$" | stats by (_time:1m) count() c, sum(ms) s',
        lambda rs: (sum(int(r["c"]) for r in rs), sum(int(float(r["s"])) for r in rs)),
    ),
}

if len(sys.argv) > 4:
    P = json.load(open(sys.argv[4] + "/queries.json"))
    SUM = "| stats count() c, sum(latency_ms) s"

    def total(rs):
        return (int(rs[0]["c"]), int(float(rs[0]["s"] or 0))) if rs else (0, 0)

    QUERIES.update(
        {
            "trace": (f'trace_id:="{P["trace_id"]}" {SUM}', total),
            "last_errors": (
                f'status:>=500 host:="{P["host"]}" | sort by (_time desc) limit 100 {SUM}',
                total,
            ),
            # Substring, like TalusDB's text filter; text_token is the
            # whole-word (phrase) filter.
            "text": (f'*{P["text"]}* {SUM}', total),
            "text_token": (f'"{P["text"]}" {SUM}', total),
            "slow": (
                f"_time:[{rfc3339(P['span_lo'])}, {rfc3339(P['span_hi'])}) status:=200 latency_ms:>1900 {SUM}",
                total,
            ),
            # Group by fields (step 7): (groups, checksum).
            "by_host": (
                "* | stats by (host) sum(latency_ms) s",
                lambda rs: (len(rs), sum(int(float(r["s"])) for r in rs)),
            ),
            "top_hosts": (
                "status:>=500 | stats by (host) count() c | sort by (c desc) limit 10",
                lambda rs: (len(rs), sum(int(r["c"]) for r in rs)),
            ),
            "text_by_status": (
                f'*{P["text"]}* | stats by (status) sum(latency_ms) s',
                lambda rs: (len(rs), sum(int(float(r["s"])) for r in rs)),
            ),
            "status_per_min": (
                "* | stats by (_time:1m, status) count() c",
                lambda rs: (len(rs), sum(int(r["c"]) for r in rs)),
            ),
        }
    )

out = {"engine": label}
for name, (q, check) in QUERIES.items():
    best = None
    for _ in range(3):
        t = time.perf_counter()
        rs = query(q)
        dt = time.perf_counter() - t
        best = dt if best is None else min(best, dt)
    n, total = check(rs)
    out[f"{name}_s"] = round(best, 4)
    out[f"{name}_rows"] = n
    out[f"{name}_sum"] = total
print(json.dumps(out))
