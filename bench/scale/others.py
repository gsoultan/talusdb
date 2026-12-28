"""ClickHouse and VictoriaLogs side of the scale test (docs/BENCHMARKS.md,
"Scale"): loads the same rows step by step and runs the same queries, from a
cold page cache and hot, checking every answer.

    python others.py clickhouse   <dir> <expect dir> <rows,...>    # pip install chdb
    python others.py victorialogs <dir> <expect dir> <rows,...>    # VLOGS=<path of the binary>

Row counts such as 10M,100M. Needs target/release/talus-scale, and root to
drop the page cache. Prints JSON lines like talus-scale.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "target/release/talus-scale")
SEC = 10**9
MIN = 60 * SEC


def num(s):
    return int(s[:-1]) * {"M": 10**6, "B": 10**9}[s[-1]] if s[-1] in "MB" else int(s)


def load_expect(path):
    P, want = {}, {}
    for line in open(path):
        f = line.rstrip("\n").split("\t")
        if f[0] == "param":
            P[f[1]] = f[2:]
        else:
            want[f[1], int(f[2])] = (int(f[3]), int(f[4]))
    return P, want


def drop_cache():
    subprocess.run(["sync"])
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("1")


def rss_mb(pid, key="VmRSS"):
    for line in open(f"/proc/{pid}/status"):
        if line.startswith(key):
            return int(line.split()[1]) >> 10


def dir_bytes(d):
    return sum(os.lstat(os.path.join(r, f)).st_blocks * 512 for r, _, fs in os.walk(d) for f in fs)


def measure(engine, rows, queries, run, pid, want, extra):
    out = {"engine": engine, "step": "query", "rows": rows, **extra}
    only = os.environ.get("SCALE_QUERIES")
    for (name, v), q in queries.items():
        if only and name not in only.split(","):
            continue
        times = []
        for k in range(4):
            if k == 0:
                drop_cache()
            t = time.perf_counter()
            got = run(name, q)
            times.append((time.perf_counter() - t) * 1e3)
            assert got == want[name, v], f"{name} {v}: got {got}, want {want[name, v]}"
        out.setdefault(name, []).append((times[0], min(times[1:])))
    for name, ts in out.items():
        if isinstance(ts, list):
            mid = len(ts) // 2
            out[name] = [round(sorted(t[i] for t in ts)[mid], 3) for i in (0, 1)]
            print(f"  {name}: cold {out[name][0]} ms, hot {out[name][1]} ms", file=sys.stderr)
    out["peak_rss_mb"] = rss_mb(pid, "VmHWM")
    print(json.dumps(out), flush=True)


def clickhouse(d, expect, steps):
    from chdb import session

    shutil.rmtree(d, ignore_errors=True)
    s = session.Session(d)
    chunks = d + "-chunks"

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
    done = 0
    for rows in steps:
        P, want = load_expect(f"{expect}/{rows}.tsv")
        ingest, cpu0, start, piece = 0.0, os.times(), done, 20_000_000
        while done < rows:
            # Making the input files is not counted.
            to = min(rows, done + piece)
            subprocess.run([TOOL, "rowbinary", chunks, str(done), str(to), "4"], check=True)
            t = time.perf_counter()
            q(
                f"INSERT INTO race.logs SELECT * FROM file('{chunks}/part-*.rowbinary', RowBinary, "
                "'ts UInt64, severity UInt8, source String, body String, status UInt16, host String, "
                "latency_ms UInt32, trace_id String') SETTINGS max_insert_threads=4, max_threads=4"
            )
            ingest += time.perf_counter() - t
            done = to
        shutil.rmtree(chunks)
        # Merges run on in the background; the default limit for one part
        # is 150 GB, so a merge into one part is what it works towards.
        t = time.perf_counter()
        q("OPTIMIZE TABLE race.logs FINAL")
        settled = ingest + time.perf_counter() - t
        n, size, parts = map(
            int,
            q("SELECT sum(rows), sum(bytes_on_disk), count() FROM system.parts WHERE active AND table = 'logs'").split(),
        )
        assert n == rows
        cpu = sum(os.times()[:2]) - sum(cpu0[:2])
        print(
            json.dumps(
                {
                    "engine": "clickhouse", "step": "load", "rows": rows, "loaded": rows - start,
                    "ingest_s": round(ingest, 2), "ingest_rows_per_s": round((rows - start) / ingest),
                    "settled_s": round(settled, 2), "settled_rows_per_s": round((rows - start) / settled),
                    "cpu_s": round(cpu, 1), "files": parts, "data_bytes": size, "bytes_per_row": round(size / rows, 2),
                    "peak_rss_mb": rss_mb("self", "VmHWM"),
                }
            ),
            flush=True,
        )
        lo, hi = P["span"]
        wlo, whi = P["window"]
        F = "SELECT count(), sum(latency_ms) FROM race.logs WHERE "
        T = "SELECT count(), sum(latency_ms) FROM (SELECT latency_ms FROM race.logs WHERE "
        Q = {("trace", v): f"{F}trace_id = '{t}'" for v, t in enumerate(P["traces"])}
        Q["trace_missing", 0] = f"{F}trace_id = '00000000deadbeef'"
        # hasToken uses the token index; position() then checks the phrase.
        for v, t in enumerate(P["needles"]):
            Q["needle", v] = f"{F}hasToken(body, '{t.split('=')[1]}') AND position(body, '{t}') > 0"
        Q["last_errors", 0] = f"{T}status >= 500 AND host = 'host-007' ORDER BY ts DESC LIMIT 100)"
        Q["slow_window", 0] = f"{F}ts >= {wlo} AND ts < {whi} AND status = 200 AND latency_ms > 1900"
        Q["by_host_window", 0] = (
            f"SELECT count(), sum(s) FROM (SELECT host, sum(latency_ms) AS s FROM race.logs "
            f"WHERE ts >= {wlo} AND ts < {whi} GROUP BY host)"
        )
        Q["count", 0] = f"SELECT count(), 0 FROM race.logs WHERE ts >= {lo} AND ts < {hi}"
        Q["hist", 0] = (
            f"SELECT count(), sum(c) FROM (SELECT intDiv(ts, {SEC}) AS w, count() AS c FROM race.logs GROUP BY w)"
        )
        Q["errors", 0] = (
            f"SELECT count(), sum(c) FROM (SELECT intDiv(ts, {MIN}) AS w, source, count() AS c "
            "FROM race.logs WHERE severity >= 5 GROUP BY w, source)"
        )
        Q["status_per_min", 0] = (
            f"SELECT count(), sum(c) FROM (SELECT intDiv(ts, {MIN}) AS w, status, count() AS c "
            "FROM race.logs GROUP BY w, status)"
        )
        Q["by_host", 0] = "SELECT count(), sum(s) FROM (SELECT host, sum(latency_ms) AS s FROM race.logs GROUP BY host)"
        Q["top_hosts", 0] = (
            "SELECT count(), sum(c) FROM (SELECT host, count() AS c FROM race.logs WHERE status >= 500 "
            "GROUP BY host ORDER BY c DESC LIMIT 10)"
        )
        Q["text", 0] = f"{F}position(body, 'timeout') > 0"
        Q["text_by_status", 0] = (
            "SELECT count(), sum(s) FROM (SELECT status, sum(latency_ms) AS s FROM race.logs "
            "WHERE position(body, 'timeout') > 0 GROUP BY status)"
        )
        Q["latency", 0] = (
            f"SELECT sum(c), sum(s) FROM (SELECT intDiv(ts, {MIN}) AS w, count() AS c, "
            "sum(toUInt64(extract(body, ' ([0-9]+)ms$'))) AS s FROM race.logs "
            "WHERE startsWith(body, '10.0.') AND position(body, '\"GET /api/v1/users HTTP/1.1\" 200 ') > 0 GROUP BY w)"
        )

        def run(name, sql):
            r = q(sql + " SETTINGS use_query_condition_cache=0, use_query_cache=0").split()
            return tuple(int(x) if x != "\\N" else 0 for x in r) if r else (0, 0)

        measure("clickhouse", rows, Q, run, "self", want, {})


def rfc3339(ns):
    s = datetime.fromtimestamp(ns // SEC, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{s}.{ns % SEC:09d}Z"


def victorialogs(d, expect, steps):
    addr = "127.0.0.1:9428"
    shutil.rmtree(d, ignore_errors=True)
    srv = subprocess.Popen(
        [os.environ["VLOGS"], f"-storageDataPath={d}", "-retentionPeriod=100y", f"-httpListenAddr={addr}",
         "-search.maxQueryDuration=30m"],
        stderr=subprocess.DEVNULL,
    )

    def http(path, data=None):
        with urllib.request.urlopen(f"http://{addr}{path}", data) as r:
            return r.read()

    try:
        for _ in range(100):
            try:
                http("/health")
                break
            except OSError:
                time.sleep(0.1)
        done = 0
        for rows in steps:
            P, want = load_expect(f"{expect}/{rows}.tsv")
            cpu0 = sum(map(int, open(f"/proc/{srv.pid}/stat").read().rsplit(")", 1)[1].split()[11:13]))
            t = time.perf_counter()
            subprocess.run([TOOL, "victorialogs", addr, str(done), str(rows)], check=True)
            http("/internal/force_flush", b"")
            ingest = time.perf_counter() - t
            # Wait until merging in the background goes quiet.
            last, quiet = None, time.perf_counter()
            while time.perf_counter() - quiet < 5:
                time.sleep(0.5)
                now = sum(map(int, open(f"/proc/{srv.pid}/stat").read().rsplit(")", 1)[1].split()[11:13]))
                if last is None or now - last > 10:
                    quiet = time.perf_counter()
                last = now
            size = dir_bytes(d)
            print(
                json.dumps(
                    {
                        "engine": "victorialogs", "step": "load", "rows": rows, "loaded": rows - done,
                        "ingest_s": round(ingest, 2), "ingest_rows_per_s": round((rows - done) / ingest),
                        "settled_s": round(quiet - t, 2), "cpu_s": (last - cpu0) / 100, "data_bytes": size,
                        "bytes_per_row": round(size / rows, 2), "peak_rss_mb": rss_mb(srv.pid, "VmHWM"),
                    }
                ),
                flush=True,
            )
            done = rows
            lo, hi = map(int, P["span"])
            wlo, whi = map(int, P["window"])
            S = "| stats count() c, sum(latency_ms) s"

            def i(x):
                return int(float(x or 0)) if x != "NaN" else 0

            def tot(rs):
                return (i(rs[0]["c"]), i(rs[0]["s"])) if rs else (0, 0)

            check = {
                "count": lambda rs: (i(rs[0]["c"]), 0),
                **{n: tot for n in ("trace", "trace_missing", "needle", "last_errors", "slow_window", "text")},
                **{n: lambda rs: (len(rs), sum(i(r["c"]) for r in rs)) for n in ("hist", "errors", "status_per_min", "top_hosts")},
                **{n: lambda rs: (len(rs), sum(i(r["s"]) for r in rs)) for n in ("by_host", "by_host_window", "text_by_status")},
                "latency": lambda rs: (sum(i(r["c"]) for r in rs), sum(i(r["s"]) for r in rs)),
            }
            W = f"_time:[{rfc3339(wlo)}, {rfc3339(whi)})"
            Q = {("trace", v): f'trace_id:="{t}" {S}' for v, t in enumerate(P["traces"])}
            Q["trace_missing", 0] = f'trace_id:="00000000deadbeef" {S}'
            for v, t in enumerate(P["needles"]):
                Q["needle", v] = f'"{t}" {S}'
            Q["last_errors", 0] = f'status:>=500 host:="host-007" | sort by (_time desc) limit 100 {S}'
            Q["slow_window", 0] = f"{W} status:=200 latency_ms:>1900 {S}"
            Q["by_host_window", 0] = f"{W} | stats by (host) sum(latency_ms) s"
            Q["count", 0] = f"_time:[{rfc3339(lo)}, {rfc3339(hi)}) | stats count() c"
            Q["hist", 0] = "* | stats by (_time:1s) count() c"
            Q["errors", 0] = "severity:>=5 | stats by (_time:1m, source) count() c"
            Q["status_per_min", 0] = "* | stats by (_time:1m, status) count() c"
            Q["by_host", 0] = "* | stats by (host) sum(latency_ms) s"
            Q["top_hosts", 0] = "status:>=500 | stats by (host) count() c | sort by (c desc) limit 10"
            Q["text", 0] = f"*timeout* {S}"
            Q["text_by_status", 0] = "*timeout* | stats by (status) sum(latency_ms) s"
            Q["latency", 0] = (
                '"GET /api/v1/users HTTP/1.1\\" 200" | extract "HTTP/1.1\\" 200 <bytes> <ms>ms" '
                '| filter ms:~"^[0-9]+$" | stats by (_time:1m) count() c, sum(ms) s'
            )

            def run(name, logsql):
                r = http("/select/logsql/query", urllib.parse.urlencode({"query": logsql}).encode())
                return check[name]([json.loads(l) for l in r.splitlines() if l.strip()])

            measure("victorialogs", rows, Q, run, srv.pid, want, {})
    finally:
        srv.terminate()
        srv.wait()


if __name__ == "__main__":
    engine, d, expect, steps = sys.argv[1:]
    {"clickhouse": clickhouse, "victorialogs": victorialogs}[engine](
        os.path.abspath(d), expect, [num(x) for x in steps.split(",")]
    )
