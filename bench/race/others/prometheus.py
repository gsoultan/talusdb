"""Prometheus side of the metrics race (BENCHMARKS.md, "Metrics against
Prometheus").

    talus-race metrics <out dir> <threads>     # writes metrics.om, params.json
    python prometheus.py <out dir> <prometheus dir> [label]

<prometheus dir> holds the `prometheus` and `promtool` binaries. The script
backfills metrics.om with `promtool tsdb create-blocks-from openmetrics`,
starts Prometheus on that data (retention off, no scraping), waits for it
to compact, runs the same five queries as ../src/metrics.rs in PromQL over
HTTP (best of three, after one warm-up), and prints one JSON line with
(n, sum) checksums.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

out, bindir = sys.argv[1], sys.argv[2]
label = sys.argv[3] if len(sys.argv) > 3 else "prometheus"
p = json.load(open(os.path.join(out, "params.json")))
start, end, host = p["start_s"], p["end_s"], p["host"]
data = os.path.join(out, "prom")
port = 9090
url = f"http://127.0.0.1:{port}"


def du(path):
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(path) for f in fs)


def cpu():
    t = os.times()
    return t.children_user + t.children_system


shutil.rmtree(data, ignore_errors=True)
os.makedirs(data)
c0, t0 = cpu(), time.time()
subprocess.run(
    [os.path.join(bindir, "promtool"), "tsdb", "create-blocks-from", "openmetrics", "-q",
     os.path.join(out, "metrics.om"), data],
    check=True,
)
ingest_s, ingest_cpu = time.time() - t0, cpu() - c0
backfill_bytes = du(data)

cfg = os.path.join(out, "prometheus.yml")
open(cfg, "w").write("global:\n  scrape_interval: 1h\nscrape_configs: []\n")
srv = subprocess.Popen(
    [os.path.join(bindir, "prometheus"), f"--config.file={cfg}", f"--storage.tsdb.path={data}",
     "--storage.tsdb.retention.time=100y", f"--web.listen-address=127.0.0.1:{port}"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)


def get(path, **q):
    with urllib.request.urlopen(f"{url}{path}?{urllib.parse.urlencode(q)}", timeout=600) as r:
        return json.load(r)


try:
    for _ in range(600):
        try:
            urllib.request.urlopen(f"{url}/-/ready", timeout=2)
            break
        except Exception:
            time.sleep(0.5)
    # Let Prometheus compact the two-hour blocks the backfill wrote.
    blocks = lambda: [d for d in os.listdir(data) if len(d) == 26]
    last, stable = None, 0
    for _ in range(300):
        n = len(blocks())
        stable = stable + 1 if n == last else 0
        last = n
        if stable >= 20:
            break
        time.sleep(1)
    disk = du(data)

    def instant(expr):
        return get("/api/v1/query", query=expr, time=end)["data"]["result"]

    def rng(expr, step):
        return get("/api/v1/query_range", query=expr, start=start + step, end=end, step=step)["data"]["result"]

    def points(res):
        vals = [float(v) for s in res for _, v in s["values"]]
        return len(vals), int(sum(vals))

    def vector(res):
        vals = [float(s["value"][1]) for s in res]
        return len(vals), int(sum(vals))

    queries = [
        ("last", lambda: vector(instant(f'cpu{{host="{host}"}}'))),
        ("series_per_min", lambda: points(rng(f'sum_over_time(cpu{{host="{host}"}}[1m])', 60))),
        ("sum_by_host", lambda: vector(instant("sum by (host) (sum_over_time(requests[1d]))"))),
        ("max_per_5min", lambda: points(rng("max(max_over_time(cpu[5m]))", 300))),
        ("total_per_min", lambda: points(rng("sum(sum_over_time(requests[1m]))", 60))),
    ]
    rows = 5 * 200 * 8640
    s = (f'{{"engine":"{label}","rows":{rows},"ingest_s":{ingest_s:.3f},"ingest_cpu_s":{ingest_cpu:.2f},'
         f'"backfill_bytes":{backfill_bytes},"data_bytes":{disk},"bytes_per_row":{disk / rows:.2f},"blocks":{len(blocks())}')
    for name, f in queries:
        f()
        best, res = float("inf"), None
        for _ in range(3):
            t = time.perf_counter()
            res = f()
            best = min(best, time.perf_counter() - t)
        s += f',"{name}_s":{best:.4f},"{name}_rows":{res[0]},"{name}_sum":{res[1]}'
    print(s + "}")
finally:
    srv.terminate()
    srv.wait()
