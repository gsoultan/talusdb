//! Scale test: the same generated rows at growing sizes, up to as many as
//! the machine holds. See docs/BENCHMARKS.md, "Scale", and `others.py`.
//!
//! ```text
//! talus-scale expect <rows> <out.tsv>               true answers
//! talus-scale talus <dir> <expect dir> <rows,...>   load and query TalusDB
//! talus-scale query <dir> <expect.tsv> <rows>       query an existing database
//! talus-scale rowbinary <dir> <from> <to> <parts>   rows for ClickHouse
//! talus-scale victorialogs <host:port> <from> <to>  load VictoriaLogs
//! ```
//!
//! Environment: `SCALE_THREADS` (writers, default 4), `SCALE_COLD=1` (every
//! file in the template tier), `SCALE_QUERIES=a,b` (only these queries),
//! `SCALE_NO_DROP=1` (do not drop the page cache; needs root otherwise).

mod data;
mod engine;
mod other;

use std::path::Path;

pub fn threads() -> usize {
    std::env::var("SCALE_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(4)
}

fn num(s: &str) -> u64 {
    let (n, mul) = match s.chars().last() {
        Some('M') => (&s[..s.len() - 1], 1_000_000),
        Some('B') => (&s[..s.len() - 1], 1_000_000_000),
        _ => (s, 1),
    };
    let rows = n.parse::<u64>().expect("a number of rows, such as 100M") * mul;
    assert!(rows % data::BATCH == 0, "rows come in thousands");
    rows
}

fn expect(rows: u64, out: &Path) {
    use std::fmt::Write;
    let t = std::time::Instant::now();
    let (answers, raw) = data::expected(rows, threads());
    let p = data::params(rows);
    let mut s = String::new();
    let _ = writeln!(s, "param\trows\t{rows}\nparam\traw_bytes\t{raw}");
    let _ = writeln!(s, "param\tspan\t{}\t{}\nparam\twindow\t{}\t{}", p.span.0, p.span.1, p.window.0, p.window.1);
    let _ = writeln!(s, "param\ttraces\t{}\nparam\tneedles\t{}", p.traces.join("\t"), p.needles.join("\t"));
    for (q, v, n, sum) in answers {
        let _ = writeln!(s, "answer\t{q}\t{v}\t{n}\t{sum}");
    }
    std::fs::write(out, s).unwrap();
    eprintln!("counted {rows} rows in {:.1}s", t.elapsed().as_secs_f64());
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    match a[1..] {
        ["expect", rows, out] => expect(num(rows), Path::new(out)),
        ["talus", dir, expect, steps] => {
            let steps: Vec<u64> = steps.split(',').map(num).collect();
            engine::grow(Path::new(dir), Path::new(expect), &steps);
        }
        ["query", dir, expect, rows] => engine::query_only(Path::new(dir), Path::new(expect), num(rows)),
        ["rowbinary", dir, from, to, parts] => {
            other::rowbinary(Path::new(dir), num(from), num(to), parts.parse().unwrap());
        }
        ["victorialogs", addr, from, to] => other::victorialogs(addr, num(from), num(to)),
        _ => eprintln!("usage: talus-scale expect|talus|query|rowbinary|victorialogs ... (see src/main.rs)"),
    }
}
