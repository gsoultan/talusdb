//! Rows in the input formats of the other engines.

use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;

use crate::data::{self, BATCH};

fn string(out: &mut Vec<u8>, s: &[u8]) {
    let mut v = s.len();
    while v > 0x7f {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out.extend_from_slice(s);
}

/// Writes rows `from..to` as ClickHouse `RowBinary`, in `parts` files that
/// follow each other in time.
pub fn rowbinary(dir: &Path, from: u64, to: u64, parts: u64) {
    std::fs::create_dir_all(dir).unwrap();
    let per = ((to - from) / BATCH).div_ceil(parts);
    std::thread::scope(|s| {
        for k in 0..parts {
            s.spawn(move || {
                let f = std::fs::File::create(dir.join(format!("part-{k}.rowbinary"))).unwrap();
                let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
                let (mut out, mut body) = (Vec::new(), Vec::new());
                let first = from / BATCH + k * per;
                for b in first..(first + per).min(to / BATCH) {
                    out.clear();
                    data::batch(b, &mut body, |r| {
                        out.extend_from_slice(&r.ts.to_le_bytes());
                        out.push(r.severity);
                        string(&mut out, r.source);
                        string(&mut out, r.body);
                        out.extend_from_slice(&r.status.to_le_bytes());
                        string(&mut out, &r.host);
                        out.extend_from_slice(&r.latency.to_le_bytes());
                        string(&mut out, &r.trace);
                    });
                    w.write_all(&out).unwrap();
                }
                w.flush().unwrap();
            });
        }
    });
}

struct Client {
    addr: String,
    conn: Option<BufReader<TcpStream>>,
}

impl Client {
    fn post(&mut self, path: &str, body: &[u8]) {
        let conn = self.conn.get_or_insert_with(|| BufReader::new(TcpStream::connect(&self.addr).unwrap()));
        let s = conn.get_mut();
        write!(s, "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n\r\n", self.addr, body.len()).unwrap();
        s.write_all(body).unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut c = [0];
            conn.read_exact(&mut c).unwrap();
            head.push(c[0]);
        }
        let head = String::from_utf8_lossy(&head).to_lowercase();
        assert!(head.starts_with("http/1.1 2"), "{head}");
        let len = head.split("content-length: ").nth(1).map_or(0, |v| v.split("\r\n").next().unwrap().parse().unwrap());
        conn.read_exact(&mut vec![0; len]).unwrap();
    }
}

/// Loads rows `from..to` as JSON lines over HTTP, 50,000 rows a request.
pub fn victorialogs(addr: &str, from: u64, to: u64) {
    const PER: u64 = 50;
    let init = || (Client { addr: addr.into(), conn: None }, Vec::new(), Vec::new());
    data::parallel(from / BATCH / PER, (to / BATCH).div_ceil(PER), crate::threads(), init, |k, (c, out, body)| {
        out.clear();
        for b in k * PER..((k + 1) * PER).min(to / BATCH) {
            data::batch(b, body, |r| {
                let t = |b: &[u8]| std::str::from_utf8(b).unwrap().to_string();
                write!(
                    out,
                    "{{\"_time\":\"{}\",\"source\":\"{}\",\"status\":\"{}\",\"host\":\"{}\",\"latency_ms\":\"{}\",\
                     \"trace_id\":\"{}\",\"severity\":\"{}\",\"_msg\":\"",
                    r.ts, t(r.source), r.status, t(&r.host), r.latency, t(&r.trace), r.severity
                )
                .unwrap();
                for &ch in r.body {
                    if ch == b'"' || ch == b'\\' {
                        out.push(b'\\');
                    }
                    out.push(ch);
                }
                out.extend_from_slice(b"\"}\n");
            });
        }
        c.post("/insert/jsonline?_stream_fields=source&_time_field=_time&_msg_field=_msg", out);
    });
}
