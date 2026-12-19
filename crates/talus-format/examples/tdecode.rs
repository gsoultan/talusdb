//! Profiling helper: decodes one templated block of the given log file many times.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used, missing_docs)]
use talus_format::block::{Columns, DecodedBlock};
use talus_format::{BlockBuilder, Codec, Codecs};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&a[1]).unwrap();
    let iters: usize = a[2].parse().unwrap();
    let templates = a.get(3).is_none();
    let lines: Vec<&[u8]> = data.split(|&b| b == b'\n').filter(|l| !l.is_empty()).take(16384).collect();
    let mut b = BlockBuilder::new();
    b.set_templates(templates);
    for (i, l) in lines.iter().enumerate() {
        b.push(i as u64, 0, 0, l).unwrap();
    }
    let mut codecs = Codecs::new();
    let mut out = Vec::new();
    b.finish(Codec::Zstd(3), &mut codecs, &mut out).unwrap();
    let mut d = DecodedBlock::new();
    let t0 = std::time::Instant::now();
    for _ in 0..iters {
        d.decode(&out, Columns::ALL, &mut codecs).unwrap();
    }
    println!("{:.0} ns/row", t0.elapsed().as_nanos() as f64 / iters as f64 / lines.len() as f64);
}
