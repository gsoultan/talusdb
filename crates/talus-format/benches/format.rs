#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing)]
//! Encode/decode throughput and compression ratio on generated logs.
//!
//! Run: `cargo bench -p talus-format`

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use talus_format::block::{self, Columns};
use talus_format::{BlockBuilder, Codec, Codecs, DecodedBlock};
use talus_testkit::LogGen;

const ROWS: usize = 16_384;

fn rows() -> Vec<(u64, u32, u8, Vec<u8>)> {
    let mut g = LogGen::new(42, 64);
    let mut line = Vec::new();
    let mut v: Vec<_> = (0..ROWS)
        .map(|_| {
            let r = g.next_into(&mut line);
            (r.ts, r.source, r.severity, line.clone())
        })
        .collect();
    v.sort_by_key(|r| r.0);
    v
}

fn encode(
    rows: &[(u64, u32, u8, Vec<u8>)],
    codec: Codec,
    b: &mut BlockBuilder,
    codecs: &mut Codecs,
    out: &mut Vec<u8>,
) {
    out.clear();
    for (ts, s, sev, body) in rows {
        b.push(*ts, *s, *sev, body).unwrap();
    }
    b.finish(codec, codecs, out).unwrap();
}

fn bench(c: &mut Criterion) {
    let rows = rows();
    let raw: usize = rows.iter().map(|r| r.3.len() + 8 + 4 + 1).sum();
    let mut g = c.benchmark_group("block");
    g.throughput(Throughput::Elements(ROWS as u64));
    for (name, codec) in [("lz4", Codec::Lz4), ("zstd3", Codec::Zstd(3))] {
        let (mut b, mut codecs, mut out) = (BlockBuilder::new(), Codecs::new(), Vec::new());
        encode(&rows, codec, &mut b, &mut codecs, &mut out);
        eprintln!(
            "{name}: {ROWS} rows, {raw} raw bytes -> {} bytes ({:.1}x, {:.1} bytes/row)",
            out.len(),
            raw as f64 / out.len() as f64,
            out.len() as f64 / ROWS as f64
        );
        g.bench_function(BenchmarkId::new("encode", name), |bch| {
            bch.iter(|| encode(black_box(&rows), codec, &mut b, &mut codecs, &mut out))
        });
        let block = out.clone();
        let mut d = DecodedBlock::new();
        g.bench_function(BenchmarkId::new("decode_all", name), |bch| {
            bch.iter(|| d.decode(black_box(&block), Columns::ALL, &mut codecs).unwrap())
        });
        g.bench_function(BenchmarkId::new("decode_ts_only", name), |bch| {
            bch.iter(|| d.decode(black_box(&block), Columns::TS, &mut codecs).unwrap())
        });
        let mid = rows[ROWS / 2].0;
        let mut scratch = talus_format::tscol::TsScratch::new();
        g.bench_function(BenchmarkId::new("seek", name), |bch| {
            bch.iter(|| block::seek(black_box(&block), mid, &mut scratch).unwrap())
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
