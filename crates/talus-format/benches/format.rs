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
    fields(c, &rows);
}

/// A block with the four fields of an access log (`status`, `host` from
/// 200 names, `latency_ms`, `trace_id` shared by 4 rows), as compaction
/// and flushes build it: the dictionary and integer column paths.
fn fields(c: &mut Criterion, rows: &[(u64, u32, u8, Vec<u8>)]) {
    use talus_format::fields::Value;
    let mut g = c.benchmark_group("fields");
    g.throughput(Throughput::Elements(ROWS as u64));
    let hosts: Vec<String> = (0..200).map(|i| format!("host-{i:03}")).collect();
    let traces: Vec<String> =
        (0..ROWS / 4).map(|i| format!("{:016x}", (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))).collect();
    let mix = |i: usize| (i as u64).wrapping_mul(0xD6E8_FEB8_6659_FD93) >> 20;
    let (mut b, mut codecs, mut out) = (BlockBuilder::new(), Codecs::new(), Vec::new());
    let run = |b: &mut BlockBuilder, codecs: &mut Codecs, out: &mut Vec<u8>| {
        out.clear();
        for (i, (ts, s, sev, body)) in rows.iter().enumerate() {
            b.push(*ts, *s, *sev, body).unwrap();
            let h = mix(i);
            b.field(0, Value::Int([200, 200, 200, 201, 404, 500][(h % 6) as usize])).unwrap();
            b.field(1, Value::Str(hosts[(h >> 8) as usize % 200].as_bytes())).unwrap();
            b.field(2, Value::Int(((h >> 20) % 2000) as i64)).unwrap();
            b.field(3, Value::Str(traces[i / 4].as_bytes())).unwrap();
        }
        b.finish(Codec::Lz4, codecs, out).unwrap();
    };
    run(&mut b, &mut codecs, &mut out);
    eprintln!(
        "fields lz4: {ROWS} rows -> {} bytes ({:.1} bytes/row)",
        out.len(),
        out.len() as f64 / ROWS as f64
    );
    g.bench_function("encode_lz4", |bch| bch.iter(|| run(&mut b, &mut codecs, black_box(&mut out))));
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
