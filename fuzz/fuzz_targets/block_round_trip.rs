//! Rows built from fuzzer input must decode back exactly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::block::Columns;
use talus_format::{BlockBuilder, Codec, Codecs, DecodedBlock};

fuzz_target!(|data: &[u8]| {
    let mut rows: Vec<(u64, u32, u8, &[u8])> = data
        .chunks(16)
        .map(|c| {
            let mut t = [0u8; 8];
            for (d, s) in t.iter_mut().zip(c) {
                *d = *s;
            }
            let ts = u64::from_le_bytes(t);
            let src = u32::from(c.get(8).copied().unwrap_or(0));
            let sev = c.get(9).copied().unwrap_or(0);
            (ts, src, sev, c.get(10..).unwrap_or(&[]))
        })
        .collect();
    rows.sort_by_key(|r| r.0);
    let mut b = BlockBuilder::new();
    // Bit 1 of the first byte stores bodies as log templates.
    b.set_templates(data.first().is_some_and(|b| b & 2 == 2));
    for r in &rows {
        b.push(r.0, r.1, r.2, r.3).unwrap();
    }
    let mut codecs = Codecs::new();
    let codec = if data.first().is_some_and(|b| b & 1 == 1) { Codec::Zstd(1) } else { Codec::Lz4 };
    let mut out = Vec::new();
    b.finish(codec, &mut codecs, &mut out).unwrap();
    let mut d = DecodedBlock::new();
    d.decode(&out, Columns::ALL, &mut codecs).unwrap();
    assert_eq!(d.rows(), rows.len());
    for (i, r) in rows.iter().enumerate() {
        let got = d.row(i).unwrap();
        assert_eq!((got.ts, got.source, got.severity, got.body), (r.0, r.1, r.2, r.3));
    }
});
