//! Aggregation patterns: compiling and matching any input never panics, and
//! matching a templated block's columns gives the same rows and numbers as
//! matching its lines one by one.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::block::Columns;
use talus_format::template::Pattern;
use talus_format::{BlockBuilder, Codec, Codecs, DecodedBlock};

fuzz_target!(|data: &[u8]| {
    let split = data.iter().position(|&b| b == 0xff).unwrap_or(data.len());
    let pattern = String::from_utf8_lossy(&data[..split]);
    let lines: Vec<&[u8]> = data.get(split + 1..).unwrap_or(&[]).split(|&b| b == b'\n').take(64).collect();
    let mut pat = Pattern::new();
    if pat.compile(&pattern).is_err() {
        return;
    }
    let want: Vec<(usize, Option<u64>)> =
        lines.iter().enumerate().filter_map(|(i, l)| pat.match_line(l).map(|v| (i, v))).collect();

    let mut b = BlockBuilder::new();
    b.set_templates(true);
    for (i, l) in lines.iter().enumerate() {
        b.push(i as u64, 0, 0, l).unwrap();
    }
    let mut codecs = Codecs::new();
    let mut out = Vec::new();
    b.finish(Codec::Lz4, &mut codecs, &mut out).unwrap();
    let mut d = DecodedBlock::new();
    d.decode(&out, Columns::NO_BODY, &mut codecs).unwrap();
    if !d.is_templated() {
        return;
    }
    let mut got = Vec::new();
    d.template_matches(&out, &pat, &mut codecs, |i, v| got.push((i, v))).unwrap();
    assert_eq!(got, want, "pattern {pattern:?}");
});
