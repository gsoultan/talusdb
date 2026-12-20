//! Fields written through the block builder come back exactly, and the
//! block's index entry never rules out a value the block holds (no false
//! negatives in statistics, value sets or token sets).
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::block::Columns;
use talus_format::fields::{self, BlockIndex, KIND_STR, Value};
use talus_format::{BlockBuilder, Codec, Codecs, DecodedBlock};

fuzz_target!(|data: &[u8]| {
    // Each 4-byte group is one field: row step, key, kind, value seed.
    let mut b = BlockBuilder::new();
    b.set_tokens(true);
    let mut codecs = Codecs::new();
    let mut want: Vec<(usize, u32, Value<'static>, Vec<u8>)> = Vec::new();
    let mut rows = 0usize;
    for g in data.chunks_exact(4) {
        let (step, key, kind, seed) = (g[0], u32::from(g[1] % 6), g[2] % 4, g[3]);
        if rows == 0 || step % 3 == 0 {
            if rows >= 2000 {
                break;
            }
            let body = format!("line {seed} word{} ok", step % 7);
            b.push(rows as u64, 0, 0, body.as_bytes()).unwrap();
            rows += 1;
        }
        let row = rows - 1;
        let s = vec![b'a' + seed % 5; usize::from(seed % 4)];
        let v = match kind {
            0 => Value::Int(i64::from(seed) - 100),
            1 => Value::Float(f64::from(seed) / 3.0),
            2 => Value::Bool(seed % 2 == 0),
            _ => Value::Str(&[]),
        };
        b.field(key, if kind == 3 { Value::Str(&s) } else { v }).unwrap();
        want.retain(|w| !(w.0 == row && w.1 == key && w.2.kind() == kind));
        want.push((row, key, v, s));
    }
    let mut out = Vec::new();
    b.finish(Codec::Lz4, &mut codecs, &mut out).unwrap();
    let mut bi = BlockIndex::new();
    bi.buf.extend_from_slice(b.index_entry());
    bi.parse().unwrap();
    let mut d = DecodedBlock::new();
    d.decode(&out, Columns::ALL, &mut codecs).unwrap();
    for (row, key, v, s) in &want {
        let col = d.fields().column(*key, v.kind()).unwrap();
        let got = col.get(*row).unwrap();
        let stats = bi.column(*key, v.kind()).unwrap();
        match (*v, got) {
            (Value::Float(a), Value::Float(b)) => {
                assert_eq!(a.to_bits(), b.to_bits());
                assert!(stats.floats.0 <= a && a <= stats.floats.1);
            }
            (Value::Int(a), Value::Int(b)) => {
                assert_eq!(a, b);
                assert!(stats.ints.0 <= a && a <= stats.ints.1);
            }
            (Value::Str(_), Value::Str(g)) => {
                assert_eq!(g, s.as_slice());
                assert_eq!(v.kind(), KIND_STR);
                assert!(bi.values(stats).unwrap().contains(fields::value_hash(s)));
            }
            (a, b) => assert_eq!(a, b),
        }
    }
    if rows > 0 {
        assert!(bi.tokens().unwrap().contains(fields::token_hash(b"line")));
    }
});
