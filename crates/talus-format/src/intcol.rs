//! Integer column encoding.
//!
//! Three encodings, chosen automatically by encoded size:
//!
//! * `CONST`: every value is the same: one varint.
//! * `RLE`: run count, then `(value, run length)` varint pairs.
//! * `FOR`: frames of 128 values, each `min` (varint) + `width` (u8) +
//!   bit-packed `value - min`. The last frame is padded with zeros.
//!
//! The row count is not stored; the caller knows it (block header).

use crate::bitpack::{self, FRAME, Frame};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::varint;

/// Tag for the constant encoding.
pub const TAG_CONST: u8 = 0;
/// Tag for run-length encoding.
pub const TAG_RLE: u8 = 1;
/// Tag for frame-of-reference + bit-packing.
pub const TAG_FOR: u8 = 2;

fn frame_of(chunk: &[u64]) -> (Frame, u64) {
    let mut f = [0u64; FRAME];
    let min = chunk.iter().copied().min().unwrap_or(0);
    for (slot, &v) in f.iter_mut().zip(chunk) {
        *slot = v.wrapping_sub(min);
    }
    (f, min)
}

fn for_size(values: &[u64]) -> usize {
    values
        .chunks(FRAME)
        .map(|c| {
            let min = c.iter().copied().min().unwrap_or(0);
            let max = c.iter().copied().max().unwrap_or(0);
            let w = 64 - max.wrapping_sub(min).leading_zeros() as u8;
            varint::len_u64(min) + 1 + bitpack::packed_len(w)
        })
        .sum()
}

fn rle_size(values: &[u64]) -> (usize, usize) {
    let mut size = 0usize;
    let mut runs = 0usize;
    let mut iter = values.iter().copied();
    let Some(mut cur) = iter.next() else {
        return (0, 0);
    };
    let mut len: u64 = 1;
    for v in iter {
        if v == cur {
            len += 1;
        } else {
            size += varint::len_u64(cur) + varint::len_u64(len);
            runs += 1;
            cur = v;
            len = 1;
        }
    }
    size += varint::len_u64(cur) + varint::len_u64(len);
    runs += 1;
    (size + varint::len_u64(runs as u64), runs)
}

/// Appends `values` to `out` using the smallest of the three encodings.
pub fn encode(values: &[u64], out: &mut Vec<u8>) {
    let (rle, runs) = rle_size(values);
    if runs <= 1 {
        out.push(TAG_CONST);
        varint::put_u64(out, values.first().copied().unwrap_or(0));
        return;
    }
    if rle < for_size(values) {
        encode_rle(values, runs, out);
    } else {
        encode_for(values, out);
    }
}

/// Bytes [`encode`] would append for `values`, without encoding them.
pub fn encoded_len(values: &[u64]) -> usize {
    let (rle, runs) = rle_size(values);
    if runs <= 1 {
        return 1 + varint::len_u64(values.first().copied().unwrap_or(0));
    }
    1 + rle.min(for_size(values))
}

/// Appends `values` using the `FOR` encoding regardless of size. Used where
/// readers need frame-aligned access (timestamps).
pub fn encode_for(values: &[u64], out: &mut Vec<u8>) {
    out.push(TAG_FOR);
    for chunk in values.chunks(FRAME) {
        let (frame, min) = frame_of(chunk);
        let w = bitpack::width(&frame);
        varint::put_u64(out, min);
        out.push(w);
        bitpack::pack(&frame, w, out);
    }
}

fn encode_rle(values: &[u64], runs: usize, out: &mut Vec<u8>) {
    out.push(TAG_RLE);
    varint::put_u64(out, runs as u64);
    let mut iter = values.iter().copied();
    let Some(mut cur) = iter.next() else { return };
    let mut len: u64 = 1;
    for v in iter {
        if v == cur {
            len += 1;
        } else {
            varint::put_u64(out, cur);
            varint::put_u64(out, len);
            cur = v;
            len = 1;
        }
    }
    varint::put_u64(out, cur);
    varint::put_u64(out, len);
}

/// Decodes `count` values from `cur` into `out` (cleared first).
pub fn decode(cur: &mut Cursor<'_>, count: usize, out: &mut Vec<u64>) -> Result<()> {
    out.clear();
    out.reserve(count);
    match cur.u8()? {
        TAG_CONST => {
            let v = cur.varint()?;
            out.resize(count, v);
        }
        TAG_RLE => {
            let runs = cur.varint_len(count)?;
            for _ in 0..runs {
                let v = cur.varint()?;
                let len = cur.varint_len(count - out.len())?;
                out.resize(out.len() + len, v);
            }
            if out.len() != count {
                return Err(Error::Corrupt("rle run lengths do not match row count"));
            }
        }
        TAG_FOR => {
            let mut frame = [0u64; FRAME];
            let mut left = count;
            while left > 0 {
                let min = cur.varint()?;
                let w = cur.u8()?;
                let used = bitpack::unpack(cur.remaining(), w, &mut frame)?;
                cur.bytes(used)?;
                let take = left.min(FRAME);
                out.extend(frame.iter().take(take).map(|&d| d.wrapping_add(min)));
                left -= take;
            }
        }
        _ => return Err(Error::Corrupt("unknown integer column tag")),
    }
    Ok(())
}

/// Walks a `FOR`-encoded column frame by frame without decoding the whole
/// column. Used for seeking inside the timestamp column.
pub struct ForFrames<'a> {
    cur: Cursor<'a>,
}

impl<'a> ForFrames<'a> {
    /// Starts at the beginning of a column; fails unless its tag is `FOR`.
    pub fn new(col: &'a [u8]) -> Result<Self> {
        let mut cur = Cursor::new(col);
        if cur.u8()? != TAG_FOR {
            return Err(Error::Corrupt("expected FOR column"));
        }
        Ok(Self { cur })
    }

    /// Skips one frame.
    pub fn skip(&mut self) -> Result<()> {
        let _min = self.cur.varint()?;
        let w = self.cur.u8()?;
        if w > 64 {
            return Err(Error::Corrupt("bit width above 64"));
        }
        self.cur.bytes(bitpack::packed_len(w))?;
        Ok(())
    }

    /// Decodes the next frame into `out`.
    pub fn next_into(&mut self, out: &mut Frame) -> Result<()> {
        let min = self.cur.varint()?;
        let w = self.cur.u8()?;
        let used = bitpack::unpack(self.cur.remaining(), w, out)?;
        self.cur.bytes(used)?;
        for v in out.iter_mut() {
            *v = v.wrapping_add(min);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn round_trip(values: &[u64]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(values, &mut out);
        let mut back = Vec::new();
        let mut c = Cursor::new(&out);
        decode(&mut c, values.len(), &mut back).unwrap();
        assert!(c.is_empty());
        assert_eq!(back, values);
        out
    }

    #[test]
    fn picks_compact_encodings() {
        assert_eq!(round_trip(&[7; 10_000]).len(), 2);
        let runs: Vec<u64> = (0..10_000).map(|i| i / 1000).collect();
        assert!(round_trip(&runs).len() < 40);
        let small: Vec<u64> = (0..1024).map(|i| 1_000_000 + (i % 8)).collect();
        assert!(round_trip(&small).len() < 1024 / 2);
    }

    proptest! {
        #[test]
        fn any_values(values in proptest::collection::vec(any::<u64>(), 0..600)) {
            round_trip(&values);
        }

        #[test]
        fn repeated_values(values in proptest::collection::vec(0u64..4, 0..2000)) {
            round_trip(&values);
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300), n in 0usize..1000) {
            let mut out = Vec::new();
            let _ = decode(&mut Cursor::new(&bytes), n, &mut out);
        }
    }
}
