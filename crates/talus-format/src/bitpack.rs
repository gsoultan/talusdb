//! Bit-packing of fixed frames of 128 integers.
//!
//! A frame of 128 values at bit width `w` takes exactly `16 * w` bytes
//! (`2 * w` little-endian 64-bit words). Values are packed LSB-first. Fixed
//! frames keep the loops simple enough for the compiler to unroll.

use crate::error::{Error, Result};

/// Number of values in one frame.
pub const FRAME: usize = 128;

/// One frame of values, on the stack.
pub type Frame = [u64; FRAME];

/// Smallest bit width that can hold every value in `values` (0 if all are 0).
#[inline]
pub fn width(values: &[u64]) -> u8 {
    let all = values.iter().fold(0u64, |acc, &v| acc | v);
    (64 - all.leading_zeros()) as u8
}

/// Bytes used by one packed frame of the given width.
#[inline]
pub const fn packed_len(width: u8) -> usize {
    width as usize * 16
}

#[inline]
fn mask(width: u32) -> u64 {
    if width >= 64 { u64::MAX } else { (1u64 << width) - 1 }
}

/// Appends `values` packed at `width` bits each. Bits above `width` are
/// ignored. Width 0 writes nothing.
pub fn pack(values: &Frame, width: u8, out: &mut Vec<u8>) {
    let w = u32::from(width.min(64));
    if w == 0 {
        return;
    }
    let m = mask(w);
    out.reserve(packed_len(width));
    let mut acc: u128 = 0;
    let mut bits: u32 = 0;
    for &v in values {
        acc |= u128::from(v & m) << bits;
        bits += w;
        if bits >= 64 {
            out.extend_from_slice(&(acc as u64).to_le_bytes());
            acc >>= 64;
            bits -= 64;
        }
    }
}

/// Unpacks one frame of `width`-bit values from the start of `input` into
/// `out`, returning the number of bytes consumed.
pub fn unpack(input: &[u8], width: u8, out: &mut Frame) -> Result<usize> {
    if width > 64 {
        return Err(Error::Corrupt("bit width above 64"));
    }
    let n = packed_len(width);
    let src = input.get(..n).ok_or(Error::Corrupt("packed frame truncated"))?;
    let w = u32::from(width);
    if w == 0 {
        out.fill(0);
        return Ok(0);
    }
    let m = mask(w);
    let mut words = src.chunks_exact(8).map(|c| {
        let mut a = [0u8; 8];
        a.copy_from_slice(c);
        u64::from_le_bytes(a)
    });
    let mut acc: u128 = 0;
    let mut bits: u32 = 0;
    for slot in out.iter_mut() {
        if bits < w {
            acc |= u128::from(words.next().unwrap_or(0)) << bits;
            bits += 64;
        }
        *slot = (acc as u64) & m;
        acc >>= w;
        bits -= w;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn round_trip(vals in proptest::collection::vec(any::<u64>(), FRAME), w in 0u8..=64) {
            let mut frame = [0u64; FRAME];
            let m = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
            for (slot, v) in frame.iter_mut().zip(&vals) { *slot = v & m; }
            let mut out = Vec::new();
            pack(&frame, w, &mut out);
            prop_assert_eq!(out.len(), packed_len(w));
            let mut back = [0u64; FRAME];
            prop_assert_eq!(unpack(&out, w, &mut back).unwrap(), out.len());
            prop_assert_eq!(back, frame);
            prop_assert!(width(&frame) <= w);
        }
    }

    #[test]
    fn truncated_input_is_an_error() {
        let mut back = [0u64; FRAME];
        assert!(unpack(&[0u8; 15], 1, &mut back).is_err());
        assert!(unpack(&[], 65, &mut back).is_err());
    }
}
