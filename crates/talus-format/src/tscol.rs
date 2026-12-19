//! Timestamp column: per-frame delta-of-delta.
//!
//! Layout:
//!
//! ```text
//! first head u64 | head deltas: integer column (zigzag, frames-1 values)
//! | first deltas: integer column (zigzag, one per frame)
//! | delta-of-deltas: FOR integer column (zigzag, one per row)
//! ```
//!
//! Each frame of 128 rows restarts from its own head timestamp and first
//! delta, so any frame can be decoded on its own. That lets [`seek`] find the
//! first row at or after a time by binary-searching the heads and decoding a
//! single frame. Regular streams (one event every N ns) encode to a few bytes
//! per 128 rows.

use crate::bitpack::{FRAME, Frame};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::intcol::{self, ForFrames};
use crate::varint::{unzigzag, zigzag};

/// Appends the timestamps in `ts`. `scratch` is reused between calls.
pub fn encode(ts: &[u64], scratch: &mut Vec<u64>, out: &mut Vec<u8>) {
    let first = ts.first().copied().unwrap_or(0);
    out.extend_from_slice(&first.to_le_bytes());

    scratch.clear();
    let mut prev_head = first;
    for chunk in ts.chunks(FRAME).skip(1) {
        let head = chunk.first().copied().unwrap_or(0);
        scratch.push(zigzag(head.wrapping_sub(prev_head) as i64));
        prev_head = head;
    }
    intcol::encode(scratch, out);

    scratch.clear();
    scratch.extend(ts.chunks(FRAME).map(|c| match c {
        [a, b, ..] => zigzag(b.wrapping_sub(*a) as i64),
        _ => 0,
    }));
    intcol::encode(scratch, out);

    scratch.clear();
    for chunk in ts.chunks(FRAME) {
        let mut prev = chunk.first().copied().unwrap_or(0);
        let mut prev_delta: i64 = 0;
        for (i, &t) in chunk.iter().enumerate() {
            let delta = t.wrapping_sub(prev) as i64;
            scratch.push(if i < 2 { 0 } else { zigzag(delta.wrapping_sub(prev_delta)) });
            prev_delta = delta;
            prev = t;
        }
    }
    intcol::encode_for(scratch, out);
}

fn rebuild(head: u64, first_delta: i64, frame: &mut Frame) {
    let mut prev = head;
    let mut delta: i64 = 0;
    for (i, slot) in frame.iter_mut().enumerate() {
        match i {
            0 => {
                *slot = head;
                continue;
            }
            1 => delta = first_delta,
            _ => delta = delta.wrapping_add(unzigzag(*slot)),
        }
        prev = prev.wrapping_add(delta as u64);
        *slot = prev;
    }
}

fn frames(n: usize) -> usize {
    n.div_ceil(FRAME)
}

/// Reusable buffers for decoding and seeking timestamp columns.
#[derive(Debug, Default)]
pub struct TsScratch {
    heads: Vec<u64>,
    firsts: Vec<u64>,
}

impl TsScratch {
    /// Creates empty buffers.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Reads per-frame heads and first deltas; returns the row data that follows.
fn read_frame_info<'a>(col: &'a [u8], n: usize, s: &mut TsScratch) -> Result<&'a [u8]> {
    let mut cur = Cursor::new(col);
    let first = cur.u64()?;
    let f = frames(n);
    intcol::decode(&mut cur, f.saturating_sub(1), &mut s.heads)?;
    if f > 0 {
        // Prepend the first head (no allocation: capacity is kept), then turn
        // head deltas into absolute heads.
        s.heads.push(first);
        s.heads.rotate_right(1);
        let mut h = first;
        for v in s.heads.iter_mut().skip(1) {
            h = h.wrapping_add(unzigzag(*v) as u64);
            *v = h;
        }
    }
    intcol::decode(&mut cur, f, &mut s.firsts)?;
    Ok(cur.remaining())
}

/// Decodes `n` timestamps into `out` (cleared first).
pub fn decode(col: &[u8], n: usize, s: &mut TsScratch, out: &mut Vec<u64>) -> Result<()> {
    out.clear();
    let rest = read_frame_info(col, n, s)?;
    if n == 0 {
        return Ok(());
    }
    out.reserve(n);
    let mut ff = ForFrames::new(rest)?;
    let mut frame = [0u64; FRAME];
    let mut left = n;
    for (&head, &fd) in s.heads.iter().zip(s.firsts.iter()) {
        ff.next_into(&mut frame)?;
        rebuild(head, unzigzag(fd), &mut frame);
        let take = left.min(FRAME);
        out.extend(frame.iter().take(take));
        left -= take;
    }
    Ok(())
}

/// Index of the first row whose timestamp is `>= target`, or `n` if none.
/// Requires timestamps in non-decreasing order. Decodes only the frame
/// information and at most one frame.
pub fn seek(col: &[u8], n: usize, target: u64, s: &mut TsScratch) -> Result<usize> {
    let rest = read_frame_info(col, n, s)?;
    let p = s.heads.partition_point(|&h| h < target);
    if p == 0 {
        return Ok(0);
    }
    let f = p - 1;
    let mut ff = ForFrames::new(rest)?;
    for _ in 0..f {
        ff.skip()?;
    }
    let mut frame = [0u64; FRAME];
    ff.next_into(&mut frame)?;
    let head = s.heads.get(f).copied().ok_or(Error::Corrupt("frame head missing"))?;
    let fd = s.firsts.get(f).copied().ok_or(Error::Corrupt("frame delta missing"))?;
    rebuild(head, unzigzag(fd), &mut frame);
    let start = f * FRAME;
    let valid = n.saturating_sub(start).min(FRAME);
    let in_frame = frame.iter().take(valid).position(|&t| t >= target).unwrap_or(valid);
    Ok((start + in_frame).min(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn enc(ts: &[u64]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(ts, &mut Vec::new(), &mut out);
        out
    }

    #[test]
    fn regular_stream_is_tiny() {
        let ts: Vec<u64> = (0..65_536u64).map(|i| 1_700_000_000_000_000_000 + i * 1_000_000).collect();
        let col = enc(&ts);
        // ~1 byte per frame for the deltas plus the heads.
        assert!(col.len() < 1_500, "{} bytes", col.len());
        let mut back = Vec::new();
        decode(&col, ts.len(), &mut TsScratch::new(), &mut back).unwrap();
        assert_eq!(back, ts);
    }

    proptest! {
        #[test]
        fn round_trip(mut ts in proptest::collection::vec(any::<u64>(), 0..1000), sorted: bool) {
            if sorted { ts.sort_unstable(); }
            let col = enc(&ts);
            let mut back = Vec::new();
            decode(&col, ts.len(), &mut TsScratch::new(), &mut back).unwrap();
            prop_assert_eq!(back, ts);
        }

        #[test]
        fn seek_matches_linear_search(
            mut ts in proptest::collection::vec(0u64..10_000, 0..1000),
            target in 0u64..10_100,
        ) {
            ts.sort_unstable();
            let col = enc(&ts);
            let want = ts.partition_point(|&t| t < target);
            prop_assert_eq!(seek(&col, ts.len(), target, &mut TsScratch::new()).unwrap(), want);
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300), n in 0usize..700, t: u64) {
            let mut s = TsScratch::new();
            let mut out = Vec::new();
            let _ = decode(&bytes, n, &mut s, &mut out);
            let _ = seek(&bytes, n, t, &mut s);
        }
    }
}
