//! Segment and record encoding.

use crate::error::{Error, Result};

const MAGIC: [u8; 4] = *b"TWAL";
const VERSION: u8 = 1;

/// Size of a segment header.
pub const HEADER_LEN: usize = 32;
/// Size of a record header (length + checksum).
pub const RECORD_HEADER_LEN: usize = 8;

/// File name of segment `n`.
pub(crate) fn segment_name(n: u64) -> String {
    format!("{n:020}.wal")
}

/// Parses a segment file name.
pub(crate) fn parse_segment_name(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".wal")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// File name of segment `n` while the end of the one before it, at offset
/// `prev_end`, may not have reached the disk yet.
pub(crate) fn provisional_name(n: u64, prev_end: u64) -> String {
    format!("{n:020}-after-{prev_end:020}.wal")
}

/// Parses a provisional segment file name.
pub(crate) fn parse_provisional_name(name: &str) -> Option<(u64, u64)> {
    let (n, end) = name.strip_suffix(".wal")?.split_once("-after-")?;
    let num =
        |d: &str| (d.len() == 20 && d.bytes().all(|b| b.is_ascii_digit())).then(|| d.parse().ok()).flatten();
    Some((num(n)?, num(end)?))
}

/// Name for a released segment waiting to be reused.
pub(crate) fn free_name(n: u64) -> String {
    format!("free-{n:020}.wal")
}

/// Parses a free segment file name.
pub(crate) fn parse_free_name(name: &str) -> Option<u64> {
    parse_segment_name(name.strip_prefix("free-")?)
}

pub(crate) fn header(segment: u64) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    let mut w = h.iter_mut();
    for (d, s) in
        (&mut w).zip(MAGIC.iter().chain([VERSION, 0, 0, 0].iter()).chain(segment.to_le_bytes().iter()))
    {
        *d = *s;
    }
    let crc = bytesum::crc32c(h.get(..HEADER_LEN - 4).unwrap_or_default());
    if let Some(tail) = h.get_mut(HEADER_LEN - 4..) {
        tail.copy_from_slice(&crc.to_le_bytes());
    }
    h
}

pub(crate) fn check_header(h: &[u8], segment: u64) -> Result<()> {
    if h.get(..HEADER_LEN) != Some(&header(segment)[..]) {
        return Err(Error::Corrupt("segment header does not match its file name"));
    }
    Ok(())
}

#[inline]
pub(crate) fn record_crc(segment: u64, payload: &[u8]) -> u32 {
    let len = payload.len() as u32;
    let c = bytesum::crc32c(&segment.to_le_bytes());
    let c = bytesum::crc32c_append(c, &len.to_le_bytes());
    bytesum::crc32c_append(c, payload)
}

/// Appends a framed record.
#[inline]
pub(crate) fn put_record(out: &mut Vec<u8>, segment: u64, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&record_crc(segment, payload).to_le_bytes());
    out.extend_from_slice(payload);
}

/// Reads the record at the start of `buf`. `None` means end of valid data
/// (zero length, truncated, or checksum mismatch).
#[inline]
pub(crate) fn get_record(buf: &[u8], segment: u64) -> Option<&[u8]> {
    let mut len = [0u8; 4];
    len.copy_from_slice(buf.get(0..4)?);
    let mut crc = [0u8; 4];
    crc.copy_from_slice(buf.get(4..8)?);
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 {
        return None;
    }
    let payload = buf.get(RECORD_HEADER_LEN..RECORD_HEADER_LEN.checked_add(len)?)?;
    (record_crc(segment, payload) == u32::from_le_bytes(crc)).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        assert_eq!(parse_segment_name(&segment_name(42)), Some(42));
        assert_eq!(parse_free_name(&free_name(7)), Some(7));
        assert_eq!(parse_segment_name("free-00000000000000000007.wal"), None);
        assert_eq!(parse_segment_name("12.wal"), None);
        let p = provisional_name(7, 99);
        assert_eq!(parse_provisional_name(&p), Some((7, 99)));
        assert_eq!((parse_segment_name(&p), parse_free_name(&p)), (None, None));
        assert_eq!(parse_provisional_name(&segment_name(7)), None);
    }

    #[test]
    fn record_from_another_segment_is_rejected() {
        let mut b = Vec::new();
        put_record(&mut b, 5, b"hello");
        assert_eq!(get_record(&b, 5), Some(&b"hello"[..]));
        assert_eq!(get_record(&b, 6), None);
        assert_eq!(get_record(&b[..10], 5), None);
    }

    /// Existing logs must stay readable whichever crate computes CRC-32C, so
    /// this value is written out instead of computed.
    #[test]
    fn record_checksum_never_changes() {
        assert_eq!(record_crc(5, b"hello"), 0x0a84_a139);
    }
}
