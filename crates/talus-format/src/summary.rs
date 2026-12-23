//! Block summaries: per block, the row count of each (source, severity)
//! pair. Stored in a data file section before the name tables
//! ([`crate::file`]) so aggregations can count whole blocks by source and
//! severity without reading them.
//!
//! ```text
//! section: entry per block | crc32c u32
//! entry:   n varint | n x (source varint | severity u8 | count varint)
//! ```
//!
//! `n = 0` means the block has no summary (it was written without one, or
//! it uses severities of 8 and up or source ids of 2^16 and up).

use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::varint;

/// Severities a summary can hold (syslog levels 0 to 7).
pub const SEVERITIES: usize = 8;
/// Source ids a summary can hold.
pub const MAX_SOURCES: usize = 1 << 16;

/// Counts rows by (source, severity) for one block at a time. Reuse it:
/// buffers keep their capacity.
#[derive(Debug, Default)]
pub struct SummaryBuilder {
    counts: Vec<u32>,
    touched: Vec<u32>,
    overflow: bool,
}

impl SummaryBuilder {
    /// Counts one row.
    #[inline]
    pub fn add(&mut self, source: u32, severity: u8) {
        let (s, v) = (source as usize, severity as usize);
        if s >= MAX_SOURCES || v >= SEVERITIES {
            self.overflow = true;
            return;
        }
        let i = s * SEVERITIES + v;
        if self.counts.len() <= i {
            self.counts.resize((s + 1) * SEVERITIES, 0);
        }
        if let Some(c) = self.counts.get_mut(i) {
            if *c == 0 {
                self.touched.push(i as u32);
            }
            *c += 1;
        }
    }

    /// Appends the entry for the rows counted so far to `out`, and resets.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.overflow {
            out.push(0);
        } else {
            self.touched.sort_unstable();
            varint::put_u64(out, self.touched.len() as u64);
            for &i in &self.touched {
                let i = i as usize;
                varint::put_u64(out, (i / SEVERITIES) as u64);
                out.push((i % SEVERITIES) as u8);
                varint::put_u64(out, u64::from(self.counts.get(i).copied().unwrap_or(0)));
            }
        }
        for &i in &self.touched {
            if let Some(c) = self.counts.get_mut(i as usize) {
                *c = 0;
            }
        }
        self.touched.clear();
        self.overflow = false;
    }
}

/// Splits a summary section (with its checksum) into per-block entries:
/// fills `offsets` with `blocks + 1` start offsets into the section.
pub fn split(section: &[u8], blocks: usize, offsets: &mut Vec<u32>) -> Result<()> {
    let body_len = section.len().checked_sub(4).ok_or(Error::Corrupt("summary section"))?;
    let (body, crc) = section.split_at(body_len);
    let mut c4 = [0u8; 4];
    c4.copy_from_slice(crc);
    if bytesum::crc32c(body) != u32::from_le_bytes(c4) {
        return Err(Error::Checksum);
    }
    offsets.clear();
    let mut c = Cursor::new(body);
    for _ in 0..blocks {
        offsets
            .push(u32::try_from(body.len() - c.remaining().len()).map_err(|_| Error::TooLarge("summaries"))?);
        let n = c.varint_len(c.remaining().len())?;
        for _ in 0..n {
            c.varint()?;
            c.u8()?;
            c.varint()?;
        }
    }
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in summary section"));
    }
    offsets.push(u32::try_from(body.len()).map_err(|_| Error::TooLarge("summaries"))?);
    Ok(())
}

/// Calls `f(source, severity, rows)` for each pair in one entry. Returns
/// `false` if the block has no summary.
pub fn for_each(entry: &[u8], mut f: impl FnMut(u32, u8, u64)) -> Result<bool> {
    let mut c = Cursor::new(entry);
    let n = c.varint_len(entry.len())?;
    for _ in 0..n {
        let s = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("summary source"))?;
        let v = c.u8()?;
        f(s, v, c.varint()?);
    }
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_overflow() {
        let mut b = SummaryBuilder::default();
        let mut sec = Vec::new();
        for (s, v) in [(3, 5), (0, 3), (3, 5), (9, 0)] {
            b.add(s, v);
        }
        b.finish(&mut sec);
        b.add(1, 200);
        b.finish(&mut sec);
        b.add(1, 1);
        b.finish(&mut sec);
        let crc = bytesum::crc32c(&sec);
        sec.extend_from_slice(&crc.to_le_bytes());
        let mut offs = Vec::new();
        split(&sec, 3, &mut offs).unwrap();
        assert_eq!(offs.len(), 4);
        let entry = |i: usize| &sec[offs[i] as usize..offs[i + 1] as usize];
        let mut got = Vec::new();
        assert!(for_each(entry(0), |s, v, n| got.push((s, v, n))).unwrap());
        assert_eq!(got, vec![(0, 3, 1), (3, 5, 2), (9, 0, 1)]);
        assert!(!for_each(entry(1), |_, _, _| panic!()).unwrap());
        got.clear();
        assert!(for_each(entry(2), |s, v, n| got.push((s, v, n))).unwrap());
        assert_eq!(got, vec![(1, 1, 1)]);
        sec[0] ^= 1;
        assert!(split(&sec, 3, &mut offs).is_err());
    }
}
