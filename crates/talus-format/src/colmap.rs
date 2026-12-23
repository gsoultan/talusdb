//! Column maps: where each column of each block lies, with its own
//! checksum, so a reader can fetch and verify just the columns a query
//! needs instead of whole blocks (DESIGN.md 8.5.1).
//!
//! A block is read whole when its rows are returned, but most aggregations
//! touch one or two small columns: grouping by `host` and summing
//! `latency_ms` needs about a tenth of a block's bytes. The column map
//! names every top-level column of a block (timestamps, sources,
//! severities, bodies) and every field column inside its field column
//! separately.
//!
//! ```text
//! section: entry per block | offsets ((blocks + 1) u32) | len u32 | crc32c u32
//! entry:   n varint | n x (col u8 | [key varint | kind u8] | off varint | len varint | crc32c u32)
//! ```
//!
//! `key` and `kind` are present for field columns only
//! ([`crate::block::COL_FIELDS`]); `off` is the byte offset in the block,
//! `crc32c` covers the `len` bytes there. Ranges are in block order.
//! `offsets` give each entry's start in the section; `len` is the length
//! of the section without its last 8 bytes and `crc32c` covers those
//! `len` bytes.
//!
//! The section sits between the last block and the next section of the
//! data file ([`crate::file`]), flagged in the footer. Readers that do not
//! know it never look at those bytes: a file's blocks are found from its
//! index, not by walking the file.

use core::ops::Range;

use crate::block;
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::fields;
use crate::varint;

/// One column range of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColRange {
    /// Column id ([`crate::block::COL_TS`], ...).
    pub col: u8,
    /// Field key id (field columns only).
    pub key: u32,
    /// Field kind (field columns only).
    pub kind: u8,
    /// Offset in the block.
    pub off: u32,
    /// Length in bytes.
    pub len: u32,
    /// CRC32C of the bytes.
    pub crc: u32,
}

impl ColRange {
    /// Byte range in the block.
    pub fn range(&self) -> Range<usize> {
        self.off as usize..self.off as usize + self.len as usize
    }

    /// Checks `bytes` (the range read from the file) against the checksum.
    pub fn check(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() != self.len as usize || bytesum::crc32c(bytes) != self.crc {
            return Err(Error::Checksum);
        }
        Ok(())
    }
}

/// Appends the column map entry of an encoded `block` to `out`.
pub fn entry_of(block: &[u8], scratch: &mut Vec<u64>, out: &mut Vec<u8>) -> Result<()> {
    let meta = block::read_meta(block)?;
    let rows = meta.rows as usize;
    let mut n = 0u64;
    let mut body = Vec::new();
    let mut put = |r: ColRange, body: &mut Vec<u8>| {
        n += 1;
        body.push(r.col);
        if r.col == block::COL_FIELDS {
            varint::put_u64(body, u64::from(r.key));
            body.push(r.kind);
        }
        varint::put_u64(body, u64::from(r.off));
        varint::put_u64(body, u64::from(r.len));
        body.extend_from_slice(&r.crc.to_le_bytes());
    };
    let mut err = None;
    block::for_each_column(block, |id, at, bytes| {
        let range = |off: usize, len: usize, b: &[u8]| -> Result<ColRange> {
            Ok(ColRange {
                col: id,
                key: 0,
                kind: 0,
                off: u32::try_from(off).map_err(|_| Error::TooLarge("block"))?,
                len: u32::try_from(len).map_err(|_| Error::TooLarge("block"))?,
                crc: bytesum::crc32c(b),
            })
        };
        if id != block::COL_FIELDS {
            match range(at, bytes.len(), bytes) {
                Ok(r) => put(r, &mut body),
                Err(e) => err = Some(e),
            }
            return;
        }
        let r = fields::column_ranges(bytes, rows, scratch, |key, kind, sub| {
            let b = bytes.get(sub.clone()).unwrap_or_default();
            match range(at + sub.start, sub.len(), b) {
                Ok(mut r) => {
                    r.key = key;
                    r.kind = kind;
                    put(r, &mut body);
                }
                Err(e) => err = Some(e),
            }
        });
        if let Err(e) = r {
            err = Some(e);
        }
    })?;
    if let Some(e) = err {
        return Err(e);
    }
    varint::put_u64(out, n);
    out.extend_from_slice(&body);
    Ok(())
}

/// Calls `f` for each range of an entry, in block order.
pub fn for_each_range(entry: &[u8], mut f: impl FnMut(ColRange)) -> Result<()> {
    let mut c = Cursor::new(entry);
    let n = c.varint_len(entry.len())?;
    let mut end = 0u64;
    for _ in 0..n {
        let col = c.u8()?;
        let (key, kind) = if col == block::COL_FIELDS {
            let key = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("column map key"))?;
            (key, c.u8()?)
        } else {
            (0, 0)
        };
        let off = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("column map offset"))?;
        let len = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("column map length"))?;
        if u64::from(off) < end {
            return Err(Error::Corrupt("column map out of order"));
        }
        end = u64::from(off) + u64::from(len);
        f(ColRange { col, key, kind, off, len, crc: c.u32()? });
    }
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in column map entry"));
    }
    Ok(())
}

/// Finishes a section from its entries and their starts (`blocks + 1`
/// values, the first 0), appending it to `out`.
pub fn finish(entries: &[u8], starts: &[u32], out: &mut Vec<u8>) -> Result<()> {
    let at = out.len();
    out.extend_from_slice(entries);
    for s in starts {
        out.extend_from_slice(&s.to_le_bytes());
    }
    let len = u32::try_from(out.len() - at).map_err(|_| Error::TooLarge("column map"))?;
    let crc = bytesum::crc32c(out.get(at..).unwrap_or_default());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(())
}

/// Length of the whole section, from its last 8 bytes.
pub fn section_len(trailer: [u8; 8]) -> u64 {
    let mut len = [0u8; 4];
    len.copy_from_slice(trailer.get(..4).unwrap_or(&[0; 4]));
    u64::from(u32::from_le_bytes(len)) + 8
}

/// A verified column map section.
#[derive(Debug, Clone, Default)]
pub struct ColumnMap {
    entries: Vec<u8>,
    starts: Vec<u32>,
}

impl ColumnMap {
    /// Verifies a whole section (as written by [`finish`]) for a file of
    /// `blocks` blocks.
    pub fn parse(section: &[u8], blocks: usize) -> Result<Self> {
        let n = section.len().checked_sub(8).ok_or(Error::Corrupt("column map too short"))?;
        let (body, trailer) = section.split_at(n);
        let mut c = Cursor::new(trailer);
        if c.u32()? as usize != n || c.u32()? != bytesum::crc32c(body) {
            return Err(Error::Checksum);
        }
        let offs_len = (blocks + 1).checked_mul(4).ok_or(Error::Corrupt("column map"))?;
        let at = n.checked_sub(offs_len).ok_or(Error::Corrupt("column map offsets"))?;
        let (entries, offs) = body.split_at(at);
        let mut starts = Vec::with_capacity(blocks + 1);
        let mut prev = 0u32;
        for (i, o) in offs.as_chunks::<4>().0.iter().enumerate() {
            let o = u32::from_le_bytes(*o);
            if (i == 0 && o != 0) || o < prev {
                return Err(Error::Corrupt("column map offsets"));
            }
            prev = o;
            starts.push(o);
        }
        if prev as usize != entries.len() {
            return Err(Error::Corrupt("column map offsets"));
        }
        let map = Self { entries: entries.to_vec(), starts };
        for b in 0..blocks {
            for_each_range(map.entry(b)?, |_| {})?;
        }
        Ok(map)
    }

    /// Entry of block `b` (read it with [`for_each_range`]).
    pub fn entry(&self, b: usize) -> Result<&[u8]> {
        let lo = *self.starts.get(b).ok_or(Error::Corrupt("block number"))? as usize;
        let hi = *self.starts.get(b + 1).ok_or(Error::Corrupt("block number"))? as usize;
        self.entries.get(lo..hi).ok_or(Error::Corrupt("column map entry"))
    }

    /// Bytes held in memory.
    pub fn bytes(&self) -> usize {
        self.entries.len() + self.starts.len() * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{BlockBuilder, Columns, DecodedBlock};
    use crate::bytescol::{Codec, Codecs};
    use crate::fields::Value;
    use crate::file::{FileReader, FileWriter};

    /// A file of `blocks` blocks of `rows` rows with three field keys
    /// (one missing from some rows), and the bytes of it.
    fn file(blocks: usize, rows: usize) -> Vec<u8> {
        let mut codecs = Codecs::new();
        let mut b = BlockBuilder::new();
        let mut w = FileWriter::new(Vec::new());
        let mut buf = Vec::new();
        let mut ts = 0u64;
        for blk in 0..blocks {
            for i in 0..rows {
                ts += 1;
                b.push(ts, (i % 3) as u32, (i % 7) as u8, format!("line {i} of {blk}").as_bytes()).unwrap();
                b.field(0, Value::Int([200, 404, 500][i % 3])).unwrap();
                let host = format!("host-{}", (i * 7 + blk) % 11);
                b.field(1, Value::Str(host.as_bytes())).unwrap();
                if i % 4 != 0 {
                    b.field(2, Value::Int(i as i64 * 3)).unwrap();
                }
            }
            buf.clear();
            b.finish(Codec::Zstd(3), &mut codecs, &mut buf).unwrap();
            w.add_built(&buf, &b).unwrap();
        }
        w.finish().unwrap().0
    }

    #[test]
    fn columns_read_alone_decode_like_the_block() {
        let data = file(3, 300);
        let r = FileReader::open(&data).unwrap();
        assert!(r.meta().colmap);
        let map = r.column_map().unwrap().unwrap();
        let mut codecs = Codecs::new();
        let (mut whole, mut part) = (DecodedBlock::new(), DecodedBlock::new());
        for i in 0..3 {
            let e = r.entry(i).unwrap();
            let blk = r.block(i).unwrap();
            whole.decode(blk, Columns::ALL, &mut codecs).unwrap();
            let mut cols = Vec::new();
            for_each_range(map.entry(i).unwrap(), |c| cols.push(c)).unwrap();
            // Every top-level column and each field column has a range.
            let ids: Vec<u8> = cols.iter().map(|c| c.col).collect();
            assert_eq!(ids, [1, 2, 3, 4, 6, 6, 6]);
            let bytes = |c: &ColRange| {
                let b = blk.get(c.range()).unwrap();
                c.check(b).unwrap();
                b
            };
            let find = |id: u8| cols.iter().find(|c| c.col == id).map(bytes);
            // Only key 1 and 2 of the fields, as a query would.
            let fields = cols.iter().filter(|c| c.col == block::COL_FIELDS && c.key >= 1).map(bytes);
            part.decode_columns(e.meta, false, find(1), find(2), find(3), fields, &mut codecs).unwrap();
            assert_eq!(part.timestamps(), whole.timestamps());
            assert_eq!(part.sources(), whole.sources());
            assert_eq!(part.severities(), whole.severities());
            assert!(part.fields().column(0, fields::KIND_INT).is_none());
            for (key, kind) in [(1, fields::KIND_STR), (2, fields::KIND_INT)] {
                let (a, b) =
                    (part.fields().column(key, kind).unwrap(), whole.fields().column(key, kind).unwrap());
                for row in 0..300 {
                    assert_eq!(a.get(row), b.get(row));
                }
            }
        }
    }

    #[test]
    fn a_damaged_column_fails_its_checksum() {
        let data = file(1, 100);
        let r = FileReader::open(&data).unwrap();
        let map = r.column_map().unwrap().unwrap();
        let blk = r.block(0).unwrap();
        let mut cols = Vec::new();
        for_each_range(map.entry(0).unwrap(), |c| cols.push(c)).unwrap();
        for c in cols {
            let mut b = blk.get(c.range()).unwrap().to_vec();
            let mid = b.len() / 2;
            b[mid] ^= 0x10;
            assert!(matches!(c.check(&b), Err(Error::Checksum)));
        }
    }

    #[test]
    fn a_damaged_map_is_refused() {
        let mut data = file(2, 50);
        let end = FileReader::open(&data).unwrap().blocks_end() as usize;
        // A byte inside the map (its entries start after the blocks).
        data[end - 20] ^= 1;
        let r = FileReader::open(&data).unwrap();
        assert!(r.column_map().is_err());
    }

    #[test]
    fn garbage_entries_never_panic() {
        for seed in 0..2000u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let bytes: Vec<u8> = (0..(seed % 40))
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            let _ = for_each_range(&bytes, |_| {});
            let _ = ColumnMap::parse(&bytes, (seed % 3) as usize);
        }
    }
}
