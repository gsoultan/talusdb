//! Data files (`.tsst`): blocks in time order, a block index and a footer.
//!
//! ```text
//! block 0 | ... | block n | summaries | tables | index (32 bytes per block) | footer (64 bytes)
//!
//! index entry: offset u64 | len u32 | rows u32 | min_ts u64 | max_ts u64
//! footer:      magic "TSST" | version u8 | flags u8 | pad 2 | index_offset u64
//!              | blocks u32 | summaries_len u32 | rows u64 | min_ts u64 | max_ts u64
//!              | index_crc u32 | tables_len u32 | tables_crc u32 | footer_crc u32
//! ```
//!
//! Flags: bit 0 is set on files written for the cold tier (log templates
//! allowed); bit 1 on files with a summaries section ([`crate::summary`]),
//! whose length (checksum included) is `summaries_len`. Older files have no
//! flags and 0 there; older readers skip the section, since the tables are
//! found from the index offset.
//!
//! Blocks are sorted by time and do not overlap, so a time range maps to a
//! contiguous run of blocks found by binary search.
//!
//! The tables section ([`crate::tables`]) makes each file self-describing:
//! it names every source, field and template id the file uses and records
//! the node and sequence number it came from, so a hub can adopt files from
//! many nodes without re-encoding them.

use core::ops::Range;
use std::io::Write;

use crate::block::{self, BlockMeta};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::tables::{self, FileTables, Tables};

const MAGIC: [u8; 4] = *b"TSST";
const VERSION: u8 = 2;
const ENTRY_LEN: usize = 32;
/// Size of the file footer.
pub const FOOTER_LEN: usize = 64;

/// Summary of a whole file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileMeta {
    /// Number of blocks.
    pub blocks: u32,
    /// Number of rows.
    pub rows: u64,
    /// Smallest timestamp.
    pub min_ts: u64,
    /// Largest timestamp.
    pub max_ts: u64,
    /// Written for the cold tier: bodies may be stored as log templates.
    pub cold: bool,
}

const FLAG_COLD: u8 = 1;
const FLAG_SUMMARY: u8 = 2;

/// One block index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    /// Byte offset of the block in the file.
    pub offset: u64,
    /// Block length in bytes.
    pub len: u32,
    /// Block summary.
    pub meta: BlockMeta,
}

/// Streams blocks to any writer and appends the index and footer.
#[derive(Debug)]
pub struct FileWriter<W: Write> {
    w: W,
    offset: u64,
    index: Vec<u8>,
    meta: FileMeta,
    summaries: Vec<u8>,
    summarized: bool,
}

impl<W: Write> FileWriter<W> {
    /// Starts a file at the beginning of `w`.
    pub fn new(w: W) -> Self {
        Self {
            w,
            offset: 0,
            index: Vec::new(),
            meta: FileMeta::default(),
            summaries: Vec::new(),
            summarized: false,
        }
    }

    /// Marks the file as written for the cold tier (see [`FileMeta::cold`]).
    pub fn set_cold(&mut self, cold: bool) {
        self.meta.cold = cold;
    }

    /// Appends an encoded block. Blocks must be in time order and must not
    /// overlap the previous block.
    pub fn add_block(&mut self, block: &[u8]) -> Result<()> {
        self.add_block_with(block, &[])
    }

    /// Appends an encoded block with its summary entry
    /// ([`crate::BlockBuilder::summary`]; empty for none).
    pub fn add_block_with(&mut self, block: &[u8], summary: &[u8]) -> Result<()> {
        let meta = block::read_meta(block)?;
        if meta.rows == 0 {
            return Ok(());
        }
        if summary.first().is_some_and(|&n| n != 0) {
            self.summaries.extend_from_slice(summary);
            self.summarized = true;
        } else {
            self.summaries.push(0);
        }
        if self.meta.blocks > 0 && meta.min_ts < self.meta.max_ts {
            return Err(Error::Unsorted);
        }
        let len = u32::try_from(block.len()).map_err(|_| Error::TooLarge("block"))?;
        self.w.write_all(block)?;
        self.index.extend_from_slice(&self.offset.to_le_bytes());
        self.index.extend_from_slice(&len.to_le_bytes());
        self.index.extend_from_slice(&meta.rows.to_le_bytes());
        self.index.extend_from_slice(&meta.min_ts.to_le_bytes());
        self.index.extend_from_slice(&meta.max_ts.to_le_bytes());
        if self.meta.blocks == 0 {
            self.meta.min_ts = meta.min_ts;
        }
        self.meta.max_ts = meta.max_ts;
        self.meta.blocks = self.meta.blocks.checked_add(1).ok_or(Error::TooLarge("blocks"))?;
        self.meta.rows += u64::from(meta.rows);
        self.offset += u64::from(len);
        Ok(())
    }

    /// Writes empty name tables, the index and the footer. See
    /// [`FileWriter::finish_with`].
    pub fn finish(self) -> Result<(W, FileMeta)> {
        self.finish_with(&FileTables::default())
    }

    /// Writes the name tables, the index and the footer, and returns the
    /// writer and file summary.
    pub fn finish_with(mut self, t: &FileTables<'_>) -> Result<(W, FileMeta)> {
        let mut tb = Vec::new();
        tables::encode(t, &mut tb)?;
        let tables_len = u32::try_from(tb.len()).map_err(|_| Error::TooLarge("tables"))?;
        let mut summaries_len = 0u32;
        if self.summarized {
            let crc = crc32c::crc32c(&self.summaries);
            self.summaries.extend_from_slice(&crc.to_le_bytes());
            summaries_len = u32::try_from(self.summaries.len()).map_err(|_| Error::TooLarge("summaries"))?;
            self.w.write_all(&self.summaries)?;
            self.offset += u64::from(summaries_len);
        }
        self.w.write_all(&tb)?;
        let index_at = self.offset + u64::from(tables_len);
        self.w.write_all(&self.index)?;
        let mut f = Vec::with_capacity(FOOTER_LEN);
        f.extend_from_slice(&MAGIC);
        f.push(VERSION);
        f.push(if self.meta.cold { FLAG_COLD } else { 0 } | if self.summarized { FLAG_SUMMARY } else { 0 });
        f.extend_from_slice(&[0; 2]);
        f.extend_from_slice(&index_at.to_le_bytes());
        f.extend_from_slice(&self.meta.blocks.to_le_bytes());
        f.extend_from_slice(&summaries_len.to_le_bytes());
        f.extend_from_slice(&self.meta.rows.to_le_bytes());
        f.extend_from_slice(&self.meta.min_ts.to_le_bytes());
        f.extend_from_slice(&self.meta.max_ts.to_le_bytes());
        f.extend_from_slice(&crc32c::crc32c(&self.index).to_le_bytes());
        f.extend_from_slice(&tables_len.to_le_bytes());
        f.extend_from_slice(&crc32c::crc32c(&tb).to_le_bytes());
        let crc = crc32c::crc32c(&f);
        f.extend_from_slice(&crc.to_le_bytes());
        self.w.write_all(&f)?;
        self.w.flush()?;
        Ok((self.w, self.meta))
    }
}

/// Reads a file held in memory (a buffer or a memory map), or just its tail
/// (see [`FileReader::open_tail`]). Opening verifies the footer, index and
/// name table checksums; blocks are verified when decoded.
#[derive(Debug, Clone, Copy)]
pub struct FileReader<'a> {
    data: &'a [u8],
    /// File offset of `data[0]`.
    base: u64,
    index: &'a [u8],
    tables: Tables<'a>,
    meta: FileMeta,
    summaries: Option<&'a [u8]>,
}

struct Footer {
    index_at: u64,
    meta: FileMeta,
    summaries_len: u32,
    index_crc: u32,
    tables_len: u32,
    tables_crc: u32,
}

fn parse_footer(footer: &[u8]) -> Result<Footer> {
    if footer.len() != FOOTER_LEN {
        return Err(Error::Corrupt("file shorter than footer"));
    }
    let (body, crc) = footer.split_at(FOOTER_LEN - 4);
    let mut crc_bytes = [0u8; 4];
    crc_bytes.copy_from_slice(crc);
    if crc32c::crc32c(body) != u32::from_le_bytes(crc_bytes) {
        return Err(Error::Checksum);
    }
    let mut c = Cursor::new(body);
    if c.array::<4>()? != MAGIC {
        return Err(Error::Corrupt("bad file magic"));
    }
    let v = c.u8()?;
    if v != VERSION {
        return Err(Error::UnsupportedVersion(v));
    }
    let flags = c.u8()?;
    c.bytes(2)?;
    let index_at = c.u64()?;
    let blocks = c.u32()?;
    let summaries_len = c.u32()?;
    let summaries_len = if flags & FLAG_SUMMARY != 0 { summaries_len } else { 0 };
    let cold = flags & FLAG_COLD != 0;
    let meta = FileMeta { blocks, rows: c.u64()?, min_ts: c.u64()?, max_ts: c.u64()?, cold };
    Ok(Footer {
        index_at,
        meta,
        summaries_len,
        index_crc: c.u32()?,
        tables_len: c.u32()?,
        tables_crc: c.u32()?,
    })
}

/// Given the last [`FOOTER_LEN`] bytes of a file, returns how many bytes at
/// the end of the file [`FileReader::open_tail`] needs (name tables, index
/// and footer). Verifies the footer checksum.
pub fn tail_len(footer: &[u8]) -> Result<u64> {
    let f = parse_footer(footer)?;
    let index_len = u64::from(f.meta.blocks) * ENTRY_LEN as u64;
    Ok(u64::from(f.summaries_len) + u64::from(f.tables_len) + index_len + FOOTER_LEN as u64)
}

impl<'a> FileReader<'a> {
    /// Opens a file from all of its bytes.
    pub fn open(data: &'a [u8]) -> Result<Self> {
        Self::open_tail(data, 0)
    }

    /// Opens a file from a suffix of it: `tail` holds the file's bytes from
    /// offset `base` to the end, and must include at least the name tables,
    /// index and footer (see [`tail_len`]). Block bytes outside `tail` are
    /// read by the caller using [`FileReader::entry`] offsets;
    /// [`FileReader::block`] only serves blocks inside `tail`.
    pub fn open_tail(tail: &'a [u8], base: u64) -> Result<Self> {
        let data = tail;
        let footer_at =
            data.len().checked_sub(FOOTER_LEN).ok_or(Error::Corrupt("file shorter than footer"))?;
        let f = parse_footer(data.get(footer_at..).ok_or(Error::Corrupt("footer"))?)?;
        let meta = f.meta;
        let blocks = meta.blocks;
        let index_at = f
            .index_at
            .checked_sub(base)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(Error::Corrupt("index offset"))?;
        let index_len = (blocks as usize).checked_mul(ENTRY_LEN).ok_or(Error::Corrupt("index size"))?;
        if index_at.checked_add(index_len) != Some(footer_at) {
            return Err(Error::Corrupt("index does not end at footer"));
        }
        let index = data.get(index_at..footer_at).ok_or(Error::Corrupt("index"))?;
        if crc32c::crc32c(index) != f.index_crc {
            return Err(Error::Checksum);
        }
        let tables_at = index_at.checked_sub(f.tables_len as usize).ok_or(Error::Corrupt("tables offset"))?;
        let tb = data.get(tables_at..index_at).ok_or(Error::Corrupt("tables"))?;
        if crc32c::crc32c(tb) != f.tables_crc {
            return Err(Error::Checksum);
        }
        let tables = tables::decode(tb)?;
        let summaries = match f.summaries_len as usize {
            0 => None,
            n => {
                let at = tables_at.checked_sub(n).ok_or(Error::Corrupt("summaries offset"))?;
                Some(data.get(at..tables_at).ok_or(Error::Corrupt("summaries"))?)
            }
        };
        let r = Self { data, base, index, tables, meta, summaries };
        // Validate every entry once so later lookups cannot go out of bounds.
        // Blocks end where the summaries (or else the tables) begin.
        let tables_abs = base + (tables_at - summaries.map_or(0, <[u8]>::len)) as u64;
        let mut prev_max = 0u64;
        let mut rows = 0u64;
        for i in 0..blocks as usize {
            let e = r.entry(i)?;
            let end = e.offset.checked_add(u64::from(e.len)).ok_or(Error::Corrupt("block range"))?;
            if end > tables_abs || e.meta.min_ts > e.meta.max_ts || e.meta.min_ts < prev_max {
                return Err(Error::Corrupt("bad index entry"));
            }
            prev_max = e.meta.max_ts;
            rows += u64::from(e.meta.rows);
        }
        if rows != meta.rows {
            return Err(Error::Corrupt("row count"));
        }
        Ok(r)
    }

    /// File summary.
    pub fn meta(&self) -> FileMeta {
        self.meta
    }

    /// The summaries section, checksum included (see [`crate::summary`]),
    /// if the file has one. Checked by [`crate::summary::split`].
    pub fn summaries(&self) -> Option<&'a [u8]> {
        self.summaries
    }

    /// Name tables and origin of the file.
    pub fn tables(&self) -> &Tables<'a> {
        &self.tables
    }

    /// Index entry of block `i`.
    pub fn entry(&self, i: usize) -> Result<IndexEntry> {
        let at = i.checked_mul(ENTRY_LEN).ok_or(Error::Corrupt("block number"))?;
        let mut c = Cursor::new(self.index.get(at..).ok_or(Error::Corrupt("block number"))?);
        Ok(IndexEntry {
            offset: c.u64()?,
            len: c.u32()?,
            meta: BlockMeta { rows: c.u32()?, min_ts: c.u64()?, max_ts: c.u64()? },
        })
    }

    /// Bytes of block `i`.
    pub fn block(&self, i: usize) -> Result<&'a [u8]> {
        let e = self.entry(i)?;
        let start = e.offset.checked_sub(self.base).ok_or(Error::Corrupt("block outside data"))? as usize;
        self.data.get(start..start + e.len as usize).ok_or(Error::Corrupt("block outside data"))
    }

    fn lower_bound(&self, pred: impl Fn(&IndexEntry) -> bool) -> usize {
        // First block for which `pred` is false; `pred` must be monotonic.
        let (mut lo, mut hi) = (0usize, self.meta.blocks as usize);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.entry(mid) {
                Ok(e) if pred(&e) => lo = mid + 1,
                _ => hi = mid,
            }
        }
        lo
    }

    /// Blocks that may hold rows with `start <= ts < end`.
    pub fn blocks_in_range(&self, start: u64, end: u64) -> Range<usize> {
        if start >= end || end <= self.meta.min_ts || start > self.meta.max_ts {
            return 0..0;
        }
        let first = self.lower_bound(|e| e.meta.max_ts < start);
        let last = self.lower_bound(|e| e.meta.min_ts < end);
        first..last.max(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{BlockBuilder, Columns, DecodedBlock};
    use crate::bytescol::{Codec, Codecs};
    use proptest::prelude::*;

    fn write_file(rows: &[(u64, Vec<u8>)], per_block: usize) -> Vec<u8> {
        let mut codecs = Codecs::new();
        let mut b = BlockBuilder::new();
        let mut buf = Vec::new();
        let mut w = FileWriter::new(Vec::new());
        for chunk in rows.chunks(per_block.max(1)) {
            for (ts, body) in chunk {
                b.push(*ts, 1, 2, body).unwrap();
            }
            buf.clear();
            b.finish(Codec::Lz4, &mut codecs, &mut buf).unwrap();
            w.add_block(&buf).unwrap();
        }
        w.finish().unwrap().0
    }

    fn arb() -> impl Strategy<Value = (Vec<(u64, Vec<u8>)>, usize)> {
        (
            proptest::collection::vec((0u64..100_000, proptest::collection::vec(any::<u8>(), 0..20)), 0..800),
            1usize..300,
        )
            .prop_map(|(mut v, n)| {
                v.sort_by_key(|r| r.0);
                // Equal timestamps must not straddle blocks in this simple
                // writer; make them unique.
                v.dedup_by_key(|r| r.0);
                (v, n)
            })
    }

    #[test]
    fn summaries_round_trip_and_tail_covers_them() {
        let mut codecs = Codecs::new();
        let mut b = BlockBuilder::new();
        let mut buf = Vec::new();
        let mut w = FileWriter::new(Vec::new());
        for blk in 0..3u64 {
            for i in 0..10u64 {
                b.push(blk * 100 + i, (i % 3) as u32, (i % 2) as u8 + 3, b"x 1").unwrap();
            }
            buf.clear();
            b.finish(Codec::Lz4, &mut codecs, &mut buf).unwrap();
            // The middle block is written without its summary.
            let summary = if blk == 1 { &[][..] } else { b.summary() };
            w.add_block_with(&buf, summary).unwrap();
        }
        let file = w.finish().unwrap().0;
        let footer = &file[file.len() - FOOTER_LEN..];
        let tail = tail_len(footer).unwrap() as usize;
        let base = file.len() - tail;
        let r = FileReader::open_tail(&file[base..], base as u64).unwrap();
        let sec = r.summaries().unwrap();
        let mut offs = Vec::new();
        crate::summary::split(sec, 3, &mut offs).unwrap();
        let mut total = 0;
        for blk in 0..3 {
            let entry = &sec[offs[blk] as usize..offs[blk + 1] as usize];
            let has = crate::summary::for_each(entry, |_, _, n| total += n).unwrap();
            assert_eq!(has, blk != 1);
        }
        assert_eq!(total, 20);
        // Blocks still decode, and a file with no summaries has none.
        let r = FileReader::open(&file).unwrap();
        assert_eq!(r.meta().rows, 30);
        assert!(FileReader::open(&write_file(&[(1, b"a".to_vec())], 1)).unwrap().summaries().is_none());
    }

    #[test]
    fn tables_are_stored_and_checked() {
        let sources: &[(u32, &[u8])] = &[(0, b"api"), (5, b"db")];
        let mut codecs = Codecs::new();
        let mut b = BlockBuilder::new();
        b.push(10, 5, 3, b"hello").unwrap();
        let mut buf = Vec::new();
        b.finish(Codec::Lz4, &mut codecs, &mut buf).unwrap();
        let mut w = FileWriter::new(Vec::new());
        w.add_block(&buf).unwrap();
        let t = FileTables { node: b"edge-7", file_seq: 12, sources, ..FileTables::default() };
        let (file, _) = w.finish_with(&t).unwrap();
        let r = FileReader::open(&file).unwrap();
        assert_eq!(r.tables().node, b"edge-7");
        assert_eq!(r.tables().file_seq, 12);
        assert_eq!(r.tables().sources.get(5), Some(&b"db"[..]));

        // Remap at read time: file id 5 ("db") is id 2 in the hub database.
        let mut remap = Vec::new();
        crate::tables::build_remap(&r.tables().sources, &mut remap, |n| Ok(if n == b"db" { 2 } else { 1 }))
            .unwrap();
        let mut d = DecodedBlock::new();
        d.decode(r.block(0).unwrap(), Columns::ALL, &mut codecs).unwrap();
        d.remap_sources(&remap).unwrap();
        assert_eq!(d.row(0).unwrap().source, 2);
        assert!(d.remap_sources(&[]).is_err());
    }

    proptest! {
        #[test]
        fn round_trip_and_range(input in arb(), start in 0u64..110_000, len in 0u64..50_000) {
            let (rows, per_block) = input;
            let file = write_file(&rows, per_block);
            let r = FileReader::open(&file).unwrap();
            prop_assert_eq!(r.meta().rows, rows.len() as u64);

            let mut all = Vec::new();
            let mut d = DecodedBlock::new();
            let mut codecs = Codecs::new();
            for i in 0..r.meta().blocks as usize {
                d.decode(r.block(i).unwrap(), Columns::ALL, &mut codecs).unwrap();
                for j in 0..d.rows() {
                    let row = d.row(j).unwrap();
                    all.push((row.ts, row.body.to_vec()));
                }
            }
            prop_assert_eq!(&all, &rows);

            // Every row in [start, end) must be inside the returned blocks.
            let end = start + len;
            let range = r.blocks_in_range(start, end);
            let mut found = 0usize;
            for i in range {
                d.decode(r.block(i).unwrap(), Columns::TS, &mut codecs).unwrap();
                found += d.timestamps().iter().filter(|&&t| t >= start && t < end).count();
            }
            prop_assert_eq!(found, rows.iter().filter(|r| r.0 >= start && r.0 < end).count());
        }

        #[test]
        fn tail_open_matches_full_open(input in arb()) {
            let (rows, per_block) = input;
            let data = write_file(&rows, per_block);
            let full = FileReader::open(&data).unwrap();
            let need = tail_len(&data[data.len() - FOOTER_LEN..]).unwrap() as usize;
            prop_assert!(need <= data.len());
            let base = data.len() - need;
            let tail = FileReader::open_tail(&data[base..], base as u64).unwrap();
            prop_assert_eq!(full.meta(), tail.meta());
            for i in 0..full.meta().blocks as usize {
                let e = tail.entry(i).unwrap();
                prop_assert_eq!(full.entry(i).unwrap(), e);
                let start = e.offset as usize;
                prop_assert_eq!(full.block(i).unwrap(), &data[start..start + e.len as usize]);
                prop_assert!(tail.block(i).is_err());
            }
            // A shorter tail than needed is rejected, never mis-read.
            if need > FOOTER_LEN {
                prop_assert!(FileReader::open_tail(&data[base + 1..], base as u64 + 1).is_err());
            }
        }

        #[test]
        fn any_flipped_byte_in_tables_index_or_footer_is_detected(input in arb(), pos: usize, bit in 0u8..8) {
            let (rows, per_block) = input;
            let mut file = write_file(&rows, per_block);
            let r = FileReader::open(&file).unwrap();
            let index_len = r.meta().blocks as usize * ENTRY_LEN;
            let mut tb = Vec::new();
            tables::encode(&FileTables::default(), &mut tb).unwrap();
            let tail = tb.len() + index_len + FOOTER_LEN;
            let i = file.len() - tail + pos % tail;
            file[i] ^= 1 << bit;
            prop_assert!(FileReader::open(&file).is_err());
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400), a: u64, b: u64) {
            if let Ok(r) = FileReader::open(&bytes) {
                let _ = r.blocks_in_range(a, b);
                for i in 0..r.meta().blocks as usize { let _ = r.block(i); }
            }
        }
    }
}
