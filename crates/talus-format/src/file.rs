//! Data files (`.tsst`): blocks in time order, a block index and a footer.
//!
//! ```text
//! block 0 | ... | block n | [lookup] | [column map] | fields | summaries | tables | index (32 bytes per block) | footer (64 bytes)
//!
//! index entry: offset u64 | len u32 | rows u32 | min_ts u64 | max_ts u64
//! footer:      magic "TSST" | version u8 | flags u8 | pad 2
//!              | v2: index_offset u64 | v3: fields_len u32 | fields_tail_len u32
//!              | blocks u32 | summaries_len u32 | rows u64 | min_ts u64 | max_ts u64
//!              | index_crc u32 | tables_len u32 | tables_crc u32 | footer_crc u32
//! ```
//!
//! Version 3 (written since step 6) adds the fields section; the index
//! offset, which follows from the other lengths, gives its place to the
//! section's lengths. Version 2 files are still read. Readers older than
//! version 3 refuse version 3 files rather than drop their fields.
//!
//! The fields section holds one index entry per block (field statistics and
//! value sets, token set; see [`crate::fields`]), read on demand, then a
//! tail that readers keep in memory: where each entry starts, and, in older
//! files, per id field a set of every value in the file. Files now keep
//! those sets, and one of the words of log lines, in a lookup section
//! ([`crate::lookup`]) that is read a page at a time.
//!
//! ```text
//! fields: (entry | crc32c u32)* | offsets ((blocks + 1) u32, from the section start)
//!         | ids | crc32c u32 (over offsets and ids)
//! ids:    count varint | (key varint | hash set)*
//! ```
//!
//! Flags: bit 0 is set on files written for the cold tier (log templates
//! allowed); bit 1 on files with a summaries section ([`crate::summary`]),
//! whose length (checksum included) is `summaries_len`. Older files have no
//! flags and 0 there; older readers skip the section, since the tables are
//! found from the index offset. Bit 2 is set on files with a column map
//! ([`crate::colmap`]) right after the last block, ending where the fields
//! section (or else the summaries, or the tables) begins; its last 8 bytes
//! give its length. Older readers never read those bytes. Bit 3 is set on
//! files with a lookup section, which ends where the column map begins.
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

use crate::block::{self, BlockBuilder, BlockMeta};
use crate::colmap::ColumnMap;
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::fuse::HashSet;
use crate::lookup::{self, Lookup, LookupBuilder};
use crate::tables::{self, FileTables, Tables};
use crate::varint;

const MAGIC: [u8; 4] = *b"TSST";
const VERSION: u8 = 3;
/// Version 3 with series-ordered blocks (DESIGN.md 13.2.1): older readers
/// refuse these files rather than read their rows out of time order.
const VERSION_SERIES: u8 = 4;
const VERSION_V2: u8 = 2;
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
    /// Has a column map ([`crate::colmap`]).
    pub colmap: bool,
    /// Has a lookup section ([`crate::lookup`]).
    pub lookup: bool,
    /// Its blocks are series-ordered ([`crate::block`]): rows grouped by
    /// series, in time order only within each group.
    pub series: bool,
}

const FLAG_COLD: u8 = 1;
const FLAG_SUMMARY: u8 = 2;
const FLAG_COLMAP: u8 = 4;
const FLAG_LOOKUP: u8 = 8;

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
    entries: Vec<u8>,
    entry_offs: Vec<u32>,
    has_fields: bool,
    lookup: LookupBuilder,
    colmap: Vec<u8>,
    colmap_starts: Vec<u32>,
    scratch: Vec<u64>,
    /// Series files: the last block's largest timestamp in each lane.
    lanes: Lanes,
}

/// Most lanes a series file may have.
pub const MAX_LANES: usize = 1024;

/// Splits the blocks of a series file into **lanes**: chains of blocks in
/// time order (each block starts no earlier than the one before it in its
/// lane ends). A block goes to the first lane it fits at the end of, else
/// to a new lane. A file of blocks in time order has one lane.
///
/// Series files are written sorted by series a stretch of rows at a time
/// and cut into blocks, so the blocks of one stretch overlap in time and
/// stretches follow each other: each block of a stretch starts a lane or
/// extends one. Readers that need time order merge the lanes.
#[derive(Debug, Default, Clone)]
pub struct Lanes {
    ends: Vec<u64>,
}

impl Lanes {
    /// Starts over.
    pub fn clear(&mut self) {
        self.ends.clear();
    }

    /// The lane of the next block, given its smallest and largest
    /// timestamps.
    pub fn place(&mut self, min_ts: u64, max_ts: u64) -> Result<u16> {
        let at = match self.ends.iter().position(|&e| e <= min_ts) {
            Some(i) => i,
            None => {
                if self.ends.len() >= MAX_LANES {
                    return Err(Error::TooLarge("lanes"));
                }
                self.ends.push(0);
                self.ends.len() - 1
            }
        };
        if let Some(e) = self.ends.get_mut(at) {
            *e = max_ts;
        }
        u16::try_from(at).map_err(|_| Error::TooLarge("lanes"))
    }

    /// Lanes so far.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Whether no block was placed.
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }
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
            entries: Vec::new(),
            entry_offs: Vec::new(),
            has_fields: false,
            lookup: LookupBuilder::default(),
            colmap: Vec::new(),
            colmap_starts: vec![0],
            scratch: Vec::new(),
            lanes: Lanes::default(),
        }
    }

    /// Marks the file as written for the cold tier (see [`FileMeta::cold`]).
    pub fn set_cold(&mut self, cold: bool) {
        self.meta.cold = cold;
    }

    /// Marks the file as holding series-ordered blocks (see
    /// [`FileMeta::series`]); it is written as version 4.
    pub fn set_series(&mut self, series: bool) {
        self.meta.series = series;
    }

    /// Appends an encoded block. Blocks must be in time order and must not
    /// overlap the previous block.
    pub fn add_block(&mut self, block: &[u8]) -> Result<()> {
        self.add_block_with(block, &[])
    }

    /// Appends an encoded block with its summary entry
    /// ([`crate::BlockBuilder::summary`]; empty for none).
    pub fn add_block_with(&mut self, block: &[u8], summary: &[u8]) -> Result<()> {
        self.add_block_full(block, summary, &[], &[])
    }

    /// Appends the block `b` just finished into `block`, with its summary,
    /// index entry, id values and words.
    pub fn add_built(&mut self, block: &[u8], b: &BlockBuilder) -> Result<()> {
        if !b.token_hashes().is_empty() {
            self.lookup.set(lookup::TOKENS).extend_from_slice(b.token_hashes());
        }
        self.add_block_full(block, b.summary(), b.index_entry(), b.ids())
    }

    /// Appends an encoded block with its summary entry, index entry (see
    /// [`crate::fields`]; empty for none) and `(key, value hash)` pairs of
    /// its id fields.
    pub fn add_block_full(
        &mut self,
        block: &[u8],
        summary: &[u8],
        index: &[u8],
        ids: &[(u32, u64)],
    ) -> Result<()> {
        let meta = block::read_meta(block)?;
        if meta.rows == 0 {
            return Ok(());
        }
        if self.entry_offs.is_empty() {
            self.entry_offs.push(0);
        }
        let entry: &[u8] = if index.is_empty() { &[0, 0] } else { index };
        self.has_fields |= entry != [0, 0] || !ids.is_empty();
        self.entries.extend_from_slice(entry);
        self.entries.extend_from_slice(&bytesum::crc32c(entry).to_le_bytes());
        self.entry_offs
            .push(u32::try_from(self.entries.len()).map_err(|_| Error::TooLarge("fields section"))?);
        for &(key, h) in ids {
            self.lookup.set(lookup::field_set(key)).push(h);
        }
        if summary.first().is_some_and(|&n| n != 0) {
            self.summaries.extend_from_slice(summary);
            self.summarized = true;
        } else {
            self.summaries.push(0);
        }
        if self.meta.series {
            self.lanes.place(meta.min_ts, meta.max_ts)?;
        } else if self.meta.blocks > 0 && meta.min_ts < self.meta.max_ts {
            return Err(Error::Unsorted);
        }
        let len = u32::try_from(block.len()).map_err(|_| Error::TooLarge("block"))?;
        crate::colmap::entry_of(block, &mut self.scratch, &mut self.colmap)?;
        self.colmap_starts.push(u32::try_from(self.colmap.len()).map_err(|_| Error::TooLarge("column map"))?);
        self.w.write_all(block)?;
        self.index.extend_from_slice(&self.offset.to_le_bytes());
        self.index.extend_from_slice(&len.to_le_bytes());
        self.index.extend_from_slice(&meta.rows.to_le_bytes());
        self.index.extend_from_slice(&meta.min_ts.to_le_bytes());
        self.index.extend_from_slice(&meta.max_ts.to_le_bytes());
        if self.meta.blocks == 0 {
            self.meta.min_ts = meta.min_ts;
            self.meta.max_ts = meta.max_ts;
        }
        self.meta.min_ts = self.meta.min_ts.min(meta.min_ts);
        self.meta.max_ts = self.meta.max_ts.max(meta.max_ts);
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
        if self.meta.blocks > 0 {
            if !self.lookup.is_empty() {
                let mut sec = Vec::new();
                self.lookup.finish(&mut sec)?;
                self.w.write_all(&sec)?;
                self.offset += sec.len() as u64;
                self.meta.lookup = true;
            }
            let mut sec = Vec::with_capacity(self.colmap.len() + self.colmap_starts.len() * 4 + 8);
            crate::colmap::finish(&self.colmap, &self.colmap_starts, &mut sec)?;
            self.w.write_all(&sec)?;
            self.offset += sec.len() as u64;
            self.meta.colmap = true;
        }
        let (mut fields_len, mut fields_tail) = (0u32, 0u32);
        if self.has_fields {
            let mut tail = Vec::with_capacity(self.entry_offs.len() * 4 + 64);
            for o in &self.entry_offs {
                tail.extend_from_slice(&o.to_le_bytes());
            }
            // No id sets here: they are in the lookup section.
            varint::put_u64(&mut tail, 0);
            let crc = bytesum::crc32c(&tail);
            tail.extend_from_slice(&crc.to_le_bytes());
            fields_tail = u32::try_from(tail.len()).map_err(|_| Error::TooLarge("fields section"))?;
            fields_len = u32::try_from(self.entries.len() + tail.len())
                .map_err(|_| Error::TooLarge("fields section"))?;
            self.w.write_all(&self.entries)?;
            self.w.write_all(&tail)?;
            self.offset += u64::from(fields_len);
        }
        let mut summaries_len = 0u32;
        if self.summarized {
            let crc = bytesum::crc32c(&self.summaries);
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
        f.push(if self.meta.series { VERSION_SERIES } else { VERSION });
        f.push(
            if self.meta.cold { FLAG_COLD } else { 0 }
                | if self.summarized { FLAG_SUMMARY } else { 0 }
                | if self.meta.colmap { FLAG_COLMAP } else { 0 }
                | if self.meta.lookup { FLAG_LOOKUP } else { 0 },
        );
        f.extend_from_slice(&[0; 2]);
        let _ = index_at;
        f.extend_from_slice(&fields_len.to_le_bytes());
        f.extend_from_slice(&fields_tail.to_le_bytes());
        f.extend_from_slice(&self.meta.blocks.to_le_bytes());
        f.extend_from_slice(&summaries_len.to_le_bytes());
        f.extend_from_slice(&self.meta.rows.to_le_bytes());
        f.extend_from_slice(&self.meta.min_ts.to_le_bytes());
        f.extend_from_slice(&self.meta.max_ts.to_le_bytes());
        f.extend_from_slice(&bytesum::crc32c(&self.index).to_le_bytes());
        f.extend_from_slice(&tables_len.to_le_bytes());
        f.extend_from_slice(&bytesum::crc32c(&tb).to_le_bytes());
        let crc = bytesum::crc32c(&f);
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
    fields: Option<FieldSection<'a>>,
    /// File offset where blocks end (and the column map, if any, too).
    blocks_end: u64,
}

/// Where a file's fields section lies, and its in-memory tail.
#[derive(Debug, Clone, Copy)]
pub struct FieldSection<'a> {
    /// File offset of the section.
    pub start: u64,
    offsets: &'a [u8],
    ids: &'a [u8],
}

impl<'a> FieldSection<'a> {
    /// File offset and length (checksum included) of block `i`'s index
    /// entry. Check it with [`check_entry`].
    pub fn entry(&self, i: usize) -> Result<(u64, u32)> {
        let mut c = Cursor::new(self.offsets.get(i * 4..).ok_or(Error::Corrupt("block number"))?);
        let a = c.u32()?;
        let b = c.u32()?;
        Ok((self.start + u64::from(a), b - a))
    }

    /// Entry starts relative to the section, `blocks + 1` u32 values.
    pub fn offsets(&self) -> &'a [u8] {
        self.offsets
    }

    /// The id sets (see the module docs); read with [`for_each_id`].
    pub fn ids(&self) -> &'a [u8] {
        self.ids
    }
}

/// Checks an index entry read from a fields section and returns it
/// without its checksum.
pub fn check_entry(bytes: &[u8]) -> Result<&[u8]> {
    let n = bytes.len().checked_sub(4).ok_or(Error::Corrupt("index entry too short"))?;
    let (body, crc) = bytes.split_at(n);
    let mut c = [0u8; 4];
    c.copy_from_slice(crc);
    if bytesum::crc32c(body) != u32::from_le_bytes(c) {
        return Err(Error::Checksum);
    }
    Ok(body)
}

/// Calls `f(key, set)` for each id field set of a fields section.
pub fn for_each_id<'a>(ids: &'a [u8], mut f: impl FnMut(u32, HashSet<'a>)) -> Result<()> {
    let mut c = Cursor::new(ids);
    let n = c.varint_len(ids.len())?;
    for _ in 0..n {
        let key = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("id key"))?;
        let set = HashSet::read(&mut c)?;
        f(key, set);
    }
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in id sets"));
    }
    Ok(())
}

struct Footer {
    version: u8,
    index_at: u64,
    fields_len: u32,
    fields_tail: u32,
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
    if bytesum::crc32c(body) != u32::from_le_bytes(crc_bytes) {
        return Err(Error::Checksum);
    }
    let mut c = Cursor::new(body);
    if c.array::<4>()? != MAGIC {
        return Err(Error::Corrupt("bad file magic"));
    }
    let v = c.u8()?;
    if v != VERSION && v != VERSION_V2 && v != VERSION_SERIES {
        return Err(Error::UnsupportedVersion(v));
    }
    let flags = c.u8()?;
    c.bytes(2)?;
    let (index_at, fields_len, fields_tail) = if v == VERSION_V2 {
        (c.u64()?, 0, 0)
    } else {
        let len = c.u32()?;
        let tail = c.u32()?;
        if tail > len {
            return Err(Error::Corrupt("fields section lengths"));
        }
        (0, len, tail)
    };
    let blocks = c.u32()?;
    let summaries_len = c.u32()?;
    let summaries_len = if flags & FLAG_SUMMARY != 0 { summaries_len } else { 0 };
    let cold = flags & FLAG_COLD != 0;
    let colmap = flags & FLAG_COLMAP != 0 && v != VERSION_V2;
    let lookup = flags & FLAG_LOOKUP != 0 && colmap;
    let series = v == VERSION_SERIES;
    let meta =
        FileMeta { blocks, rows: c.u64()?, min_ts: c.u64()?, max_ts: c.u64()?, cold, colmap, lookup, series };
    Ok(Footer {
        version: v,
        index_at,
        fields_len,
        fields_tail,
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
    Ok(u64::from(f.fields_tail)
        + u64::from(f.summaries_len)
        + u64::from(f.tables_len)
        + index_len
        + FOOTER_LEN as u64)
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
        let index_len = (blocks as usize).checked_mul(ENTRY_LEN).ok_or(Error::Corrupt("index size"))?;
        let index_at = if f.version == VERSION_V2 {
            f.index_at
                .checked_sub(base)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(Error::Corrupt("index offset"))?
        } else {
            footer_at.checked_sub(index_len).ok_or(Error::Corrupt("index offset"))?
        };
        if index_at.checked_add(index_len) != Some(footer_at) {
            return Err(Error::Corrupt("index does not end at footer"));
        }
        let index = data.get(index_at..footer_at).ok_or(Error::Corrupt("index"))?;
        if bytesum::crc32c(index) != f.index_crc {
            return Err(Error::Checksum);
        }
        let tables_at = index_at.checked_sub(f.tables_len as usize).ok_or(Error::Corrupt("tables offset"))?;
        let tb = data.get(tables_at..index_at).ok_or(Error::Corrupt("tables"))?;
        if bytesum::crc32c(tb) != f.tables_crc {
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
        let summaries_at = tables_at - summaries.map_or(0, <[u8]>::len);
        let mut blocks_end = base + summaries_at as u64;
        let fields = match f.fields_len {
            0 => None,
            len => {
                let tail_at =
                    summaries_at.checked_sub(f.fields_tail as usize).ok_or(Error::Corrupt("fields tail"))?;
                let tail = data.get(tail_at..summaries_at).ok_or(Error::Corrupt("fields tail"))?;
                let body = check_entry(tail)?;
                let start = (base + tail_at as u64)
                    .checked_sub(u64::from(len - f.fields_tail))
                    .ok_or(Error::Corrupt("fields offset"))?;
                blocks_end = start;
                let n = (blocks as usize + 1) * 4;
                let offsets = body.get(..n).ok_or(Error::Corrupt("fields offsets"))?;
                let ids = body.get(n..).ok_or(Error::Corrupt("fields ids"))?;
                let mut prev = 0u32;
                for (i, o) in offsets.as_chunks::<4>().0.iter().enumerate() {
                    let o = u32::from_le_bytes(*o);
                    if (i == 0 && o != 0) || o < prev || (i > 0 && o - prev < 4) {
                        return Err(Error::Corrupt("fields offsets"));
                    }
                    prev = o;
                }
                if blocks > 0 && prev != len - f.fields_tail {
                    return Err(Error::Corrupt("fields offsets"));
                }
                for_each_id(ids, |_, _| {})?;
                Some(FieldSection { start, offsets, ids })
            }
        };
        let r = Self { data, base, index, tables, meta, summaries, fields, blocks_end };
        // Validate every entry once so later lookups cannot go out of bounds.
        // Blocks end where the fields (or else the summaries, or the tables)
        // begin.
        let tables_abs = blocks_end;
        let mut prev_max = 0u64;
        let mut rows = 0u64;
        let mut lanes = Lanes::default();
        for i in 0..blocks as usize {
            let e = r.entry(i)?;
            let end = e.offset.checked_add(u64::from(e.len)).ok_or(Error::Corrupt("block range"))?;
            let unsorted = match meta.series {
                true => lanes.place(e.meta.min_ts, e.meta.max_ts).is_err(),
                false => e.meta.min_ts < prev_max,
            };
            let outside = e.meta.min_ts < meta.min_ts || e.meta.max_ts > meta.max_ts;
            if end > tables_abs || e.meta.min_ts > e.meta.max_ts || unsorted || outside {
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

    /// The fields section, if the file has one.
    pub fn fields(&self) -> Option<FieldSection<'a>> {
        self.fields
    }

    /// Index entry of block `i` from the fields section, checked, if the
    /// whole file is in memory.
    pub fn block_index(&self, i: usize) -> Result<Option<&'a [u8]>> {
        let Some(f) = self.fields else { return Ok(None) };
        let (at, len) = f.entry(i)?;
        let start = at.checked_sub(self.base).ok_or(Error::Corrupt("entry outside data"))? as usize;
        let bytes = self.data.get(start..start + len as usize).ok_or(Error::Corrupt("entry outside data"))?;
        check_entry(bytes).map(Some)
    }

    /// File offset where the blocks end, and the column map with them if
    /// the file has one ([`FileMeta::colmap`]): the map's last 8 bytes
    /// are right before this offset ([`crate::colmap::section_len`]).
    pub fn blocks_end(&self) -> u64 {
        self.blocks_end
    }

    /// Verifies a column map section read from just before
    /// [`FileReader::blocks_end`] and checks that it fits the blocks.
    pub fn open_column_map(&self, section: &[u8]) -> Result<ColumnMap> {
        let start = self.blocks_end.checked_sub(section.len() as u64).ok_or(Error::Corrupt("column map"))?;
        let blocks = self.meta.blocks as usize;
        let map = ColumnMap::parse(section, blocks)?;
        for i in 0..blocks {
            let e = self.entry(i)?;
            if e.offset + u64::from(e.len) > start {
                return Err(Error::Corrupt("block overlaps the column map"));
            }
            let mut bad = false;
            crate::colmap::for_each_range(map.entry(i)?, |r| {
                bad |= u64::from(r.off) + u64::from(r.len) > u64::from(e.len);
            })?;
            if bad {
                return Err(Error::Corrupt("column map range outside its block"));
            }
        }
        Ok(map)
    }

    /// The column map, if the file has one and it lies in memory.
    pub fn column_map(&self) -> Result<Option<ColumnMap>> {
        if !self.meta.colmap {
            return Ok(None);
        }
        let end = self.blocks_end.checked_sub(self.base).ok_or(Error::Corrupt("column map outside data"))?;
        let end = usize::try_from(end).map_err(|_| Error::Corrupt("column map"))?;
        let mut trailer = [0u8; 8];
        let t = self.data.get(end.saturating_sub(8)..end).ok_or(Error::Corrupt("column map outside data"))?;
        trailer.copy_from_slice(t);
        let len =
            usize::try_from(crate::colmap::section_len(trailer)).map_err(|_| Error::Corrupt("column map"))?;
        let at = end.checked_sub(len).ok_or(Error::Corrupt("column map"))?;
        self.open_column_map(self.data.get(at..end).ok_or(Error::Corrupt("column map outside data"))?)
            .map(Some)
    }

    /// Checks that a lookup section parsed from the bytes before the column
    /// map lies after the last block.
    pub fn check_lookup(&self, l: &Lookup) -> Result<()> {
        let end = match self.meta.blocks {
            0 => 0,
            n => self.entry(n as usize - 1).map(|e| e.offset + u64::from(e.len))?,
        };
        if l.start() < end { Err(Error::Corrupt("lookup section overlaps a block")) } else { Ok(()) }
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
        if self.meta.series {
            // Blocks overlap; callers check each block's own range.
            return 0..self.meta.blocks as usize;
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
    fn fields_section_round_trip() {
        use crate::fields::{BlockIndex, Value, token_hash, value_hash};
        let mut codecs = Codecs::new();
        let mut b = BlockBuilder::new();
        b.set_tokens(true);
        b.set_id_keys(&[7]);
        let mut buf = Vec::new();
        let mut w = FileWriter::new(Vec::new());
        for blk in 0..4u64 {
            for i in 0..50u64 {
                b.push(blk * 100 + i, 0, 3, format!("request {i} done").as_bytes()).unwrap();
                if blk != 2 {
                    b.field(1, Value::Int(i as i64 * 10)).unwrap();
                    b.field(7, Value::Str(format!("trace-{blk}-{i}").as_bytes())).unwrap();
                }
            }
            buf.clear();
            b.finish(Codec::Lz4, &mut codecs, &mut buf).unwrap();
            w.add_built(&buf, &b).unwrap();
        }
        let file = w.finish().unwrap().0;
        let need = tail_len(&file[file.len() - FOOTER_LEN..]).unwrap() as usize;
        let base = file.len() - need;
        let tail = FileReader::open_tail(&file[base..], base as u64).unwrap();
        let full = FileReader::open(&file).unwrap();
        let sec = tail.fields().unwrap();
        // Ids and words are in the lookup section, none in the footer.
        for_each_id(sec.ids(), |_, _| panic!("id set in the footer")).unwrap();
        assert!(tail.meta().lookup);
        let map_end = tail.blocks_end() as usize;
        let end = map_end - crate::colmap::section_len(*file[..map_end].last_chunk().unwrap()) as usize;
        let dir = lookup::directory_len(*file[..end].last_chunk().unwrap()) as usize;
        let l = Lookup::parse(&file[end - dir..end], end as u64).unwrap();
        tail.check_lookup(&l).unwrap();
        let has = |set, h| {
            let (at, len) = l.page(set, h).unwrap();
            lookup::page_has(&file[at as usize..at as usize + len], h).unwrap()
        };
        for id in [&b"trace-3-49"[..], b"trace-0-0"] {
            assert!(has(lookup::field_set(7), value_hash(id)));
        }
        assert!(!has(lookup::field_set(7), value_hash(b"trace-2-0")));
        assert!(has(lookup::TOKENS, token_hash(b"request")));
        assert!(!has(lookup::TOKENS, token_hash(b"response")));
        assert!(l.page(lookup::field_set(1), 0).is_none());
        let mut bi = BlockIndex::new();
        for blk in 0..4 {
            let (at, len) = sec.entry(blk).unwrap();
            let bytes = &file[at as usize..at as usize + len as usize];
            assert_eq!(check_entry(bytes).unwrap(), full.block_index(blk).unwrap().unwrap());
            bi.buf.clear();
            bi.buf.extend_from_slice(check_entry(bytes).unwrap());
            bi.parse().unwrap();
            assert!(bi.tokens().unwrap().contains(token_hash(b"request")));
            assert_eq!(bi.column(1, crate::fields::KIND_INT).is_some(), blk != 2);
            if blk != 2 {
                assert_eq!(bi.column(1, crate::fields::KIND_INT).unwrap().ints, (0, 490));
            }
            let mut d = DecodedBlock::new();
            d.decode(full.block(blk).unwrap(), Columns::ALL, &mut codecs).unwrap();
            let col = d.fields().column(1, crate::fields::KIND_INT);
            assert_eq!(col.and_then(|c| c.get(5)), if blk == 2 { None } else { Some(Value::Int(50)) });
        }
        // A flipped bit in an entry is caught by its checksum.
        let (at, len) = sec.entry(1).unwrap();
        let mut bad = file[at as usize..(at + u64::from(len)) as usize].to_vec();
        bad[0] ^= 1;
        assert!(check_entry(&bad).is_err());
    }

    #[test]
    fn version_2_files_still_open() {
        let mut file = write_file(&[(1, b"a".to_vec()), (5, b"b".to_vec())], 1);
        // Rewrite the footer as version 2: the index offset goes back in.
        let n = file.len();
        let r = FileReader::open(&file).unwrap();
        assert!(r.fields().is_none());
        let index_at = (n - FOOTER_LEN - 2 * ENTRY_LEN) as u64;
        let f = &mut file[n - FOOTER_LEN..];
        f[4] = 2;
        f[8..16].copy_from_slice(&index_at.to_le_bytes());
        let crc = bytesum::crc32c(&f[..FOOTER_LEN - 4]);
        f[FOOTER_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
        let r = FileReader::open(&file).unwrap();
        assert_eq!(r.meta().rows, 2);
        assert_eq!(r.blocks_in_range(5, 6), 1..2);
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
