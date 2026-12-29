//! Blocks: a group of rows stored column by column.
//!
//! ```text
//! magic "TBK1" | version u8 | rows u32 | min_ts u64 | max_ts u64 | columns u8
//! columns: (id u8 | len u32 | bytes)*   (ts, source, severity, body, then fields and words if any)
//! crc32c u32 over everything above
//! ```
//!
//! Unknown column ids are skipped, so later versions can add columns that
//! older readers ignore.
//!
//! Version 1 blocks hold rows in timestamp order. Version 2 blocks are
//! **series-ordered** (DESIGN.md 13.2.1): rows grouped by series, each
//! group in timestamp order, so the block as a whole is not; `min_ts` and
//! `max_ts` are still its smallest and largest timestamps. Readers that
//! need time order use [`DecodedBlock::runs`].

use crate::bytescol::{self, Codec, Codecs};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::fields::{DecodedFields, FieldsBuilder, MAX_COLUMNS, MAX_ROW_FIELDS, Value};
use crate::intcol;
use crate::summary::SummaryBuilder;
use crate::template::{Pattern, TemplateDecoder, TemplateEncoder};
use crate::textindex::WordIndexBuilder;
use crate::tscol::{self, TsScratch};

const MAGIC: [u8; 4] = *b"TBK1";
const VERSION: u8 = 1;
const VERSION_SERIES: u8 = 2;
const HEADER_LEN: usize = 4 + 1 + 4 + 8 + 8 + 1;

/// Most rows one block may hold.
pub const MAX_ROWS: usize = 1 << 20;

/// Column id: timestamps.
pub const COL_TS: u8 = 1;
/// Column id: source ids.
pub const COL_SOURCE: u8 = 2;
/// Column id: severity.
pub const COL_SEVERITY: u8 = 3;
/// Column id: log bodies.
pub const COL_BODY: u8 = 4;
/// Column id: log bodies as templates and variable columns (see
/// [`crate::template`]). A block has either this or [`COL_BODY`]; readers
/// ask for bodies with [`COL_BODY`] either way.
pub const COL_TBODY: u8 = 5;
/// Column id: structured fields (see [`crate::fields`]). Present only in
/// blocks with fields.
pub const COL_FIELDS: u8 = 6;
/// Column id: word index of the log lines (see [`crate::textindex`]) as
/// written before [`COL_WORD_CLASSES`]. Readers ask for either one with this
/// id.
pub const COL_WORDS: u8 = 7;
/// Column id: word index of the log lines (see [`crate::textindex`]).
/// Present only in blocks built with one.
pub const COL_WORD_CLASSES: u8 = 8;

/// Whether a column holds a word index.
pub fn is_word_index(col: u8) -> bool {
    col == COL_WORDS || col == COL_WORD_CLASSES
}

/// Which columns [`DecodedBlock::decode`] should decode (bit set of
/// `1 << COL_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Columns(u8);

impl Columns {
    /// Every column.
    pub const ALL: Columns = Columns(0xff);
    /// No column (only the row count); add some with [`Columns::with`].
    pub const NONE: Columns = Columns(0);
    /// Timestamps only.
    pub const TS: Columns = Columns(1 << COL_TS);
    /// Everything but bodies; load those later with
    /// [`DecodedBlock::decode_bodies`].
    pub const NO_BODY: Columns = Columns((1 << COL_TS) | (1 << COL_SOURCE) | (1 << COL_SEVERITY));
    /// Everything but bodies and fields.
    pub const META: Columns = Columns::NO_BODY;

    /// Adds a column id to the set.
    pub const fn with(self, col: u8) -> Columns {
        Columns(self.0 | (1 << col))
    }

    /// Whether the set holds column id `col`.
    pub fn has(self, col: u8) -> bool {
        col < 8 && self.0 & (1 << col) != 0
    }
}

/// Summary of a block, also stored in the file index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockMeta {
    /// Row count.
    pub rows: u32,
    /// Smallest timestamp.
    pub min_ts: u64,
    /// Largest timestamp.
    pub max_ts: u64,
}

/// One row borrowed from a [`DecodedBlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row<'a> {
    /// Nanoseconds since the Unix epoch.
    pub ts: u64,
    /// Interned source id.
    pub source: u32,
    /// Severity level.
    pub severity: u8,
    /// Log line bytes.
    pub body: &'a [u8],
}

/// Accumulates rows and encodes them as a block. Reuse one builder: `finish`
/// clears it and keeps its memory.
#[derive(Debug, Default)]
pub struct BlockBuilder {
    ts: Vec<u64>,
    source: Vec<u64>,
    severity: Vec<u64>,
    lens: Vec<u64>,
    body: Vec<u8>,
    scratch: Vec<u64>,
    templates: Option<TemplateEncoder>,
    summary: SummaryBuilder,
    /// Summary entry of the last finished block (see [`crate::summary`]).
    last_summary: Vec<u8>,
    fields: FieldsBuilder,
    fields_col: Vec<u8>,
    /// Index entry of the last finished block (see [`crate::fields`]).
    last_index: Vec<u8>,
    words: Option<WordIndexBuilder>,
    words_col: Vec<u8>,
    /// Series-ordered: rows need not come in timestamp order.
    series: bool,
    min_ts: u64,
    max_ts: u64,
}

impl BlockBuilder {
    /// Creates an empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores bodies as log templates when that pays off (used for the cold
    /// tier). Off by default.
    pub fn set_templates(&mut self, on: bool) {
        match (on, &self.templates) {
            (true, None) => self.templates = Some(TemplateEncoder::new()),
            (false, Some(_)) => self.templates = None,
            _ => {}
        }
    }

    /// Stores a word index of the log lines in each block (see
    /// [`crate::textindex`]), so searches for words read it instead of the
    /// lines. Off by default.
    pub fn set_word_index(&mut self, on: bool) {
        match (on, &self.words) {
            (true, None) => self.words = Some(WordIndexBuilder::new()),
            (false, Some(_)) => self.words = None,
            _ => {}
        }
    }

    /// Writes series-ordered blocks (version 2): rows may come in any
    /// timestamp order, and the caller groups them by series, each group in
    /// time order. Off by default.
    pub fn set_series(&mut self, on: bool) {
        self.series = on;
    }

    /// Builds a token set of the log lines of each block (see
    /// [`crate::fields`]), stored in its index entry. Off by default.
    pub fn set_tokens(&mut self, on: bool) {
        self.fields.set_tokens(on);
    }

    /// Key ids whose string values are collected for file-level id sets
    /// (see [`BlockBuilder::ids`]).
    pub fn set_id_keys(&mut self, keys: &[u32]) {
        self.fields.set_id_keys(keys);
    }

    /// Drops the rows added since the last finish. Call it before reusing
    /// a builder whose last use ended in an error.
    pub fn reset(&mut self) {
        self.ts.clear();
        self.source.clear();
        self.severity.clear();
        self.lens.clear();
        self.body.clear();
        self.last_summary.clear();
        self.summary.finish(&mut self.last_summary);
        self.last_summary.clear();
        self.fields.reset();
        self.fields_col.clear();
        self.last_index.clear();
        if let Some(w) = &mut self.words {
            w.clear();
        }
    }

    /// Rows added so far.
    pub fn rows(&self) -> usize {
        self.ts.len()
    }

    /// Uncompressed body and field bytes added so far.
    pub fn body_bytes(&self) -> usize {
        self.body.len() + self.fields.bytes() as usize
    }

    /// True once the block should be finished before another row is added:
    /// it has `rows` rows or `bytes` bytes ([`BlockBuilder::body_bytes`]),
    /// or so many field names that those of one more row may not fit.
    pub fn is_full(&self, rows: usize, bytes: usize) -> bool {
        self.rows() >= rows
            || self.body_bytes() >= bytes
            || self.fields.columns() + MAX_ROW_FIELDS > MAX_COLUMNS
    }

    /// Adds a field to the last row added. Same key and kind twice in a row:
    /// the last value wins.
    #[inline]
    pub fn field(&mut self, key: u32, v: Value<'_>) -> Result<()> {
        let row = self.ts.len().checked_sub(1).ok_or(Error::Corrupt("field before any row"))?;
        self.fields.add(row as u32, key, v)
    }

    /// Adds a row. Rows must be added in non-decreasing timestamp order.
    #[inline]
    pub fn push(&mut self, ts: u64, source: u32, severity: u8, body: &[u8]) -> Result<()> {
        if self.ts.len() >= MAX_ROWS {
            return Err(Error::TooLarge("rows per block"));
        }
        if self.body.len() + body.len() > bytescol::MAX_RAW_BYTES {
            return Err(Error::TooLarge("body bytes per block"));
        }
        if !self.series && self.ts.last().is_some_and(|&last| ts < last) {
            return Err(Error::Unsorted);
        }
        if self.ts.is_empty() {
            (self.min_ts, self.max_ts) = (ts, ts);
        } else {
            self.min_ts = self.min_ts.min(ts);
            self.max_ts = self.max_ts.max(ts);
        }
        self.ts.push(ts);
        self.summary.add(source, severity);
        self.source.push(u64::from(source));
        self.severity.push(u64::from(severity));
        self.lens.push(body.len() as u64);
        self.body.extend_from_slice(body);
        Ok(())
    }

    /// Encodes the rows into `out` (appending) and clears the builder.
    pub fn finish(&mut self, codec: Codec, codecs: &mut Codecs, out: &mut Vec<u8>) -> Result<BlockMeta> {
        let start = out.len();
        let empty = self.ts.is_empty();
        let meta = BlockMeta {
            rows: self.ts.len() as u32,
            min_ts: if empty { 0 } else { self.min_ts },
            max_ts: if empty { 0 } else { self.max_ts },
        };
        out.extend_from_slice(&MAGIC);
        out.push(if self.series { VERSION_SERIES } else { VERSION });
        out.extend_from_slice(&meta.rows.to_le_bytes());
        out.extend_from_slice(&meta.min_ts.to_le_bytes());
        out.extend_from_slice(&meta.max_ts.to_le_bytes());
        // Tokens and words are found here rather than in `push`: compaction
        // runs `finish` on several threads, `push` on one.
        let mut at = 0usize;
        for &len in &self.lens {
            let body = self.body.get(at..at + len as usize).unwrap_or_default();
            at += len as usize;
            self.fields.add_body(body);
            if let Some(w) = &mut self.words {
                w.add(body);
            }
        }
        self.fields_col.clear();
        self.last_index.clear();
        self.fields.finish(self.ts.len(), codec, codecs, &mut self.fields_col, &mut self.last_index)?;
        self.words_col.clear();
        if let Some(w) = &mut self.words {
            w.finish(self.ts.len(), codec, codecs, &mut self.words_col)?;
        }
        out.push(4 + u8::from(!self.fields_col.is_empty()) + u8::from(!self.words_col.is_empty()));

        let col = |out: &mut Vec<u8>, id: u8| -> usize {
            out.push(id);
            out.extend_from_slice(&[0; 4]);
            out.len()
        };
        let patch = |out: &mut Vec<u8>, at: usize| -> Result<()> {
            let len = u32::try_from(out.len() - at).map_err(|_| Error::TooLarge("column"))?;
            out.get_mut(at - 4..at)
                .ok_or(Error::Corrupt("column header"))?
                .copy_from_slice(&len.to_le_bytes());
            Ok(())
        };

        let at = col(out, COL_TS);
        if self.series {
            tscol::encode_runs(&self.ts, &mut self.scratch, out);
        } else {
            tscol::encode(&self.ts, &mut self.scratch, out);
        }
        patch(out, at)?;
        let at = col(out, COL_SOURCE);
        intcol::encode(&self.source, out);
        patch(out, at)?;
        let at = col(out, COL_SEVERITY);
        intcol::encode(&self.severity, out);
        patch(out, at)?;
        let at = col(out, COL_TBODY);
        let templated = match &mut self.templates {
            Some(t) => t.encode(&self.lens, &self.body, codec, codecs, out)?,
            None => false,
        };
        if !templated {
            if let Some(id) = out.get_mut(at - 5) {
                *id = COL_BODY;
            }
            bytescol::encode(&self.lens, &self.body, codec, codecs, out)?;
        }
        patch(out, at)?;
        if !self.fields_col.is_empty() {
            let at = col(out, COL_FIELDS);
            out.extend_from_slice(&self.fields_col);
            patch(out, at)?;
        }
        if !self.words_col.is_empty() {
            let at = col(out, COL_WORD_CLASSES);
            out.extend_from_slice(&self.words_col);
            patch(out, at)?;
        }

        let crc = bytesum::crc32c(out.get(start..).unwrap_or(&[]));
        out.extend_from_slice(&crc.to_le_bytes());

        self.ts.clear();
        self.source.clear();
        self.severity.clear();
        self.lens.clear();
        self.body.clear();
        self.last_summary.clear();
        self.summary.finish(&mut self.last_summary);
        Ok(meta)
    }

    /// Summary entry (rows per source and severity) of the block the last
    /// [`BlockBuilder::finish`] wrote; pass it to
    /// [`crate::FileWriter::add_block_with`].
    pub fn summary(&self) -> &[u8] {
        &self.last_summary
    }

    /// Index entry (field statistics and value sets, token set) of the block
    /// the last [`BlockBuilder::finish`] wrote (see [`crate::fields`]). A
    /// block with neither fields nor tokens has a 2-byte entry.
    pub fn index_entry(&self) -> &[u8] {
        &self.last_index
    }

    /// `(key, value hash)` of the id fields of the last finished block.
    pub fn ids(&self) -> &[(u32, u64)] {
        self.fields.ids()
    }

    /// Distinct token hashes of the last finished block's log lines (empty
    /// without a token set).
    pub fn token_hashes(&self) -> &[u64] {
        self.fields.token_hashes()
    }
}

/// Column slices of a verified block.
#[derive(Debug, Default, Clone, Copy)]
struct Parts<'a> {
    meta: BlockMeta,
    ts: &'a [u8],
    source: &'a [u8],
    severity: &'a [u8],
    body: &'a [u8],
    fields: &'a [u8],
    words: &'a [u8],
    templated: bool,
    series: bool,
}

/// Reads a block's header without verifying its checksum.
pub fn read_meta(block: &[u8]) -> Result<BlockMeta> {
    read_header(block).map(|(m, _)| m)
}

/// Whether an encoded block is series-ordered (see the module docs).
pub fn is_series(block: &[u8]) -> Result<bool> {
    read_header(block).map(|(_, s)| s)
}

fn read_header(block: &[u8]) -> Result<(BlockMeta, bool)> {
    let mut c = Cursor::new(block);
    if c.array::<4>()? != MAGIC {
        return Err(Error::Corrupt("bad block magic"));
    }
    let v = c.u8()?;
    if v != VERSION && v != VERSION_SERIES {
        return Err(Error::UnsupportedVersion(v));
    }
    let rows = c.u32()?;
    if rows as usize > MAX_ROWS {
        return Err(Error::Corrupt("row count above limit"));
    }
    let meta = BlockMeta { rows, min_ts: c.u64()?, max_ts: c.u64()? };
    if meta.min_ts > meta.max_ts {
        return Err(Error::Corrupt("min_ts above max_ts"));
    }
    Ok((meta, v == VERSION_SERIES))
}

fn parts(block: &[u8]) -> Result<Parts<'_>> {
    let body_len = block.len().checked_sub(4).ok_or(Error::Corrupt("block too short"))?;
    let (data, crc) = block.split_at(body_len);
    let mut crc_bytes = [0u8; 4];
    crc_bytes.copy_from_slice(crc);
    if bytesum::crc32c(data) != u32::from_le_bytes(crc_bytes) {
        return Err(Error::Checksum);
    }
    let (meta, series) = read_header(data)?;
    let mut c = Cursor::new(data.get(HEADER_LEN - 1..).ok_or(Error::Corrupt("block header"))?);
    let ncols = c.u8()?;
    let mut p = Parts { meta, series, ..Parts::default() };
    let mut seen = 0u8;
    for _ in 0..ncols {
        let id = c.u8()?;
        let len = c.u32()? as usize;
        let bytes = c.bytes(len)?;
        match id {
            COL_TS => p.ts = bytes,
            COL_SOURCE => p.source = bytes,
            COL_SEVERITY => p.severity = bytes,
            COL_BODY => p.body = bytes,
            COL_TBODY => {
                p.body = bytes;
                p.templated = true;
            }
            COL_FIELDS => p.fields = bytes,
            COL_WORDS | COL_WORD_CLASSES => {
                p.words = bytes;
                continue;
            }
            _ => continue,
        }
        seen |= 1 << id;
    }
    let base = (1 << COL_TS) | (1 << COL_SOURCE) | (1 << COL_SEVERITY);
    let seen = seen & !(1 << COL_FIELDS);
    if seen != base | (1 << COL_BODY) && seen != base | (1 << COL_TBODY) {
        return Err(Error::Corrupt("block is missing a column"));
    }
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in block"));
    }
    Ok(p)
}

/// Calls `f(id, offset, bytes)` for each column of an encoded block, in
/// block order, without verifying its checksum (see [`crate::colmap`]).
pub fn for_each_column(block: &[u8], mut f: impl FnMut(u8, usize, &[u8])) -> Result<()> {
    let data = block.get(..block.len().saturating_sub(4)).ok_or(Error::Corrupt("block too short"))?;
    read_meta(data)?;
    let mut c = Cursor::new(data.get(HEADER_LEN - 1..).ok_or(Error::Corrupt("block header"))?);
    let ncols = c.u8()?;
    for _ in 0..ncols {
        let id = c.u8()?;
        let len = c.u32()? as usize;
        let at = data.len() - c.remaining().len();
        f(id, at, c.bytes(len)?);
    }
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in block"));
    }
    Ok(())
}

/// Index of the first row with timestamp `>= target` (or the row count).
/// Decodes only frame heads and one frame of the timestamp column.
pub fn seek(block: &[u8], target: u64, scratch: &mut TsScratch) -> Result<usize> {
    let p = parts(block)?;
    if p.series {
        return Err(Error::Corrupt("seek in a series-ordered block"));
    }
    if target <= p.meta.min_ts {
        return Ok(0);
    }
    if target > p.meta.max_ts {
        return Ok(p.meta.rows as usize);
    }
    tscol::seek(p.ts, p.meta.rows as usize, target, scratch)
}

/// A decoded block. Reuse one per reader: `decode` keeps buffer capacity, so
/// decoding block after block does not allocate after warm-up.
#[derive(Debug, Default)]
pub struct DecodedBlock {
    meta: BlockMeta,
    cols: Option<Columns>,
    ts: Vec<u64>,
    source: Vec<u64>,
    severity: Vec<u64>,
    offs: Vec<u64>,
    body: Vec<u8>,
    scratch: TsScratch,
    templates: TemplateDecoder,
    fields: DecodedFields,
    /// Where the body column sits in the last decoded block, its length, and
    /// whether it is templated.
    body_at: (usize, usize, usize, bool),
    /// Where the field column sits in the last decoded block, and its
    /// length (0 if none).
    fields_at: (usize, usize),
    /// The same for the word index column.
    words_at: (usize, usize),
    /// Series-ordered (version 2).
    series: bool,
    /// For series-ordered blocks, where each run of rows in timestamp order
    /// ends (exclusive), computed on decode.
    runs: Vec<u32>,
}

impl DecodedBlock {
    /// Creates an empty decoded block.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies and decodes `block`, only the columns in `cols`.
    pub fn decode(&mut self, block: &[u8], cols: Columns, codecs: &mut Codecs) -> Result<()> {
        self.cols = None;
        let p = parts(block)?;
        let n = p.meta.rows as usize;
        let at = p.body.as_ptr() as usize - block.as_ptr() as usize;
        self.body_at = (at, p.body.len(), block.len(), p.templated);
        self.fields_at = match p.fields.is_empty() {
            true => (0, 0),
            false => (p.fields.as_ptr() as usize - block.as_ptr() as usize, p.fields.len()),
        };
        self.words_at = match p.words.is_empty() {
            true => (0, 0),
            false => (p.words.as_ptr() as usize - block.as_ptr() as usize, p.words.len()),
        };
        self.meta = p.meta;
        self.series = p.series;
        self.ts.clear();
        self.source.clear();
        self.severity.clear();
        self.offs.clear();
        self.body.clear();
        self.runs.clear();
        if cols.has(COL_TS) {
            match p.series {
                true => tscol::decode_runs(p.ts, n, &mut self.scratch, &mut self.ts, &mut self.runs)?,
                false => tscol::decode(p.ts, n, &mut self.scratch, &mut self.ts)?,
            }
            self.check_ts()?;
        }
        if cols.has(COL_SOURCE) {
            intcol::decode(&mut Cursor::new(p.source), n, &mut self.source)?;
            if self.source.iter().any(|&s| s > u64::from(u32::MAX)) {
                return Err(Error::Corrupt("source id above u32"));
            }
        }
        if cols.has(COL_SEVERITY) {
            intcol::decode(&mut Cursor::new(p.severity), n, &mut self.severity)?;
            if self.severity.iter().any(|&s| s > u64::from(u8::MAX)) {
                return Err(Error::Corrupt("severity above u8"));
            }
        }
        self.fields.clear();
        if cols.has(COL_FIELDS) && !p.fields.is_empty() {
            self.fields.decode(p.fields, n, codecs)?;
        }
        if cols.has(COL_BODY) && p.templated {
            self.templates.decode(p.body, n, codecs, &mut self.offs, &mut self.body, |_| true)?;
        } else if cols.has(COL_BODY) {
            bytescol::decode(&mut Cursor::new(p.body), n, codecs, &mut self.offs, &mut self.body)?;
            // Turn lengths into start offsets, plus one end offset.
            let mut off = 0u64;
            for v in self.offs.iter_mut() {
                let len = *v;
                *v = off;
                off += len;
            }
            self.offs.push(off);
        }
        self.cols = Some(cols);
        Ok(())
    }

    /// Decodes a block from columns read on their own (see
    /// [`crate::colmap`]), each already checked against its checksum:
    /// timestamps, sources and severities if given, and field columns in
    /// block order. `meta` comes from the file index. Bodies cannot be
    /// loaded afterwards; decode the whole block for those.
    #[allow(clippy::too_many_arguments)] // one per column, as the file's column map gives them
    pub fn decode_columns<'b>(
        &mut self,
        meta: BlockMeta,
        series: bool,
        ts: Option<&[u8]>,
        source: Option<&[u8]>,
        severity: Option<&[u8]>,
        fields: impl Iterator<Item = &'b [u8]>,
        codecs: &mut Codecs,
    ) -> Result<()> {
        self.cols = None;
        if meta.rows as usize > MAX_ROWS {
            return Err(Error::Corrupt("row count above limit"));
        }
        let n = meta.rows as usize;
        self.meta = meta;
        self.series = series;
        self.runs.clear();
        // No block buffer matches: later body and field loads refuse.
        self.body_at = (0, 0, usize::MAX, false);
        self.fields_at = (0, 0);
        self.words_at = (0, 0);
        self.ts.clear();
        self.source.clear();
        self.severity.clear();
        self.offs.clear();
        self.body.clear();
        let mut cols = Columns::NONE;
        if let Some(b) = ts {
            match series {
                true => tscol::decode_runs(b, n, &mut self.scratch, &mut self.ts, &mut self.runs)?,
                false => tscol::decode(b, n, &mut self.scratch, &mut self.ts)?,
            }
            self.check_ts()?;
            cols = cols.with(COL_TS);
        }
        if let Some(b) = source {
            intcol::decode(&mut Cursor::new(b), n, &mut self.source)?;
            if self.source.iter().any(|&s| s > u64::from(u32::MAX)) {
                return Err(Error::Corrupt("source id above u32"));
            }
            cols = cols.with(COL_SOURCE);
        }
        if let Some(b) = severity {
            intcol::decode(&mut Cursor::new(b), n, &mut self.severity)?;
            if self.severity.iter().any(|&s| s > u64::from(u8::MAX)) {
                return Err(Error::Corrupt("severity above u8"));
            }
            cols = cols.with(COL_SEVERITY);
        }
        self.fields.clear();
        for b in fields {
            self.fields.decode_one(b, n, codecs)?;
        }
        self.cols = Some(cols.with(COL_FIELDS));
        Ok(())
    }

    /// Checks the decoded timestamps against the header: first and last for
    /// a block in time order; smallest and largest, and the runs, for a
    /// series-ordered one.
    fn check_ts(&mut self) -> Result<()> {
        let meta = self.meta;
        if !self.series {
            if self.ts.first().is_some_and(|&t| t != meta.min_ts)
                || self.ts.last().is_some_and(|&t| t != meta.max_ts)
            {
                return Err(Error::Corrupt("timestamps do not match the index"));
            }
            return Ok(());
        }
        // Runs come from the column (tscol::decode_runs); each starts at
        // its smallest timestamp and ends at its largest.
        let mut from = 0usize;
        let (mut lo, mut hi) = (None::<u64>, None::<u64>);
        for &end in &self.runs {
            let (Some(&a), Some(&z)) = (self.ts.get(from), self.ts.get((end as usize).wrapping_sub(1)))
            else {
                return Err(Error::Corrupt("timestamp runs"));
            };
            lo = Some(lo.map_or(a, |l| l.min(a)));
            hi = Some(hi.map_or(z, |h| h.max(z)));
            from = end as usize;
        }
        if lo.is_some_and(|t| t != meta.min_ts) || hi.is_some_and(|t| t != meta.max_ts) {
            return Err(Error::Corrupt("timestamps do not match the index"));
        }
        Ok(())
    }

    /// Whether the last decoded block is series-ordered: its rows are in
    /// timestamp order only within each of [`DecodedBlock::runs`].
    pub fn is_series(&self) -> bool {
        self.series
    }

    /// Where each run of rows in timestamp order ends (exclusive), for a
    /// series-ordered block with timestamps decoded; empty otherwise (the
    /// whole block is one run).
    pub fn runs(&self) -> &[u32] {
        &self.runs
    }

    /// The word index column of `block` (after a [`DecodedBlock::decode`]
    /// of it), if it has one.
    pub fn words_column<'b>(&self, block: &'b [u8]) -> Option<&'b [u8]> {
        let (at, len) = self.words_at;
        (len > 0 && block.len() == self.body_at.2).then(|| block.get(at..at + len)).flatten()
    }

    /// Loads the field columns whose key `keep` accepts, after a
    /// [`DecodedBlock::decode`] of the same `block` without them.
    pub fn decode_fields_where(
        &mut self,
        block: &[u8],
        keep: impl Fn(u32) -> bool,
        codecs: &mut Codecs,
    ) -> Result<()> {
        if self.cols.is_none() || block.len() != self.body_at.2 {
            return Err(Error::Corrupt("not the decoded block"));
        }
        self.fields.clear();
        let (at, len) = self.fields_at;
        if len > 0 {
            let col = block.get(at..at + len).ok_or(Error::Corrupt("field column"))?;
            self.fields.decode_where(col, self.meta.rows as usize, codecs, keep)?;
        }
        Ok(())
    }

    /// Loads bodies after a [`DecodedBlock::decode`] of the same `block`
    /// without them: only rows in `range` and, if `source` is given, with
    /// that source id. Other rows read as empty. Templated bodies are rebuilt
    /// only for those rows; plain ones are decompressed whole.
    pub fn decode_bodies(
        &mut self,
        block: &[u8],
        range: core::ops::Range<usize>,
        source: Option<u32>,
        codecs: &mut Codecs,
    ) -> Result<()> {
        let src = core::mem::take(&mut self.source);
        let keep = |i: usize| range.contains(&i) && source.is_none_or(|s| src.get(i) == Some(&u64::from(s)));
        let r = self.decode_bodies_where(block, keep, codecs);
        self.source = src;
        r
    }

    /// Like [`DecodedBlock::decode_bodies`], for the rows where `keep` is
    /// true (templated blocks; plain ones are decompressed whole).
    pub fn decode_bodies_where(
        &mut self,
        block: &[u8],
        keep: impl Fn(usize) -> bool,
        codecs: &mut Codecs,
    ) -> Result<()> {
        let Some(cols) = self.cols else { return Err(Error::Corrupt("block not decoded")) };
        let (at, len, total, templated) = self.body_at;
        if block.len() != total {
            return Err(Error::Corrupt("not the decoded block"));
        }
        let col = block.get(at..at + len).ok_or(Error::Corrupt("body column"))?;
        let n = self.meta.rows as usize;
        self.cols = None;
        if templated {
            self.templates.decode(col, n, codecs, &mut self.offs, &mut self.body, keep)?;
        } else {
            bytescol::decode(&mut Cursor::new(col), n, codecs, &mut self.offs, &mut self.body)?;
            let mut off = 0u64;
            for v in self.offs.iter_mut() {
                let len = *v;
                *v = off;
                off += len;
            }
            self.offs.push(off);
        }
        self.cols = Some(cols.with(COL_BODY));
        Ok(())
    }

    /// After [`DecodedBlock::decode_bodies`] of a block that is not
    /// templated: all bodies back to back, and `rows + 1` start offsets.
    pub fn bodies(&self) -> Option<(&[u8], &[u64])> {
        let decoded = self.cols.is_some_and(|c| c.has(COL_BODY));
        (decoded && !self.body_at.3).then_some((self.body.as_slice(), self.offs.as_slice()))
    }

    /// Whether the last decoded block stores bodies as log templates.
    pub fn is_templated(&self) -> bool {
        self.body_at.3
    }

    /// For a templated block (see [`DecodedBlock::is_templated`]) after a
    /// [`DecodedBlock::decode`] of the same `block`: calls `f(row, measured)`
    /// for each row matching `pat`, without rebuilding lines. Does nothing
    /// for other blocks.
    pub fn template_matches(
        &mut self,
        block: &[u8],
        pat: &Pattern,
        codecs: &mut Codecs,
        f: impl FnMut(usize, Option<u64>),
    ) -> Result<()> {
        let (at, len, total, templated) = self.body_at;
        if !templated {
            return Ok(());
        }
        if block.len() != total || self.cols.is_none() {
            return Err(Error::Corrupt("not the decoded block"));
        }
        let col = block.get(at..at + len).ok_or(Error::Corrupt("body column"))?;
        self.templates.matches(col, self.meta.rows as usize, codecs, pat, f)
    }

    /// For a templated block (see [`DecodedBlock::is_templated`]) after a
    /// [`DecodedBlock::decode`] of the same `block`: prepares a text
    /// search that looks at templates first (see
    /// [`TemplateDecoder::text_rows`]). Returns `false`, doing nothing, for
    /// other blocks.
    pub fn text_prepare(&mut self, block: &[u8], codecs: &mut Codecs) -> Result<bool> {
        let (at, len, total, templated) = self.body_at;
        if !templated {
            return Ok(false);
        }
        if block.len() != total || self.cols.is_none() {
            return Err(Error::Corrupt("not the decoded block"));
        }
        let col = block.get(at..at + len).ok_or(Error::Corrupt("body column"))?;
        self.templates.text_prepare(col, self.meta.rows as usize, codecs)?;
        Ok(true)
    }

    /// After [`DecodedBlock::text_prepare`]: the rows of `cand` that surely
    /// contain `needle` (`hits`) and those to rebuild to tell (`unsure`).
    pub fn text_rows(
        &mut self,
        needle: &[u8],
        cand: &[u64],
        hits: &mut Vec<u64>,
        unsure: &mut Vec<u64>,
    ) -> Result<()> {
        self.templates.text_rows(needle, cand, hits, unsure)
    }

    /// Field columns (empty unless decoded with [`COL_FIELDS`]).
    pub fn fields(&self) -> &DecodedFields {
        &self.fields
    }

    /// Field columns, mutable (to remap key ids).
    pub fn fields_mut(&mut self) -> &mut DecodedFields {
        &mut self.fields
    }

    /// All decoded bodies back to back and `rows + 1` start offsets, plain
    /// or templated (rows not asked for read as empty).
    pub fn body_buffer(&self) -> Option<(&[u8], &[u64])> {
        let decoded = self.cols.is_some_and(|c| c.has(COL_BODY));
        decoded.then_some((self.body.as_slice(), self.offs.as_slice()))
    }

    /// Source id of every row (empty if not decoded).
    pub fn sources(&self) -> &[u64] {
        &self.source
    }

    /// Severity of every row (empty if not decoded).
    pub fn severities(&self) -> &[u64] {
        &self.severity
    }

    /// Severity of row `i` (0 if not decoded).
    pub fn severity(&self, i: usize) -> u8 {
        self.severity.get(i).copied().unwrap_or(0) as u8
    }

    /// Source id of row `i` (0 if not decoded).
    pub fn source(&self, i: usize) -> u32 {
        self.source.get(i).copied().unwrap_or(0) as u32
    }

    /// Replaces each source id with `remap[id]` (see
    /// [`crate::tables::build_remap`]). Used when reading a file adopted from
    /// another node. Fails if an id is missing from the map.
    pub fn remap_sources(&mut self, remap: &[u32]) -> Result<()> {
        for s in self.source.iter_mut() {
            match remap.get(*s as usize) {
                Some(&to) if to != crate::tables::UNMAPPED => *s = u64::from(to),
                _ => return Err(Error::Corrupt("source id not in the file's table")),
            }
        }
        Ok(())
    }

    /// Header of the decoded block.
    pub fn meta(&self) -> BlockMeta {
        self.meta
    }

    /// Number of rows.
    pub fn rows(&self) -> usize {
        if self.cols.is_some() { self.meta.rows as usize } else { 0 }
    }

    /// Decoded timestamps (empty if not requested).
    pub fn timestamps(&self) -> &[u64] {
        &self.ts
    }

    /// Body of row `i`, if bodies were decoded.
    pub fn body(&self, i: usize) -> Option<&[u8]> {
        let start = *self.offs.get(i)? as usize;
        let end = *self.offs.get(i + 1)? as usize;
        self.body.get(start..end)
    }

    /// Row `i`. Columns that were not decoded read as zero / empty.
    pub fn row(&self, i: usize) -> Option<Row<'_>> {
        if i >= self.rows() {
            return None;
        }
        Some(Row {
            ts: self.ts.get(i).copied().unwrap_or(0),
            source: self.source.get(i).copied().unwrap_or(0) as u32,
            severity: self.severity.get(i).copied().unwrap_or(0) as u8,
            body: self.body(i).unwrap_or(&[]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn build(rows: &[(u64, u32, u8, Vec<u8>)], codec: Codec) -> Vec<u8> {
        build_with(rows, codec, false)
    }

    fn build_with(rows: &[(u64, u32, u8, Vec<u8>)], codec: Codec, templates: bool) -> Vec<u8> {
        let mut b = BlockBuilder::new();
        b.set_templates(templates);
        for (ts, s, sev, body) in rows {
            b.push(*ts, *s, *sev, body).unwrap();
        }
        let mut out = Vec::new();
        b.finish(codec, &mut Codecs::new(), &mut out).unwrap();
        assert_eq!(b.rows(), 0);
        out
    }

    fn arb_rows() -> impl Strategy<Value = Vec<(u64, u32, u8, Vec<u8>)>> {
        proptest::collection::vec(
            (0u64..1_000_000, 0u32..50, 0u8..6, proptest::collection::vec(any::<u8>(), 0..40)),
            0..700,
        )
        .prop_map(|mut v| {
            v.sort_by_key(|r| r.0);
            v
        })
    }

    proptest! {
        #[test]
        fn round_trip(rows in arb_rows()) {
            for (codec, templates) in [(Codec::Lz4, false), (Codec::Zstd(3), false), (Codec::Zstd(3), true)] {
                let block = build_with(&rows, codec, templates);
                let mut d = DecodedBlock::new();
                d.decode(&block, Columns::ALL, &mut Codecs::new()).unwrap();
                prop_assert_eq!(d.rows(), rows.len());
                for (i, (ts, s, sev, body)) in rows.iter().enumerate() {
                    let r = d.row(i).unwrap();
                    prop_assert_eq!((r.ts, r.source, r.severity, r.body), (*ts, *s, *sev, body.as_slice()));
                }
            }
        }

        #[test]
        fn seek_matches_linear(rows in arb_rows(), target in 0u64..1_100_000) {
            let block = build(&rows, Codec::Lz4);
            let want = rows.partition_point(|r| r.0 < target);
            prop_assert_eq!(seek(&block, target, &mut TsScratch::new()).unwrap(), want);
        }

        #[test]
        fn any_flipped_byte_is_detected(rows in arb_rows(), pos: usize, bit in 0u8..8, templates: bool) {
            let mut block = build_with(&rows, Codec::Lz4, templates);
            let i = pos % block.len();
            block[i] ^= 1 << bit;
            let mut d = DecodedBlock::new();
            prop_assert!(d.decode(&block, Columns::ALL, &mut Codecs::new()).is_err());
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..500)) {
            let mut d = DecodedBlock::new();
            let _ = d.decode(&bytes, Columns::ALL, &mut Codecs::new());
            let _ = seek(&bytes, 5, &mut TsScratch::new());
        }
    }

    #[test]
    fn templated_blocks_are_smaller_and_exact() {
        let mut g = talus_testkit::LogGen::new(7, 20);
        let mut rows = Vec::new();
        let mut body = Vec::new();
        for _ in 0..16_384 {
            let r = g.next_into(&mut body);
            rows.push((r.ts, r.source, r.severity, body.clone()));
        }
        let plain = build_with(&rows, Codec::Zstd(3), false);
        let tmpl = build_with(&rows, Codec::Zstd(3), true);
        let mut d = DecodedBlock::new();
        d.decode(&tmpl, Columns::ALL, &mut Codecs::new()).unwrap();
        for (i, (ts, s, sev, body)) in rows.iter().enumerate() {
            let r = d.row(i).unwrap();
            assert_eq!((r.ts, r.source, r.severity, r.body), (*ts, *s, *sev, body.as_slice()));
        }
        assert!(tmpl.len() * 5 < plain.len() * 4, "templated {} vs plain {}", tmpl.len(), plain.len());
        println!("16Ki rows: plain zstd {} B, templated {} B", plain.len(), tmpl.len());
    }

    #[test]
    fn rejects_unsorted_rows() {
        let mut b = BlockBuilder::new();
        b.push(10, 0, 0, b"a").unwrap();
        assert_eq!(b.push(9, 0, 0, b"b"), Err(Error::Unsorted));
    }

    /// A builder whose last use failed half way is reused cleanly after
    /// `reset` (compaction and flush call it first).
    #[test]
    fn reset_drops_unfinished_rows() {
        let mut b = BlockBuilder::new();
        b.push(10, 0, 0, b"a").unwrap();
        b.field(1, crate::fields::Value::Str(b"x")).unwrap();
        b.reset();
        assert_eq!(b.rows(), 0);
        assert_eq!(b.body_bytes(), 0);
        b.push(5, 0, 0, b"b").unwrap();
        let mut out = Vec::new();
        b.finish(Codec::None, &mut Codecs::new(), &mut out).unwrap();
        let mut d = DecodedBlock::new();
        d.decode(&out, Columns::ALL, &mut Codecs::new()).unwrap();
        assert_eq!(d.rows(), 1);
        assert!(d.fields().columns().is_empty());
    }

    #[test]
    fn projection_decodes_only_requested_columns() {
        let block = build(&[(1, 2, 3, b"hello".to_vec()), (5, 2, 3, b"world".to_vec())], Codec::Lz4);
        let mut d = DecodedBlock::new();
        d.decode(&block, Columns::TS, &mut Codecs::new()).unwrap();
        assert_eq!(d.timestamps(), &[1, 5]);
        assert_eq!(d.row(1).unwrap().body, b"");
    }
}
