//! Data files: writing a sorted buffer out, and reading files back with
//! positioned reads (only the index, name tables and footer stay in memory).

use core::ops::Range;
use std::path::Path;

use talus_env::{Env, File, OpenMode};
use talus_format::fields::{BlockIndex, RawIter};
use talus_format::file::{self, FOOTER_LEN};
use talus_format::fuse::HashSet;
use talus_format::{BlockBuilder, Codec, Codecs, FileMeta, FileReader, FileTables, FileWriter, IndexEntry};

use crate::arena::{Arena, SourceDict};
use crate::error::{Error, Result};

/// Highest source or field key id a data file may use (bounds the
/// id-to-name tables).
const MAX_NAME_ID: u32 = 1 << 20;
const ABSENT: u32 = u32::MAX;

/// An id-to-name table loaded from a data file.
#[derive(Debug, Default)]
pub(crate) struct Names {
    bytes: Vec<u8>,
    /// By id: (offset, len) in `bytes`, or `ABSENT`.
    spans: Vec<(u32, u32)>,
}

impl Names {
    fn load<'a>(it: impl Iterator<Item = (u32, &'a [u8])>) -> Result<Self> {
        let mut n = Names::default();
        for (id, name) in it {
            if id >= MAX_NAME_ID {
                return Err(Error::Corrupt("name id too large"));
            }
            let at = id as usize;
            if n.spans.len() <= at {
                n.spans.resize(at + 1, (ABSENT, ABSENT));
            }
            let off = u32::try_from(n.bytes.len()).map_err(|_| Error::Corrupt("names"))?;
            n.bytes.extend_from_slice(name);
            if let Some(s) = n.spans.get_mut(at) {
                *s = (off, name.len() as u32);
            }
        }
        Ok(n)
    }

    /// Number of ids the table covers (ids are below this).
    pub fn ids(&self) -> usize {
        self.spans.len()
    }

    /// Name of `id` (empty if the table has no such id).
    #[inline]
    pub fn get(&self, id: u32) -> &[u8] {
        match self.spans.get(id as usize) {
            Some(&(off, len)) if off != ABSENT => {
                self.bytes.get(off as usize..off as usize + len as usize).unwrap_or_default()
            }
            _ => b"",
        }
    }

    /// Id of `name`.
    pub fn find(&self, name: &[u8]) -> Option<u32> {
        (0..self.spans.len() as u32)
            .find(|&id| self.spans.get(id as usize).is_some_and(|s| s.0 != ABSENT) && self.get(id) == name)
    }
}

/// Name of data file number `no`.
pub(crate) fn file_name(no: u64) -> String {
    format!("{no:020}.tsst")
}

/// Number of a data file name, if it is one.
pub(crate) fn parse_file_name(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".tsst")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// An open data file.
#[derive(Debug)]
pub(crate) struct DataFile<E: Env> {
    /// File number.
    pub no: u64,
    /// Size on disk.
    pub bytes: u64,
    file: E::File,
    pub meta: FileMeta,
    entries: Vec<IndexEntry>,
    sources: Names,
    pub fields: Names,
    /// Fields section: its file offset, where each block's entry starts in
    /// it (`blocks + 1` values), and the id sets.
    field_start: u64,
    field_offs: Vec<u32>,
    ids: Vec<u8>,
    /// Block summaries section (without its checksum) and each block's
    /// start in it, if the file has one.
    summaries: Vec<u8>,
    summary_at: Vec<u32>,
}

impl<E: Env> DataFile<E> {
    /// Opens a data file, reading and verifying its tail.
    pub fn open(env: &E, path: &Path, no: u64) -> Result<Self> {
        let file = env.open(path, OpenMode::Read)?;
        let len = file.len()?;
        let footer_at = len.checked_sub(FOOTER_LEN as u64).ok_or(Error::Corrupt("data file too short"))?;
        let mut footer = [0u8; FOOTER_LEN];
        file.read_exact_at(&mut footer, footer_at)?;
        let need = file::tail_len(&footer)?;
        let base = len.checked_sub(need).ok_or(Error::Corrupt("data file tail"))?;
        let mut tail = vec![0u8; usize::try_from(need).map_err(|_| Error::Corrupt("data file tail"))?];
        file.read_exact_at(&mut tail, base)?;
        let r = FileReader::open_tail(&tail, base)?;
        let meta = r.meta();
        let entries =
            (0..meta.blocks as usize).map(|i| r.entry(i)).collect::<talus_format::Result<Vec<_>>>()?;
        let sources = Names::load(r.tables().sources.iter())?;
        let fields = Names::load(r.tables().fields.iter())?;
        let (mut field_start, mut field_offs, mut ids) = (0, Vec::new(), Vec::new());
        if let Some(sec) = r.fields() {
            field_start = sec.start;
            let (chunks, _) = sec.offsets().as_chunks::<4>();
            field_offs.extend(chunks.iter().map(|c| u32::from_le_bytes(*c)));
            ids.extend_from_slice(sec.ids());
        }
        let (mut summaries, mut summary_at) = (Vec::new(), Vec::new());
        if let Some(sec) = r.summaries() {
            talus_format::summary::split(sec, meta.blocks as usize, &mut summary_at)?;
            summaries.extend_from_slice(sec.get(..sec.len().saturating_sub(4)).unwrap_or_default());
        }
        Ok(Self {
            no,
            bytes: len,
            file,
            meta,
            entries,
            sources,
            fields,
            field_start,
            field_offs,
            ids,
            summaries,
            summary_at,
        })
    }

    /// Blocks that may hold rows with `start <= ts < end`.
    pub fn blocks_in_range(&self, start: u64, end: u64) -> Range<usize> {
        if start >= end || end <= self.meta.min_ts || start > self.meta.max_ts {
            return 0..0;
        }
        let first = self.entries.partition_point(|e| e.meta.max_ts < start);
        let last = self.entries.partition_point(|e| e.meta.min_ts < end);
        first..last.max(first)
    }

    /// Index summary of block `i`.
    pub fn block_meta(&self, i: usize) -> Option<talus_format::BlockMeta> {
        self.entries.get(i).map(|e| e.meta)
    }

    /// Calls `f(source, severity, rows)` for each (source, severity) pair in
    /// block `i`. Returns `false` (calling nothing) if the block has no
    /// summary.
    pub fn block_summary(&self, i: usize, f: impl FnMut(u32, u8, u64)) -> Result<bool> {
        let (Some(&a), Some(&b)) = (self.summary_at.get(i), self.summary_at.get(i + 1)) else {
            return Ok(false);
        };
        let entry = self.summaries.get(a as usize..b as usize).ok_or(Error::Corrupt("block summary"))?;
        Ok(talus_format::summary::for_each(entry, f)?)
    }

    /// Number of blocks.
    pub fn blocks(&self) -> usize {
        self.entries.len()
    }

    /// Number of source ids the file's table covers (ids are below this).
    pub fn source_ids(&self) -> usize {
        self.sources.ids()
    }

    /// Reads, checks and parses block `i`'s index entry into `bi`; returns
    /// `false` if the file has no fields section. Reads the entries of
    /// several blocks of `range` around `i` at once into `w` (in the
    /// direction of the scan), so a scan that checks many blocks does one
    /// read per few hundred entries rather than one per block.
    pub fn read_index_in(
        &self,
        i: usize,
        range: Range<usize>,
        rev: bool,
        w: &mut IndexWindow,
        bi: &mut BlockIndex,
    ) -> Result<bool> {
        let off = |k: usize| self.field_offs.get(k).copied();
        let (Some(a), Some(b)) = (off(i), off(i + 1)) else {
            return Ok(false);
        };
        if !(w.lo <= i && i < w.hi) {
            let (mut lo, mut hi) = (i, i + 1);
            let fits = |lo: usize, hi: usize| match (off(lo), off(hi)) {
                (Some(x), Some(y)) => y.saturating_sub(x) <= INDEX_WINDOW,
                _ => false,
            };
            if rev {
                while lo > range.start && fits(lo - 1, hi) {
                    lo -= 1;
                }
            } else {
                while hi < range.end && fits(lo, hi + 1) {
                    hi += 1;
                }
            }
            let (Some(x), Some(y)) = (off(lo), off(hi)) else { return Ok(false) };
            let len = y.checked_sub(x).ok_or(Error::Corrupt("index entry"))? as usize;
            w.buf.clear();
            w.buf.resize(len, 0);
            self.file.read_exact_at(&mut w.buf, self.field_start + u64::from(x))?;
            (w.lo, w.hi, w.base) = (lo, hi, x);
        }
        let at = a.checked_sub(w.base).ok_or(Error::Corrupt("index entry"))? as usize;
        let end = b.checked_sub(w.base).ok_or(Error::Corrupt("index entry"))? as usize;
        let entry = w.buf.get(at..end).ok_or(Error::Corrupt("index entry"))?;
        let body = file::check_entry(entry)?;
        bi.buf.clear();
        bi.buf.extend_from_slice(body);
        bi.parse()?;
        Ok(true)
    }

    /// Set of every value of id field `key` in the file, if stored.
    pub fn id_set(&self, key: u32) -> Option<HashSet<'_>> {
        let mut found = None;
        let _ = file::for_each_id(&self.ids, |k, set| {
            if k == key {
                found = Some(set);
            }
        });
        found
    }

    /// Reads block `i` into `buf`.
    pub fn read_block(&self, i: usize, buf: &mut Vec<u8>) -> Result<()> {
        let e = self.entries.get(i).ok_or(Error::Corrupt("block number"))?;
        buf.clear();
        buf.resize(e.len as usize, 0);
        self.file.read_exact_at(buf, e.offset)?;
        Ok(())
    }

    /// Name of source `id` (empty if the file has no such id).
    #[inline]
    pub fn source_name(&self, id: u32) -> &[u8] {
        self.sources.get(id)
    }

    /// Id of the source named `name` in this file.
    pub fn source_id(&self, name: &[u8]) -> Option<u32> {
        self.sources.find(name)
    }
}

/// Most bytes of index entries [`DataFile::read_index_in`] reads at once.
const INDEX_WINDOW: u32 = 256 << 10;

/// Index entries of a run of blocks of one file, read at once.
#[derive(Debug, Default)]
pub(crate) struct IndexWindow {
    buf: Vec<u8>,
    /// Blocks `lo..hi` are in `buf`, which starts at section offset `base`.
    lo: usize,
    hi: usize,
    base: u32,
}

impl IndexWindow {
    /// Forgets the window (before reading another file).
    pub(crate) fn reset(&mut self) {
        (self.lo, self.hi) = (0, 0);
    }
}

/// Reusable buffers for writing data files.
#[derive(Debug, Default)]
pub(crate) struct FlushScratch {
    order: Vec<(u64, u32)>,
    builder: BlockBuilder,
    block: Vec<u8>,
    pub file: Vec<u8>,
    codecs: Codecs,
    keys: SourceDict,
    id_keys: Vec<u32>,
}

/// How data files are written.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WriteOpts<'a> {
    pub codec: Codec,
    pub block_rows: usize,
    /// Build token sets of log lines.
    pub tokens: bool,
    /// Fields whose values go into file-level id sets.
    pub id_fields: &'a [&'a str],
}

/// Interns field `key` into `keys`, telling `builder` if it is an id field.
pub(crate) fn intern_key(
    keys: &mut SourceDict,
    id_keys: &mut Vec<u32>,
    builder: &mut BlockBuilder,
    id_fields: &[&str],
    key: &[u8],
) -> Result<u32> {
    let before = keys.len();
    let id = keys.intern(key)?;
    if keys.len() > before && id_fields.iter().any(|f| f.as_bytes() == key) {
        id_keys.push(id);
        builder.set_id_keys(id_keys);
    }
    Ok(id)
}

/// Sorts a buffer by time and encodes it as a data file into `scratch.file`.
pub(crate) fn encode(
    arena: &Arena,
    o: WriteOpts<'_>,
    file_seq: u64,
    scratch: &mut FlushScratch,
) -> Result<FileMeta> {
    let (codec, block_rows) = (o.codec, o.block_rows);
    let FlushScratch { order, builder, block, file, codecs, keys, id_keys } = scratch;
    keys.clear();
    id_keys.clear();
    builder.reset();
    builder.set_id_keys(&[]);
    builder.set_tokens(o.tokens);
    order.clear();
    order.extend(arena.timestamps().iter().enumerate().map(|(i, &ts)| (ts, i as u32)));
    // (ts, arrival) keys are unique, so the unstable sort is deterministic and
    // keeps arrival order for equal timestamps.
    order.sort_unstable();
    file.clear();
    let mut w = FileWriter::new(&mut *file);
    for &(_, i) in order.iter() {
        let r = arena.row(i as usize).ok_or(Error::Corrupt("buffer row"))?;
        builder.push(r.ts, r.source, r.severity, r.body)?;
        for (k, v) in RawIter::new(r.fields) {
            let id = intern_key(keys, id_keys, builder, o.id_fields, k)?;
            builder.field(id, v)?;
        }
        if builder.rows() >= block_rows || builder.body_bytes() >= (1 << 20) {
            block.clear();
            builder.finish(codec, codecs, block)?;
            w.add_built(block, builder)?;
        }
    }
    if builder.rows() > 0 {
        block.clear();
        builder.finish(codec, codecs, block)?;
        w.add_built(block, builder)?;
    }
    let dict = arena.dict();
    let sources: Vec<(u32, &[u8])> =
        (0..dict.len() as u32).map(|id| (id, dict.get(id).unwrap_or_default())).collect();
    let fields: Vec<(u32, &[u8])> =
        (0..keys.len() as u32).map(|id| (id, keys.get(id).unwrap_or_default())).collect();
    let tables = FileTables { file_seq, sources: &sources, fields: &fields, ..FileTables::default() };
    let (_, meta) = w.finish_with(&tables)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_parse() {
        assert_eq!(parse_file_name(&file_name(42)), Some(42));
        assert_eq!(parse_file_name("42.tsst"), None);
        assert_eq!(parse_file_name("0000000000000000004x.tsst"), None);
        assert_eq!(parse_file_name("00000000000000000042.tmp"), None);
    }
}
