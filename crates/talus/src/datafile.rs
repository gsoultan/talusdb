//! Data files: writing a sorted buffer out, and reading files back with
//! positioned reads (only the index, name tables and footer stay in memory).

use core::ops::Range;
use std::path::Path;

use talus_env::{Env, File, OpenMode};
use talus_format::file::{self, FOOTER_LEN};
use talus_format::{BlockBuilder, Codec, Codecs, FileMeta, FileReader, FileTables, FileWriter, IndexEntry};

use crate::arena::Arena;
use crate::error::{Error, Result};

/// Highest source id a data file may use (bounds the id-to-name table).
const MAX_SOURCE_ID: u32 = 1 << 20;
const ABSENT: u32 = u32::MAX;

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
    names: Vec<u8>,
    /// By source id: (offset, len) in `names`, or `ABSENT`.
    spans: Vec<(u32, u32)>,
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
        let (mut names, mut spans) = (Vec::new(), Vec::new());
        for (id, name) in r.tables().sources.iter() {
            if id >= MAX_SOURCE_ID {
                return Err(Error::Corrupt("source id too large"));
            }
            let at = id as usize;
            if spans.len() <= at {
                spans.resize(at + 1, (ABSENT, ABSENT));
            }
            let off = u32::try_from(names.len()).map_err(|_| Error::Corrupt("source names"))?;
            names.extend_from_slice(name);
            if let Some(s) = spans.get_mut(at) {
                *s = (off, name.len() as u32);
            }
        }
        let (mut summaries, mut summary_at) = (Vec::new(), Vec::new());
        if let Some(sec) = r.summaries() {
            talus_format::summary::split(sec, meta.blocks as usize, &mut summary_at)?;
            summaries.extend_from_slice(sec.get(..sec.len().saturating_sub(4)).unwrap_or_default());
        }
        Ok(Self { no, bytes: len, file, meta, entries, names, spans, summaries, summary_at })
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
        self.spans.len()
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
        match self.spans.get(id as usize) {
            Some(&(off, len)) if off != ABSENT => {
                self.names.get(off as usize..off as usize + len as usize).unwrap_or_default()
            }
            _ => b"",
        }
    }

    /// Id of the source named `name` in this file.
    pub fn source_id(&self, name: &[u8]) -> Option<u32> {
        (0..self.spans.len() as u32).find(|&id| {
            self.spans.get(id as usize).is_some_and(|s| s.0 != ABSENT) && self.source_name(id) == name
        })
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
}

/// Sorts a buffer by time and encodes it as a data file into `scratch.file`.
pub(crate) fn encode(
    arena: &Arena,
    codec: Codec,
    block_rows: usize,
    file_seq: u64,
    scratch: &mut FlushScratch,
) -> Result<FileMeta> {
    let FlushScratch { order, builder, block, file, codecs } = scratch;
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
        if builder.rows() >= block_rows || builder.body_bytes() >= (1 << 20) {
            block.clear();
            builder.finish(codec, codecs, block)?;
            w.add_block_with(block, builder.summary())?;
        }
    }
    if builder.rows() > 0 {
        block.clear();
        builder.finish(codec, codecs, block)?;
        w.add_block_with(block, builder.summary())?;
    }
    let dict = arena.dict();
    let sources: Vec<(u32, &[u8])> =
        (0..dict.len() as u32).map(|id| (id, dict.get(id).unwrap_or_default())).collect();
    let tables = FileTables { file_seq, sources: &sources, ..FileTables::default() };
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
