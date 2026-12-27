//! Data files: writing a sorted buffer out, and reading files back with
//! positioned reads (only the index, name tables and footer stay in memory).

use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use talus_env::{Env, File};
use talus_format::DecodedBlock;
use talus_format::block::{COL_FIELDS, COL_SEVERITY, COL_SOURCE, COL_TS, COL_WORDS, Columns, is_word_index};
use talus_format::colmap::{self, ColRange, ColumnMap};
use talus_format::fields::{BlockIndex, RawIter};
use talus_format::file::{self, FOOTER_LEN};
use talus_format::lookup::{self, Lookup};
use talus_format::{BlockBuilder, Codec, Codecs, FileMeta, FileReader, FileTables, FileWriter, IndexEntry};

use crate::arena::{Arena, SourceDict};
use crate::db::lock;
use crate::error::{Error, Result};
use crate::handles::{Handle, Handles};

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
    handles: Arc<Handles<E>>,
    handle: Arc<Handle<E::File>>,
    pub meta: FileMeta,
    entries: Vec<IndexEntry>,
    sources: Names,
    pub fields: Names,
    /// Fields section: its file offset, where each block's entry starts in
    /// it (`blocks + 1` values), and the id sets of files from before
    /// lookup sections.
    field_start: u64,
    field_offs: Vec<u32>,
    ids: Vec<u8>,
    /// Where the file's sets of id values and words are.
    lookup: Option<Lookup>,
    /// Block summaries section (without its checksum) and each block's
    /// start in it, if the file has one.
    summaries: Vec<u8>,
    summary_at: Vec<u32>,
    /// Where each column of each block lies, if the file says.
    colmap: Option<ColumnMap>,
    /// Series files: each block's lane ([`talus_format::file::Lanes`]),
    /// the largest timestamp up to each block, and the smallest from each
    /// block on. Empty for files in time order (one lane).
    lane: Vec<u16>,
    lanes: usize,
    max_upto: Vec<u64>,
    min_from: Vec<u64>,
    /// Blocks found damaged since open.
    damage: Mutex<BTreeMap<usize, Damage>>,
    /// Set once compaction could not read the file, so it is left alone.
    unreadable: AtomicBool,
}

/// What was found wrong with one block.
#[derive(Debug, Clone, Copy)]
struct Damage {
    error: Error,
    /// The rows cannot be read (not just the index entry).
    rows_lost: bool,
}

/// Wanted column ranges closer than this are fetched in one read.
const COLUMN_GAP: u32 = 8 << 10;

/// The run of wanted columns with small gaps that starts at `got[k]`: its
/// first column, where it ends in the block, and the index after it.
fn column_run(got: &[(ColRange, usize)], k: usize) -> Option<(ColRange, u32, usize)> {
    let &(first, _) = got.get(k)?;
    let mut end = first.off + first.len;
    let mut j = k + 1;
    while let Some(&(r, _)) = got.get(j) {
        if r.off.saturating_sub(end) > COLUMN_GAP {
            break;
        }
        end = r.off + r.len;
        j += 1;
    }
    Some((first, end, j))
}

/// Whether a query that reads `cols`, and the fields `keep` accepts, reads
/// column `r`.
fn wanted(r: &ColRange, cols: Columns, keep: Option<&impl Fn(u32) -> bool>) -> bool {
    match r.col {
        COL_FIELDS => keep.is_some_and(|keep| keep(r.key)),
        c if is_word_index(c) => cols.has(COL_WORDS),
        c => cols.has(c),
    }
}

impl<E: Env> Drop for DataFile<E> {
    fn drop(&mut self) {
        self.handles.forget(&self.handle);
    }
}

impl<E: Env> DataFile<E> {
    /// Opens a data file, reading and verifying its tail.
    pub fn open(handles: &Arc<Handles<E>>, path: &Path, no: u64) -> Result<Self> {
        let handle = handles.handle(path.to_path_buf());
        // Not kept if the tail turns out to be damaged.
        let file = handles.file(&handle)?;
        Self::load(&file, handles, &handle, no).inspect_err(|_| handles.forget(&handle))
    }

    fn file(&self) -> Result<Arc<E::File>> {
        self.handles.file(&self.handle)
    }

    /// Whether the file has rows that may lie in `start..end`.
    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.meta.max_ts >= start && self.meta.min_ts < end
    }

    /// Lets the file be closed when it has not been read for a while, after
    /// [`DataFile::pin`].
    pub fn unpin(&self) {
        self.handles.unpin(&self.handle);
    }

    /// Keeps the file readable for those still using it once it is deleted.
    pub fn pin(&self) -> Result<()> {
        self.handles.pin(&self.handle)
    }

    fn load(
        file: &E::File,
        handles: &Arc<Handles<E>>,
        handle: &Arc<Handle<E::File>>,
        no: u64,
    ) -> Result<Self> {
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
        let mut lookup = None;
        let colmap = match meta.colmap {
            false => None,
            true => {
                let end = r.blocks_end();
                let mut trailer = [0u8; 8];
                file.read_exact_at(&mut trailer, end.checked_sub(8).ok_or(Error::Corrupt("column map"))?)?;
                let len = colmap::section_len(trailer);
                let at = end.checked_sub(len).ok_or(Error::Corrupt("column map"))?;
                let mut sec = vec![0u8; usize::try_from(len).map_err(|_| Error::Corrupt("column map"))?];
                file.read_exact_at(&mut sec, at)?;
                let map = r.open_column_map(&sec)?;
                if meta.lookup {
                    let bad = Error::Corrupt("lookup section");
                    file.read_exact_at(&mut trailer, at.checked_sub(8).ok_or(bad)?)?;
                    let len = lookup::directory_len(trailer);
                    sec.clear();
                    sec.resize(usize::try_from(len.min(at)).map_err(|_| bad)?, 0);
                    file.read_exact_at(&mut sec, at.checked_sub(len).ok_or(bad)?)?;
                    let l = Lookup::parse(&sec, at)?;
                    r.check_lookup(&l)?;
                    lookup = Some(l);
                }
                Some(map)
            }
        };
        let (mut summaries, mut summary_at) = (Vec::new(), Vec::new());
        if let Some(sec) = r.summaries() {
            talus_format::summary::split(sec, meta.blocks as usize, &mut summary_at)?;
            summaries.extend_from_slice(sec.get(..sec.len().saturating_sub(4)).unwrap_or_default());
        }
        let (mut lane, mut max_upto, mut min_from) = (Vec::new(), Vec::new(), Vec::new());
        let mut lanes = 1;
        if meta.series {
            let mut l = talus_format::file::Lanes::default();
            for e in &entries {
                lane.push(l.place(e.meta.min_ts, e.meta.max_ts)?);
                let m = max_upto.last().copied().unwrap_or(0);
                max_upto.push(m.max(e.meta.max_ts));
            }
            min_from.resize(entries.len(), u64::MAX);
            let mut m = u64::MAX;
            for (slot, e) in min_from.iter_mut().zip(&entries).rev() {
                m = m.min(e.meta.min_ts);
                *slot = m;
            }
            lanes = l.len().max(1);
        }
        Ok(Self {
            lane,
            lanes,
            max_upto,
            min_from,
            no,
            bytes: len,
            handles: Arc::clone(handles),
            handle: Arc::clone(handle),
            meta,
            entries,
            sources,
            fields,
            field_start,
            field_offs,
            ids,
            lookup,
            summaries,
            summary_at,
            colmap,
            damage: Mutex::new(BTreeMap::new()),
            unreadable: AtomicBool::new(false),
        })
    }

    /// Records that reading block `b` (or, unless `rows_lost`, only its
    /// index entry) failed with `e`. Returns `Ok` if the caller should go on
    /// without it: `e` means damage, and `skip` is on.
    pub fn damaged(&self, b: usize, e: Error, rows_lost: bool, skip: bool) -> Result<()> {
        if !e.is_damage() {
            return Err(e);
        }
        let mut g = lock(&self.damage);
        let d = g.entry(b).or_insert(Damage { error: e, rows_lost });
        d.rows_lost |= rows_lost;
        if skip { Ok(()) } else { Err(e) }
    }

    /// Records that compaction could not read block `b`.
    pub fn unreadable(&self, b: usize, e: Error) {
        let _ = self.damaged(b, e, true, true);
        self.unreadable.store(true, Ordering::Relaxed);
    }

    /// Whether compaction may use the file: rewriting a damaged one would
    /// drop the rows that cannot be read, for good.
    pub fn intact(&self) -> bool {
        !self.unreadable.load(Ordering::Relaxed) && lock(&self.damage).is_empty()
    }

    /// The first error found, the number of damaged blocks, and the rows
    /// that cannot be read; `None` if no damage was found.
    pub fn damage(&self) -> Option<(Error, u64, u64)> {
        let g = lock(&self.damage);
        let first = g.values().next()?.error;
        let lost = g.iter().filter(|(_, d)| d.rows_lost);
        let rows = lost.map(|(&b, _)| self.block_meta(b).map_or(0, |m| u64::from(m.rows))).sum();
        Some((first, g.len() as u64, rows))
    }

    /// Blocks that may hold rows with `start <= ts < end`.
    pub fn blocks_in_range(&self, start: u64, end: u64) -> Range<usize> {
        if start >= end || end <= self.meta.min_ts || start > self.meta.max_ts {
            return 0..0;
        }
        if self.meta.series {
            // Blocks overlap, but stretches of them follow each other.
            let first = self.max_upto.partition_point(|&t| t < start);
            let last = self.min_from.partition_point(|&t| t < end);
            return first..last.max(first);
        }
        let first = self.entries.partition_point(|e| e.meta.max_ts < start);
        let last = self.entries.partition_point(|e| e.meta.min_ts < end);
        first..last.max(first)
    }

    /// Lanes of blocks in time order: 1 unless the file is series-ordered
    /// ([`talus_format::file::Lanes`]).
    pub fn lanes(&self) -> usize {
        self.lanes
    }

    /// Lane of block `b`.
    pub fn lane_of(&self, b: usize) -> usize {
        self.lane.get(b).map_or(0, |&l| usize::from(l))
    }

    /// Whether block `b` may hold rows with `start <= ts < end`.
    pub fn block_overlaps(&self, b: usize, start: u64, end: u64) -> bool {
        self.entries.get(b).is_some_and(|e| e.meta.max_ts >= start && e.meta.min_ts < end)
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
            self.file()?.read_exact_at(&mut w.buf, self.field_start + u64::from(x))?;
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

    /// Asks the system to fetch block `i`'s index entry, without waiting.
    pub fn will_read_index(&self, i: usize) {
        if let (Some(&a), Some(&b), Ok(f)) = (self.field_offs.get(i), self.field_offs.get(i + 1), self.file())
        {
            f.will_read(self.field_start + u64::from(a), u64::from(b.saturating_sub(a)));
        }
    }

    /// Whether the file may hold a string value with hash `h` in field
    /// `key`, or (key `None`) a word with that hash in its log lines. False
    /// only if it does not. Reads one page of the file, into `page`.
    pub fn may_hold(&self, key: Option<u32>, h: u64, page: &mut Vec<u8>) -> bool {
        let set = key.map_or(lookup::TOKENS, lookup::field_set);
        if let Some((at, len)) = self.lookup.as_ref().and_then(|l| l.page(set, h)) {
            page.clear();
            page.resize(len, 0);
            // A page that cannot be read rules nothing out: the blocks are
            // then checked one by one.
            let read = self.file().and_then(|f| Ok(f.read_exact_at(page, at)?));
            return read.is_err() || lookup::page_has(page, h).unwrap_or(true);
        }
        let mut may = true;
        if let Some(key) = key {
            let _ = file::for_each_id(&self.ids, |k, set| may &= k != key || set.contains(h));
        }
        may
    }

    /// Reads the columns of block `i` that `want` accepts into `buf`
    /// and verifies each against its checksum.
    /// `got` receives each column read and where it starts in `buf`, in
    /// block order. Columns close together are fetched in one read.
    /// Returns `false` (reading nothing) if the file has no column map.
    pub fn read_columns(
        &self,
        i: usize,
        want: impl Fn(&ColRange) -> bool,
        buf: &mut Vec<u8>,
        got: &mut Vec<(ColRange, usize)>,
    ) -> Result<bool> {
        let Some(map) = &self.colmap else { return Ok(false) };
        let e = self.entries.get(i).ok_or(Error::Corrupt("block number"))?;
        got.clear();
        // `buf` only grows: bytes past what is read are left as they are,
        // so it is not zeroed block after block.
        let mut used = 0usize;
        colmap::for_each_range(map.entry(i)?, |r| {
            if want(&r) {
                got.push((r, 0));
            }
        })?;
        let mut k = 0;
        while let Some((first, end, j)) = column_run(got, k) {
            let at = used;
            used += (end - first.off) as usize;
            if buf.len() < used {
                buf.resize(used, 0);
            }
            let dst = buf.get_mut(at..used).ok_or(Error::Corrupt("column read"))?;
            self.file()?.read_exact_at(dst, e.offset + u64::from(first.off))?;
            for (r, start) in got.get_mut(k..j).unwrap_or_default() {
                *start = at + (r.off - first.off) as usize;
                r.check(buf.get(*start..*start + r.len as usize).ok_or(Error::Corrupt("column read"))?)?;
            }
            k = j;
        }
        Ok(true)
    }

    /// Asks the system to fetch what [`DataFile::load_block`] will read for
    /// the same arguments, without waiting for it.
    pub fn will_load(
        &self,
        i: usize,
        cols: Columns,
        keep: Option<impl Fn(u32) -> bool>,
        whole: bool,
        got: &mut Vec<(ColRange, usize)>,
    ) {
        let (Some(e), Ok(f)) = (self.entries.get(i), self.file()) else { return };
        got.clear();
        let map = self.colmap.as_ref().filter(|_| !whole).and_then(|m| m.entry(i).ok());
        let Some(map) = map else { return f.will_read(e.offset, u64::from(e.len)) };
        let _ = colmap::for_each_range(map, |r| {
            if wanted(&r, cols, keep.as_ref()) {
                got.push((r, 0));
            }
        });
        let mut k = 0;
        while let Some((first, end, j)) = column_run(got, k) {
            f.will_read(e.offset + u64::from(first.off), u64::from(end - first.off));
            k = j;
        }
    }

    /// Whether the column map says block `i` has a word index (false
    /// without a map).
    pub fn has_word_index(&self, i: usize) -> bool {
        let Some(map) = &self.colmap else { return false };
        let mut found = false;
        let _ = map.entry(i).map(|e| colmap::for_each_range(e, |r| found |= is_word_index(r.col)));
        found
    }

    /// Decodes block `i` into `block`: the columns in `cols` and, if
    /// `fields`, the field columns whose key `keep` accepts. Reads only
    /// those columns when the file has a column map and `whole` is false;
    /// otherwise reads the whole block into `buf`, so bodies can be loaded
    /// afterwards. Returns whether the whole block was read.
    #[allow(clippy::too_many_arguments)]
    pub fn load_block(
        &self,
        i: usize,
        cols: Columns,
        fields: bool,
        keep: impl Fn(u32) -> bool,
        whole: bool,
        buf: &mut Vec<u8>,
        got: &mut Vec<(ColRange, usize)>,
        block: &mut DecodedBlock,
        codecs: &mut Codecs,
    ) -> Result<bool> {
        let partial =
            !whole && self.read_columns(i, |r| wanted(r, cols, fields.then_some(&keep)), buf, got)?;
        if partial {
            let meta = self.block_meta(i).ok_or(Error::Corrupt("block number"))?;
            let b: &[u8] = buf;
            let col = |id: u8| {
                got.iter().find(|(r, _)| r.col == id).and_then(|&(r, at)| b.get(at..at + r.len as usize))
            };
            let flds = got
                .iter()
                .filter(|(r, _)| r.col == COL_FIELDS)
                .filter_map(|&(r, at)| b.get(at..at + r.len as usize));
            block.decode_columns(
                meta,
                self.meta.series,
                col(COL_TS).filter(|_| cols.has(COL_TS)),
                col(COL_SOURCE).filter(|_| cols.has(COL_SOURCE)),
                col(COL_SEVERITY).filter(|_| cols.has(COL_SEVERITY)),
                flds,
                codecs,
            )?;
            return Ok(false);
        }
        self.read_block(i, buf)?;
        block.decode(buf, cols, codecs)?;
        if fields {
            block.decode_fields_where(buf, keep, codecs)?;
        }
        Ok(true)
    }

    /// Reads block `i` into `buf`.
    pub fn read_block(&self, i: usize, buf: &mut Vec<u8>) -> Result<()> {
        let e = self.entries.get(i).ok_or(Error::Corrupt("block number"))?;
        buf.clear();
        buf.resize(e.len as usize, 0);
        self.file()?.read_exact_at(buf, e.offset)?;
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
    /// Build word indexes of log lines.
    pub words: bool,
    /// Fields whose values go into file-level id sets.
    pub id_fields: &'a [&'a str],
    /// Series-ordered blocks (compaction only): rows of a block grouped by
    /// source and these fields' values (DESIGN.md 13.2.1).
    pub series: Option<&'a [&'a str]>,
}

/// Interns field `key` into `keys`, and adds it to `id_keys` if it is an id
/// field.
pub(crate) fn intern_key(
    keys: &mut SourceDict,
    id_keys: &mut Vec<u32>,
    id_fields: &[&str],
    key: &[u8],
) -> Result<u32> {
    let before = keys.len();
    let id = keys.intern(key)?;
    if keys.len() > before && id_fields.iter().any(|f| f.as_bytes() == key) {
        id_keys.push(id);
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
    builder.set_word_index(o.words);
    order.clear();
    order.extend(arena.timestamps());
    // (ts, arrival) keys are unique, so the unstable sort is deterministic and
    // keeps arrival order for equal timestamps.
    order.sort_unstable();
    file.clear();
    let mut w = FileWriter::new(&mut *file);
    for &(_, i) in order.iter() {
        let r = arena.row(i).ok_or(Error::Corrupt("buffer row"))?;
        builder.push(r.ts, r.source, r.severity, r.body)?;
        for (k, v) in RawIter::new(r.fields) {
            let id = intern_key(keys, id_keys, o.id_fields, k)?;
            builder.field(id, v)?;
        }
        if builder.rows() >= block_rows || builder.body_bytes() >= (1 << 20) {
            block.clear();
            builder.set_id_keys(id_keys);
            builder.finish(codec, codecs, block)?;
            w.add_built(block, builder)?;
        }
    }
    if builder.rows() > 0 {
        block.clear();
        builder.set_id_keys(id_keys);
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
