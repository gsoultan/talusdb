//! Scans (DESIGN.md 8.4, 9): a k-way merge, in timestamp order (oldest or
//! newest first), over the data files and in-memory rows that overlap the
//! range, with filters pushed down to skip blocks and evaluated a column at a
//! time over the blocks that remain.

use core::cmp::Reverse;
use core::fmt;
use core::ops::Range;
use std::collections::BinaryHeap;
use std::sync::Arc;

use talus_env::Env;
use talus_format::block::{COL_FIELDS, Columns};
use talus_format::fields::{
    BlockIndex, DecodedFields, KIND_BOOL, KIND_FLOAT, KIND_INT, KIND_STR, RawIter, Value,
};
use talus_format::{Codecs, DecodedBlock};

use crate::arena::{CHUNK_ROWS, Chunk, Copies};
use crate::datafile::{DataFile, IndexWindow, Names};
use crate::db::{Source, Talus};
use crate::error::{Error, Result};
use crate::filter::{BlockFacts, BlockRows, FileChecks, Filter, MemRow, Program, Resolve, Tri};

/// What to read.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Query<'a> {
    /// First timestamp included.
    pub start: u64,
    /// First timestamp excluded.
    pub end: u64,
    /// Only rows from this source, if set.
    pub source: Option<&'a [u8]>,
    /// Only rows matching this filter, if set.
    pub filter: Option<&'a Filter>,
    /// Newest rows first (default: oldest first).
    pub newest_first: bool,
    /// Stop after this many rows.
    pub limit: u64,
    /// Only these fields are read, if set (see [`Query::select`]).
    pub select: Option<&'a [&'a str]>,
    /// Whether rows carry their log line (see [`Query::without_body`]).
    pub body: bool,
}

impl<'a> Query<'a> {
    /// Rows with `start <= ts < end`.
    pub fn range(start: u64, end: u64) -> Self {
        Self {
            start,
            end,
            source: None,
            filter: None,
            newest_first: false,
            limit: u64::MAX,
            select: None,
            body: true,
        }
    }

    /// Every row.
    pub fn all() -> Self {
        Self::range(0, u64::MAX)
    }

    /// Restricts the query to one source.
    pub fn source(mut self, source: &'a [u8]) -> Self {
        self.source = Some(source);
        self
    }

    /// Only rows matching `f`.
    pub fn filter(mut self, f: &'a Filter) -> Self {
        self.filter = Some(f);
        self
    }

    /// Returns the newest rows first. With [`Query::limit`], "the last 100
    /// errors" reads only the newest blocks.
    pub fn newest_first(mut self) -> Self {
        self.newest_first = true;
        self
    }

    /// Returns at most `n` rows.
    pub fn limit(mut self, n: u64) -> Self {
        self.limit = n;
        self
    }

    /// Reads only these fields from data files (plus the ones the filter
    /// needs), so other field columns are skipped, not decoded. Rows still
    /// in memory may carry all their fields.
    pub fn select(mut self, fields: &'a [&'a str]) -> Self {
        self.select = Some(fields);
        self
    }

    /// Rows come without their log line (an empty `body`), so data files
    /// decompress log lines only when a text filter needs them. Rows still
    /// in memory keep theirs.
    pub fn without_body(mut self) -> Self {
        self.body = false;
        self
    }
}

/// One row passed to a scan callback. Borrowed: copy what you keep.
#[derive(Debug, Clone, Copy)]
pub struct Row<'a> {
    /// Nanoseconds since the Unix epoch.
    pub ts: u64,
    /// Source name.
    pub source: &'a [u8],
    /// Severity.
    pub severity: u8,
    /// Log line.
    pub body: &'a [u8],
    /// Structured fields.
    pub fields: Fields<'a>,
}

/// The fields of a [`Row`].
#[derive(Clone, Copy)]
pub struct Fields<'a>(FieldsInner<'a>);

#[derive(Clone, Copy)]
enum FieldsInner<'a> {
    Raw(&'a [u8]),
    Block { cols: &'a DecodedFields, row: usize, names: &'a Names },
}

const KINDS: [u8; 4] = [KIND_INT, KIND_FLOAT, KIND_BOOL, KIND_STR];

impl<'a> Fields<'a> {
    /// The value of `key`. If the row has the key with values of several
    /// kinds, returns the integer, else the float, the bool, the string.
    pub fn get(&self, key: impl AsRef<[u8]>) -> Option<Value<'a>> {
        let key = key.as_ref();
        match self.0 {
            FieldsInner::Raw(raw) => {
                let mut best: Option<Value<'a>> = None;
                for (k, v) in RawIter::new(raw) {
                    if k == key && best.is_none_or(|b| v.kind() <= b.kind()) {
                        best = Some(v);
                    }
                }
                best
            }
            FieldsInner::Block { cols, row, names } => {
                let id = names.find(key)?;
                KINDS.iter().find_map(|&k| cols.column(id, k).and_then(|c| c.get(row)))
            }
        }
    }

    /// Every `(key, value)` of the row.
    pub fn iter(&self) -> FieldIter<'a> {
        match self.0 {
            FieldsInner::Raw(raw) => FieldIter(IterInner::Raw(RawIter::new(raw))),
            FieldsInner::Block { cols, row, names } => {
                FieldIter(IterInner::Block { cols: cols.columns().iter(), row, names })
            }
        }
    }

    /// True if the row has no fields.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl fmt::Debug for Fields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter().map(|(k, v)| (String::from_utf8_lossy(k), v))).finish()
    }
}

/// Iterator over the fields of a row; see [`Fields::iter`].
pub struct FieldIter<'a>(IterInner<'a>);

enum IterInner<'a> {
    Raw(RawIter<'a>),
    Block { cols: core::slice::Iter<'a, talus_format::fields::FieldCol>, row: usize, names: &'a Names },
}

impl<'a> Iterator for FieldIter<'a> {
    type Item = (&'a [u8], Value<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            IterInner::Raw(it) => loop {
                let (k, v) = it.next()?;
                // Within a row, the last value of a key and kind wins.
                if !it.clone().any(|(k2, v2)| k2 == k && v2.kind() == v.kind()) {
                    return Some((k, v));
                }
            },
            IterInner::Block { cols, row, names } => {
                for c in cols.by_ref() {
                    if let Some(v) = c.get(*row) {
                        return Some((names.get(c.key), v));
                    }
                }
                None
            }
        }
    }
}

/// What a scan did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanStats {
    /// Rows passed to the callback.
    pub rows: u64,
    /// Data files that overlapped the range.
    pub files: u64,
    /// Data files skipped because the filter cannot match them (from their
    /// field names and id sets).
    pub files_skipped: u64,
    /// Blocks read and decoded.
    pub blocks: u64,
    /// Blocks in range skipped from their index entries without reading.
    pub blocks_skipped: u64,
    /// Rows passed to the callback that were still in memory.
    pub memory_rows: u64,
    /// Damaged blocks left out ([`crate::Options::skip_damaged`]): if this
    /// is not 0, matching rows may be missing.
    pub damaged_blocks: u64,
}

/// The rows a scan takes from one in-memory chunk.
#[derive(Debug)]
struct MemCursor {
    /// Index of the chunk.
    chunk: usize,
    /// Sort key: no row comes before it in the scan's order.
    bound: u64,
    /// Selected rows, in the scan's order; filled when `loaded`.
    rows: Vec<u32>,
    at: usize,
    loaded: bool,
}

impl MemCursor {
    /// Selects the chunk's rows.
    fn load(&mut self, c: &Chunk, q: &Query<'_>, prog: &Program) {
        self.loaded = true;
        let named = q.source.or_else(|| q.filter.and_then(Filter::required_source));
        let source = match named {
            Some(name) => match c.dict().find(name) {
                Some(id) => Some(id),
                None => return,
            },
            None => None,
        };
        for (i, &ts) in c.timestamps().iter().enumerate() {
            if ts < q.start || ts >= q.end {
                continue;
            }
            if source.is_some() || q.filter.is_some() {
                let Some(r) = c.row(i) else { continue };
                if source.is_some_and(|id| id != r.source) {
                    continue;
                }
                if let Some(f) = q.filter {
                    let source = c.dict().get(r.source).unwrap_or_default();
                    let row = MemRow { severity: r.severity, source, body: r.body, fields: r.fields };
                    if !prog.eval_row(f, &row) {
                        continue;
                    }
                }
            }
            self.rows.push(i as u32);
        }
        if !c.is_sorted() {
            let ts = c.timestamps();
            self.rows.sort_unstable_by_key(|&i| (ts.get(i as usize).copied().unwrap_or(0), i));
        }
        if q.newest_first {
            self.rows.reverse();
        }
    }

    /// The current row and its timestamp.
    fn row(&self, c: &Chunk) -> Option<(usize, u64)> {
        let i = *self.rows.get(self.at)? as usize;
        Some((i, *c.timestamps().get(i)?))
    }
}

/// Most in-memory chunks filtered at once.
const MEM_BATCH: usize = 64;

/// One loaded block: its bytes, decoded columns and selected rows.
#[derive(Debug, Default)]
struct Work {
    buf: Vec<u8>,
    block: DecodedBlock,
    /// Selected rows of the block, one bit per row.
    sel: Vec<u64>,
    /// For a series-ordered block, the selected rows in time order (ties in
    /// row order); empty for a block in time order.
    order: Vec<u32>,
}

/// A block loaded on the thread pool ahead of the merge.
#[derive(Debug, Default)]
struct Slot {
    b: usize,
    work: Work,
    /// The cursor that loaded it and has not moved past it.
    owner: Option<usize>,
    /// To load in the current round.
    todo: bool,
    found: bool,
    err: Option<Error>,
    prog: Program,
    codecs: Codecs,
    tmp: Vec<u64>,
}

/// Slots for loading blocks in parallel: twice as many as threads, at
/// most one thread's worth per cursor, so two cursors whose files overlap
/// in time both load in parallel. A cursor without free slots loads one
/// block at a time.
#[derive(Debug, Default)]
struct Pool {
    slots: Vec<Slot>,
    /// Most slots one cursor takes at once.
    per_cursor: usize,
}

/// What one block load needs besides its buffers.
#[derive(Clone, Copy)]
struct Load<'a> {
    q: &'a Query<'a>,
    source: Option<u32>,
    bound: &'a [u32],
    need: &'a [u32],
}

#[derive(Debug, Default)]
struct FileCursor {
    /// Index of this cursor in the scanner (owner id in the pool).
    id: usize,
    file: usize,
    /// The file's lane of blocks this cursor reads (series files have
    /// several, each in time order; others one).
    lane: usize,
    /// Blocks still to load are those of the lane in `next_block..end_block`.
    next_block: usize,
    end_block: usize,
    rev: bool,
    /// The block rows are coming from, unless `at` names a pool slot.
    cur: Work,
    at: Option<usize>,
    /// Pool slots this cursor loaded and has not reached yet, in order.
    queue: Vec<usize>,
    qhead: usize,
    /// Blocks to load together next time (grows to the pool size).
    batch: usize,
    /// The current row of the block.
    pos: usize,
    /// For a series-ordered block, where `pos` sits in its time order.
    opos: usize,
    source: Option<u32>,
    /// The filter's ids bound to this cursor's file.
    bound: Vec<u32>,
    /// No block loaded yet: the heap holds a bound on its first row.
    pending: bool,
    /// Blocks this cursor may read (for index reads ahead).
    range: Range<usize>,
    /// With [`Query::select`]: the file's key ids to decode, sorted.
    need: Vec<u32>,
    window: IndexWindow,
}

/// Reusable scan state: keep one per thread and pass it to [`Talus::scan`]
/// (or [`crate::Reader::scan`]) so repeated scans reuse their buffers and allocate nothing.
pub struct Scanner<E: Env> {
    files: Vec<Arc<DataFile<E>>>,
    cursors: Vec<FileCursor>,
    live: usize,
    /// In-memory chunks in the range, and a cursor for each.
    chunks: Vec<Arc<Chunk>>,
    copies: Copies,
    mem: Vec<MemCursor>,
    heap: BinaryHeap<Reverse<(u64, usize)>>,
    codecs: Codecs,
    prog: Program,
    checks: FileChecks,
    index: BlockIndex,
    summary: Vec<(u32, u8, u64)>,
    tmp: Vec<u64>,
    pool: Pool,
}

impl<E: Env> fmt::Debug for Scanner<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scanner").field("files", &self.files.len()).finish_non_exhaustive()
    }
}

impl<E: Env> Default for Scanner<E> {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            cursors: Vec::new(),
            live: 0,
            chunks: Vec::new(),
            copies: Copies::default(),
            mem: Vec::new(),
            heap: BinaryHeap::new(),
            codecs: Codecs::new(),
            prog: Program::default(),
            checks: FileChecks::default(),
            index: BlockIndex::new(),
            summary: Vec::new(),
            tmp: Vec::new(),
            pool: Pool::default(),
        }
    }
}

impl<E: Env> Resolve for DataFile<E> {
    fn key(&self, name: &[u8]) -> Option<u32> {
        self.fields.find(name)
    }

    fn source(&self, name: &[u8]) -> Option<u32> {
        self.source_id(name)
    }
}

/// Next set bit at or after `from`.
#[inline]
fn next_set(bits: &[u64], from: usize) -> Option<usize> {
    let mut w = from / 64;
    let mut word = bits.get(w)? & (u64::MAX << (from % 64));
    loop {
        if word != 0 {
            return Some(w * 64 + word.trailing_zeros() as usize);
        }
        w += 1;
        word = *bits.get(w)?;
    }
}

/// Last set bit at or before `from`.
#[inline]
fn prev_set(bits: &[u64], from: usize) -> Option<usize> {
    let mut w = from / 64;
    let shift = 63 - (from % 64);
    let mut word = (bits.get(w)? << shift) >> shift;
    loop {
        if word != 0 {
            return Some(w * 64 + 63 - word.leading_zeros() as usize);
        }
        w = w.checked_sub(1)?;
        word = *bits.get(w)?;
    }
}

/// Sets `bits` to rows `lo..hi` of a block of `n` rows.
pub(crate) fn range_bits(bits: &mut Vec<u64>, n: usize, lo: usize, hi: usize) {
    bits.clear();
    bits.resize(n.div_ceil(64), 0);
    for (w, word) in bits.iter_mut().enumerate() {
        let (a, b) = (w * 64, w * 64 + 64);
        let (s, e) = (lo.max(a), hi.min(b));
        if s < e {
            let len = e - s;
            let m = if len == 64 { u64::MAX } else { ((1u64 << len) - 1) << (s - a) };
            *word = m;
        }
    }
}

impl<E: Env> Scanner<E> {
    /// Creates an empty scanner.
    pub fn new() -> Self {
        Self::default()
    }

    /// Lets go of files and in-memory rows, so an idle scanner keeps neither
    /// deleted files on disk nor memory that writers could reuse.
    fn release(&mut self) {
        self.files.clear();
        self.chunks.clear();
        self.copies.reset();
    }
}

/// Buffers shared by the cursors of one scan.
struct Shared<'a> {
    q: &'a Query<'a>,
    codecs: &'a mut Codecs,
    prog: &'a mut Program,
    index: &'a mut BlockIndex,
    summary: &'a mut Vec<(u32, u8, u64)>,
    tmp: &'a mut Vec<u64>,
    pool: &'a mut Pool,
    st: &'a mut ScanStats,
    /// [`crate::Options::skip_damaged`].
    skip: bool,
}

/// Whether bit `i` of `sel` is set.
#[inline]
pub(crate) fn bit(sel: &[u64], i: usize) -> bool {
    sel.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 == 1)
}

impl Work {
    /// Reads and decodes block `b`, selects its matching rows, and loads
    /// the bodies they need. Returns whether any row is selected.
    fn load<E: Env>(
        &mut self,
        file: &DataFile<E>,
        b: usize,
        l: Load<'_>,
        prog: &mut Program,
        codecs: &mut Codecs,
        tmp: &mut Vec<u64>,
    ) -> Result<bool> {
        let q = l.q;
        file.read_block(b, &mut self.buf)?;
        match q.select {
            None => self.block.decode(&self.buf, Columns::NO_BODY.with(COL_FIELDS), codecs)?,
            Some(_) => {
                self.block.decode(&self.buf, Columns::NO_BODY, codecs)?;
                if !l.need.is_empty() {
                    let need = l.need;
                    self.block.decode_fields_where(&self.buf, |k| need.binary_search(&k).is_ok(), codecs)?;
                }
            }
        }
        let n = self.block.rows();
        let ts = self.block.timestamps();
        self.order.clear();
        if self.block.is_series() {
            // Rows grouped by series: select by time row by row.
            range_bits(&mut self.sel, n, 0, n);
            for (w, word) in self.sel.iter_mut().enumerate() {
                let mut bits = *word;
                while bits != 0 {
                    let j = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    if ts.get(w * 64 + j).is_none_or(|&t| t < q.start || t >= q.end) {
                        *word &= !(1 << j);
                    }
                }
            }
        } else {
            let lo = ts.partition_point(|&t| t < q.start);
            let hi = ts.partition_point(|&t| t < q.end);
            range_bits(&mut self.sel, n, lo, hi);
        }
        if let Some(id) = l.source {
            let src = self.block.sources();
            for (w, word) in self.sel.iter_mut().enumerate() {
                let mut m = *word;
                let mut bits = m;
                while bits != 0 {
                    let j = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    if src.get(w * 64 + j).is_none_or(|&s| s != u64::from(id)) {
                        m &= !(1 << j);
                    }
                }
                *word = m;
            }
        }
        let (mut bodies, mut texts) = (false, false);
        if let Some(f) = q.filter {
            if f.has_text() {
                // Everything but text first, to read only bodies that matter.
                let rows = BlockRows {
                    n,
                    sources: self.block.sources(),
                    severities: self.block.severities(),
                    fields: self.block.fields(),
                    bodies: None,
                    texts: false,
                };
                prog.eval_block(f, l.bound, &rows, &self.sel, false, tmp)?;
                self.sel.clear();
                self.sel.extend_from_slice(tmp);
                if next_set(&self.sel, 0).is_none() {
                    return Ok(false);
                }
                // Templated blocks: from the templates first, rebuilding
                // only the rows they cannot tell.
                if prog.texts_templated(&mut self.block, &self.buf, &self.sel, codecs)? {
                    texts = true;
                } else {
                    let sel = &self.sel;
                    self.block.decode_bodies_where(&self.buf, |i| bit(sel, i), codecs)?;
                    bodies = true;
                }
            }
            let rows = BlockRows {
                n,
                sources: self.block.sources(),
                severities: self.block.severities(),
                fields: self.block.fields(),
                bodies: if bodies { self.block.body_buffer() } else { None },
                texts,
            };
            prog.eval_block(f, l.bound, &rows, &self.sel, true, tmp)?;
            self.sel.clear();
            self.sel.extend_from_slice(tmp);
        }
        if next_set(&self.sel, 0).is_none() {
            return Ok(false);
        }
        if !bodies && q.body {
            let sel = &self.sel;
            self.block.decode_bodies_where(&self.buf, |i| bit(sel, i), codecs)?;
        }
        if self.block.is_series() {
            let mut i = 0usize;
            while let Some(r) = next_set(&self.sel, i) {
                self.order.push(r as u32);
                i = r + 1;
            }
            let ts = self.block.timestamps();
            self.order.sort_unstable_by_key(|&r| (ts.get(r as usize).copied().unwrap_or(0), r));
        }
        Ok(true)
    }
}

impl FileCursor {
    /// The next block that may hold matching rows, after pruning with the
    /// block summary and index entry; `None` when the file has no more.
    fn next_block<E: Env>(&mut self, file: &DataFile<E>, sh: &mut Shared<'_>) -> Result<Option<usize>> {
        let q = sh.q;
        loop {
            let b = if self.rev {
                if self.end_block <= self.next_block {
                    return Ok(None);
                }
                self.end_block -= 1;
                self.end_block
            } else {
                if self.next_block >= self.end_block {
                    return Ok(None);
                }
                self.next_block += 1;
                self.next_block - 1
            };
            if file.lanes() > 1 && (file.lane_of(b) != self.lane || !file.block_overlaps(b, q.start, q.end)) {
                continue;
            }
            let rows = u64::from(file.block_meta(b).map_or(0, |m| m.rows));
            if self.source.is_some() || q.filter.is_some() {
                sh.summary.clear();
                let has_summary = file.block_summary(b, |s, v, n| sh.summary.push((s, v, n)))?;
                if let Some(id) = self.source
                    && has_summary
                    && !sh.summary.iter().any(|e| e.0 == id)
                {
                    sh.st.blocks_skipped += 1;
                    continue;
                }
                if let Some(f) = q.filter {
                    let has_index = (f.has_fields() || f.has_text())
                        && match file.read_index_in(
                            b,
                            self.range.clone(),
                            self.rev,
                            &mut self.window,
                            sh.index,
                        ) {
                            Ok(has) => has,
                            // The rows may still be fine: read them.
                            Err(e) => {
                                file.damaged(b, e, false, sh.skip)?;
                                self.window.reset();
                                false
                            }
                        };
                    let facts = BlockFacts {
                        rows,
                        index: has_index.then_some(&*sh.index),
                        summary: has_summary.then_some(sh.summary.as_slice()),
                    };
                    if Program::prune(f, &self.bound, &facts) == Tri::None {
                        sh.st.blocks_skipped += 1;
                        continue;
                    }
                }
            }
            return Ok(Some(b));
        }
    }

    /// The block rows are coming from.
    fn work<'p>(&'p self, pool: &'p Pool) -> Option<&'p Work> {
        match self.at {
            Some(i) => pool.slots.get(i).map(|s| &s.work),
            None => Some(&self.cur),
        }
    }

    /// Makes the current block's first (or, newest first, last) selected
    /// row current and returns its timestamp.
    fn start(&mut self, pool: &Pool) -> Option<u64> {
        let w = match self.at {
            Some(i) => &pool.slots.get(i)?.work,
            None => &self.cur,
        };
        let n = w.block.rows();
        let opos = if self.rev { w.order.len().saturating_sub(1) } else { 0 };
        let p = if !w.order.is_empty() {
            w.order.get(opos).map(|&r| r as usize)
        } else if self.rev {
            prev_set(&w.sel, n.saturating_sub(1))
        } else {
            next_set(&w.sel, 0)
        }?;
        let ts = w.block.timestamps().get(p).copied();
        self.pos = p;
        self.opos = opos;
        ts
    }

    /// Loads blocks until one has a selected row and makes it current.
    /// Returns its first row's timestamp, or `None` when the file has no
    /// more. Blocks are loaded on the thread pool, a growing number at a
    /// time (so a query with a small limit reads few blocks), into free
    /// slots of the scanner's pool.
    fn load<E: Env>(&mut self, file: &DataFile<E>, sh: &mut Shared<'_>) -> Result<Option<u64>> {
        // Done with the current slot, if any.
        if let Some(slot) = self.at.take().and_then(|i| sh.pool.slots.get_mut(i)) {
            slot.owner = None;
        }
        loop {
            while let Some(&i) = self.queue.get(self.qhead) {
                self.qhead += 1;
                let Some(slot) = sh.pool.slots.get_mut(i) else { continue };
                if let Some(e) = slot.err.take() {
                    slot.owner = None;
                    file.damaged(slot.b, e, true, sh.skip)?;
                    sh.st.damaged_blocks += 1;
                    continue;
                }
                if slot.found {
                    self.at = Some(i);
                    return Ok(self.start(sh.pool));
                }
                slot.owner = None;
            }
            self.queue.clear();
            self.qhead = 0;
            let free = sh.pool.slots.iter().filter(|s| s.owner.is_none()).count();
            let k = self.batch.min(free).min(sh.pool.per_cursor);
            if k < 2 {
                self.batch = self.batch.saturating_mul(2).max(2);
                let Some(b) = self.next_block(file, sh)? else { return Ok(None) };
                sh.st.blocks += 1;
                let l = Load { q: sh.q, source: self.source, bound: &self.bound, need: &self.need };
                match self.cur.load(file, b, l, sh.prog, sh.codecs, sh.tmp) {
                    Ok(true) => return Ok(self.start(sh.pool)),
                    Ok(false) => {}
                    Err(e) => {
                        file.damaged(b, e, true, sh.skip)?;
                        sh.st.damaged_blocks += 1;
                    }
                }
                continue;
            }
            let mut next = 0usize;
            while self.queue.len() < k {
                let Some(i) =
                    sh.pool.slots.iter().skip(next).position(|s| s.owner.is_none()).map(|p| p + next)
                else {
                    break;
                };
                next = i + 1;
                let Some(b) = self.next_block(file, sh)? else { break };
                let Some(slot) = sh.pool.slots.get_mut(i) else { break };
                (slot.b, slot.owner, slot.todo, slot.found) = (b, Some(self.id), true, false);
                self.queue.push(i);
            }
            if self.queue.is_empty() {
                return Ok(None);
            }
            sh.st.blocks += self.queue.len() as u64;
            self.batch = self.batch.saturating_mul(2);
            let l = Load { q: sh.q, source: self.source, bound: &self.bound, need: &self.need };
            looma::for_each_mut(&mut sh.pool.slots, |s| {
                if s.todo {
                    s.todo = false;
                    match s.work.load(file, s.b, l, &mut s.prog, &mut s.codecs, &mut s.tmp) {
                        Ok(found) => s.found = found,
                        Err(e) => s.err = Some(e),
                    }
                }
            });
        }
    }

    /// Moves past the current row. Returns the next row's timestamp.
    fn advance<E: Env>(&mut self, file: &DataFile<E>, sh: &mut Shared<'_>) -> Result<Option<u64>> {
        let Some(w) = self.work(sh.pool) else { return self.load(file, sh) };
        let mut opos = self.opos;
        let next = if !w.order.is_empty() {
            let o = if self.rev { self.opos.checked_sub(1) } else { Some(self.opos + 1) };
            let r = o.and_then(|o| w.order.get(o).map(|&r| (o, r as usize)));
            if let Some((o, _)) = r {
                opos = o;
            }
            r.map(|(_, r)| r)
        } else if self.rev {
            self.pos.checked_sub(1).and_then(|p| prev_set(&w.sel, p))
        } else {
            next_set(&w.sel, self.pos + 1)
        };
        match next {
            Some(p) => {
                let ts = w.block.timestamps().get(p).copied();
                self.pos = p;
                self.opos = opos;
                Ok(ts)
            }
            None => self.load(file, sh),
        }
    }
}

impl<E: Env> Talus<E> {
    /// Creates a scanner for [`Talus::scan`].
    pub fn scanner(&self) -> Scanner<E> {
        Scanner::new()
    }

    /// Calls `f` for every row matching `q`, in timestamp order (oldest
    /// first unless [`Query::newest_first`]; rows with the same timestamp
    /// come in no particular order). Return `false` from `f` to stop early.
    /// Sees every write that returned before the scan began.
    ///
    /// ```
    /// # fn main() -> talus::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("talus-doc-scan-{}", std::process::id()));
    /// use talus::{Query, Talus, WriteBatch, field, text};
    /// let db = Talus::open(&dir)?;
    /// let mut batch = WriteBatch::new();
    /// batch.push(1_000, b"api-1", 5, b"GET /users 503 upstream timeout")?;
    /// batch.field("status", 503)?;
    /// db.write(&batch)?;
    ///
    /// let errors = field("status").ge(500) & text("timeout");
    /// let mut scanner = db.scanner();
    /// let mut n = 0;
    /// db.scan(&Query::all().filter(&errors).newest_first().limit(100), &mut scanner, |row| {
    ///     assert_eq!(row.fields.get("status"), Some(talus::Value::Int(503)));
    ///     n += 1;
    ///     true
    /// })?;
    /// assert_eq!(n, 1);
    /// # db.close()?;
    /// # std::fs::remove_dir_all(&dir).ok();
    /// # Ok(()) }
    /// ```
    pub fn scan(
        &self,
        q: &Query<'_>,
        s: &mut Scanner<E>,
        f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        s.run(&*self.inner, q, f)
    }
}

impl<E: Env> Scanner<E> {
    /// Scans the rows of `src`: see [`Talus::scan`].
    pub(crate) fn run(
        &mut self,
        src: &impl Source<E>,
        q: &Query<'_>,
        f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        // Also if the last scan ended in a panic of its callback.
        self.release();
        let res = self.scan_rows(src, q, f);
        self.release();
        res
    }

    fn scan_rows(
        &mut self,
        src: &impl Source<E>,
        q: &Query<'_>,
        mut f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        let s = self;
        let mut st = ScanStats::default();
        s.live = 0;
        if q.start >= q.end || q.limit == 0 {
            return Ok(st);
        }
        if let Some(flt) = q.filter {
            s.prog.prepare(flt)?;
        }
        src.capture(q.start, q.end, &mut s.files, &mut s.chunks, &mut s.copies);
        st.files = s.files.len() as u64;

        let Scanner {
            files,
            cursors,
            live,
            chunks,
            mem,
            heap,
            codecs,
            prog,
            checks,
            index,
            summary,
            tmp,
            pool,
            ..
        } = s;
        if let Some(flt) = q.filter {
            checks.run(files, flt);
        }
        // Blocks load on the thread pool (see `Pool`).
        let threads = looma::current_num_threads();
        pool.per_cursor = threads;
        if threads >= 2 {
            while pool.slots.len() < 2 * threads {
                pool.slots.push(Slot::default());
            }
        }
        for slot in &mut pool.slots {
            (slot.owner, slot.todo) = (None, false);
            if let Some(flt) = q.filter {
                slot.prog.prepare(flt)?;
            }
        }
        let rev = q.newest_first;
        let key = |ts: u64| if rev { !ts } else { ts };

        heap.clear();
        let skip = src.skip_damaged();
        let mut sh = Shared { q, codecs, prog, index, summary, tmp, pool, st: &mut st, skip };
        // One cursor per lane of each file (series files have several).
        let named = q.source.or_else(|| q.filter.and_then(Filter::required_source));
        for (i, lane, file) in
            files.iter().enumerate().flat_map(|(i, f)| (0..f.lanes()).map(move |l| (i, l, f)))
        {
            let source = match named {
                Some(name) => match file.source_id(name) {
                    Some(id) => Some(id),
                    None => continue,
                },
                None => None,
            };
            let blocks = file.blocks_in_range(q.start, q.end);
            if blocks.is_empty() {
                continue;
            }
            if cursors.len() <= *live {
                cursors.push(FileCursor::default());
            }
            let Some(c) = cursors.get_mut(*live) else { return Err(Error::Corrupt("cursor")) };
            if q.filter.is_some() {
                if !checks.may_match(i) {
                    sh.st.files_skipped += u64::from(lane == 0);
                    continue;
                }
                c.bound.clear();
                c.bound.extend_from_slice(checks.bound(i));
            }
            c.id = *live;
            c.batch = 1;
            c.at = None;
            c.queue.clear();
            c.qhead = 0;
            c.file = i;
            c.lane = lane;
            c.next_block = blocks.start;
            c.end_block = blocks.end;
            c.rev = rev;
            c.pos = 0;
            c.source = source;
            // Load lazily: until the merge reaches this file, the heap holds
            // the earliest (newest first: latest) time its rows can have.
            // Files the merge never reaches (a limit, an early stop) are
            // never read.
            let bound = if file.lanes() > 1 {
                // Blocks of other lanes interleave: the lane's first block
                // in range, if any.
                let mut it = blocks
                    .clone()
                    .filter(|&b| file.lane_of(b) == lane && file.block_overlaps(b, q.start, q.end));
                let edge = if rev { it.next_back() } else { it.next() };
                let Some(b) = edge else { continue };
                match rev {
                    true => file.block_meta(b).map_or(u64::MAX, |m| m.max_ts).min(q.end.saturating_sub(1)),
                    false => file.block_meta(b).map_or(0, |m| m.min_ts).max(q.start),
                }
            } else if rev {
                file.block_meta(blocks.end.saturating_sub(1))
                    .map_or(u64::MAX, |m| m.max_ts)
                    .min(q.end.saturating_sub(1))
            } else {
                file.block_meta(blocks.start).map_or(0, |m| m.min_ts).max(q.start)
            };
            c.need.clear();
            if let Some(names) = q.select {
                c.need.extend(names.iter().filter_map(|n| file.fields.find(n.as_bytes())));
                if let Some(flt) = q.filter {
                    Program::keys(flt, &c.bound, |k| c.need.push(k));
                }
                c.need.sort_unstable();
                c.need.dedup();
            }
            c.pending = true;
            c.range = blocks.clone();
            c.window.reset();
            heap.push(Reverse((key(bound), *live)));
            *live += 1;
        }
        // In-memory chunks are cursors too, in the order the merge reaches
        // them; `MEM | i` in the heap is cursor `i`.
        const MEM: usize = !(usize::MAX >> 1);
        let mem_live = chunks.len();
        while mem.len() < mem_live {
            mem.push(MemCursor {
                chunk: 0,
                bound: 0,
                rows: Vec::with_capacity(CHUNK_ROWS),
                at: 0,
                loaded: false,
            });
        }
        let mem = mem.get_mut(..mem_live).unwrap_or_default();
        for (i, (m, c)) in mem.iter_mut().zip(chunks.iter()).enumerate() {
            let (lo, hi) = c.time_range();
            let first = if rev { hi.min(q.end.saturating_sub(1)) } else { lo.max(q.start) };
            (m.chunk, m.bound, m.at, m.loaded) = (i, key(first), 0, false);
            m.rows.clear();
        }
        mem.sort_unstable_by_key(|m| (m.bound, m.chunk));
        heap.extend(mem.iter().enumerate().map(|(i, m)| Reverse((m.bound, MEM | i))));
        let mut mem_batch = 1;

        let mut emitted = 0u64;
        while let Some(Reverse((_, c))) = heap.pop() {
            if let Some(cur) = cursors.get_mut(c).filter(|cur| cur.pending) {
                cur.pending = false;
                let Some(file) = files.get(cur.file) else { continue };
                if let Some(ts) = cur.load(file, &mut sh)? {
                    heap.push(Reverse((key(ts), c)));
                }
                continue;
            }
            if c & MEM != 0
                && let Some(m) = mem.get(c ^ MEM)
                && !m.loaded
            {
                // Everything before this one is loaded. Load a few more
                // each time: a query with a small limit filters few rows.
                let i = c ^ MEM;
                let next = mem.get_mut(i..mem_live.min(i + mem_batch)).unwrap_or_default();
                let prog = &*sh.prog;
                let load = |m: &mut MemCursor| {
                    if let Some(k) = chunks.get(m.chunk)
                        && !m.loaded
                    {
                        m.load(k, q, prog);
                    }
                };
                match next {
                    [m] => load(m),
                    _ => looma::for_each_mut(next, load),
                }
                mem_batch = (mem_batch * 2).min(MEM_BATCH);
                if let Some(m) = mem.get(i)
                    && let Some((_, ts)) = chunks.get(m.chunk).and_then(|k| m.row(k))
                {
                    heap.push(Reverse((key(ts), c)));
                }
                continue;
            }
            // Emit from cursor `c` while it stays first.
            loop {
                let next = if c & MEM != 0 {
                    let Some(m) = mem.get_mut(c ^ MEM) else { break };
                    let Some(k) = chunks.get(m.chunk) else { break };
                    let Some(r) = m.row(k).and_then(|(i, _)| k.row(i)) else { break };
                    let row = Row {
                        ts: r.ts,
                        source: k.dict().get(r.source).unwrap_or_default(),
                        severity: r.severity,
                        body: r.body,
                        fields: Fields(FieldsInner::Raw(r.fields)),
                    };
                    sh.st.rows += 1;
                    sh.st.memory_rows += 1;
                    emitted += 1;
                    if !f(row) || emitted >= q.limit {
                        return Ok(st);
                    }
                    m.at += 1;
                    m.row(k).map(|(_, ts)| ts)
                } else {
                    let Some(cur) = cursors.get_mut(c) else { break };
                    let Some(file) = files.get(cur.file) else { break };
                    let p = cur.pos;
                    let Some(w) = cur.work(sh.pool) else { break };
                    let block = &w.block;
                    let row = Row {
                        ts: block.timestamps().get(p).copied().unwrap_or(0),
                        source: file.source_name(block.source(p)),
                        severity: block.severity(p),
                        body: block.body(p).unwrap_or_default(),
                        fields: Fields(FieldsInner::Block {
                            cols: block.fields(),
                            row: p,
                            names: &file.fields,
                        }),
                    };
                    sh.st.rows += 1;
                    emitted += 1;
                    if !f(row) || emitted >= q.limit {
                        return Ok(st);
                    }
                    cur.advance(file, &mut sh)?
                };
                match next {
                    Some(ts) if heap.peek().is_none_or(|p| key(ts) <= p.0.0) => continue,
                    Some(ts) => {
                        heap.push(Reverse((key(ts), c)));
                        break;
                    }
                    None => break,
                }
            }
        }
        Ok(st)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_search() {
        let mut b = Vec::new();
        range_bits(&mut b, 200, 3, 130);
        assert_eq!(next_set(&b, 0), Some(3));
        assert_eq!(next_set(&b, 129), Some(129));
        assert_eq!(next_set(&b, 130), None);
        assert_eq!(prev_set(&b, 199), Some(129));
        assert_eq!(prev_set(&b, 3), Some(3));
        assert_eq!(prev_set(&b, 2), None);
        range_bits(&mut b, 64, 0, 64);
        assert_eq!(b, vec![u64::MAX]);
        assert_eq!(prev_set(&b, 63), Some(63));
        range_bits(&mut b, 0, 0, 0);
        assert_eq!(next_set(&b, 0), None);
    }
}
