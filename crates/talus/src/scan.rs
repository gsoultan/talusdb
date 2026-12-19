//! Time-range scans (DESIGN.md 9): a k-way merge, in timestamp order, over the
//! data files and in-memory rows that overlap the range.

use core::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::Arc;

use talus_env::Env;
use talus_format::block::Columns;
use talus_format::{Codecs, DecodedBlock};

use crate::arena::Arena;
use crate::datafile::DataFile;
use crate::db::{Talus, lock};
use crate::error::{Error, Result};

/// What to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<'a> {
    /// First timestamp included.
    pub start: u64,
    /// First timestamp excluded.
    pub end: u64,
    /// Only rows from this source, if set.
    pub source: Option<&'a [u8]>,
}

impl<'a> Query<'a> {
    /// Rows with `start <= ts < end`.
    pub fn range(start: u64, end: u64) -> Self {
        Self { start, end, source: None }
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
}

/// One row passed to a scan callback. Borrowed: copy what you keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row<'a> {
    /// Nanoseconds since the Unix epoch.
    pub ts: u64,
    /// Source name.
    pub source: &'a [u8],
    /// Severity.
    pub severity: u8,
    /// Log line.
    pub body: &'a [u8],
}

/// What a scan did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanStats {
    /// Rows passed to the callback.
    pub rows: u64,
    /// Data files that overlapped the range.
    pub files: u64,
    /// Blocks read and decoded.
    pub blocks: u64,
    /// In-memory rows that matched.
    pub memory_rows: u64,
}

#[derive(Debug, Clone, Copy)]
struct MemRow {
    ts: u64,
    severity: u8,
    src: (usize, usize),
    body: (usize, usize),
}

#[derive(Debug, Default)]
struct FileCursor {
    file: usize,
    next_block: usize,
    end_block: usize,
    buf: Vec<u8>,
    block: DecodedBlock,
    pos: usize,
    stop: usize,
    source: Option<u32>,
}

/// Reusable scan state: keep one per thread and pass it to [`Talus::scan`]
/// so repeated scans reuse their buffers.
pub struct Scanner<E: Env> {
    files: Vec<Arc<DataFile<E>>>,
    cursors: Vec<FileCursor>,
    live: usize,
    mem: Vec<MemRow>,
    mem_bytes: Vec<u8>,
    heap: BinaryHeap<Reverse<(u64, usize)>>,
    codecs: Codecs,
}

impl<E: Env> core::fmt::Debug for Scanner<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Scanner").field("files", &self.files.len()).finish_non_exhaustive()
    }
}

impl<E: Env> Default for Scanner<E> {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            cursors: Vec::new(),
            live: 0,
            mem: Vec::new(),
            mem_bytes: Vec::new(),
            heap: BinaryHeap::new(),
            codecs: Codecs::new(),
        }
    }
}

impl<E: Env> Scanner<E> {
    /// Creates an empty scanner.
    pub fn new() -> Self {
        Self::default()
    }

    fn copy_arena(&mut self, a: &Arena, q: &Query<'_>) {
        let (lo, hi) = a.time_range();
        if a.is_empty() || hi < q.start || lo >= q.end {
            return;
        }
        let want = match q.source {
            Some(name) => match a.dict().find(name) {
                Some(id) => Some(id),
                None => return,
            },
            None => None,
        };
        for (i, &ts) in a.timestamps().iter().enumerate() {
            if ts < q.start || ts >= q.end {
                continue;
            }
            let Some(r) = a.row(i) else { continue };
            if want.is_some_and(|id| id != r.source) {
                continue;
            }
            let name = a.dict().get(r.source).unwrap_or_default();
            let s0 = self.mem_bytes.len();
            self.mem_bytes.extend_from_slice(name);
            let b0 = self.mem_bytes.len();
            self.mem_bytes.extend_from_slice(r.body);
            self.mem.push(MemRow {
                ts,
                severity: r.severity,
                src: (s0, name.len()),
                body: (b0, r.body.len()),
            });
        }
    }
}

impl FileCursor {
    /// Moves to the next matching row, loading blocks as needed. Returns its
    /// timestamp, or `None` at the end.
    fn settle<E: Env>(
        &mut self,
        file: &DataFile<E>,
        q: &Query<'_>,
        codecs: &mut Codecs,
        blocks: &mut u64,
    ) -> Result<Option<u64>> {
        loop {
            while self.pos < self.stop {
                let Some(r) = self.block.row(self.pos) else { return Err(Error::Corrupt("block row")) };
                if self.source.is_none_or(|s| s == r.source) {
                    return Ok(Some(r.ts));
                }
                self.pos += 1;
            }
            if self.next_block >= self.end_block {
                return Ok(None);
            }
            file.read_block(self.next_block, &mut self.buf)?;
            self.block.decode(&self.buf, Columns::NO_BODY, codecs)?;
            *blocks += 1;
            self.next_block += 1;
            let ts = self.block.timestamps();
            self.pos = ts.partition_point(|&t| t < q.start);
            self.stop = ts.partition_point(|&t| t < q.end);
            // Bodies only for the rows this query returns.
            self.block.decode_bodies(&self.buf, self.pos..self.stop, self.source, codecs)?;
        }
    }
}

impl<E: Env> Talus<E> {
    /// Creates a scanner for [`Talus::scan`].
    pub fn scanner(&self) -> Scanner<E> {
        Scanner::new()
    }

    /// Calls `f` for every row matching `q`, in timestamp order (rows with the
    /// same timestamp come in no particular order). Return `false` from `f`
    /// to stop early. Sees every write that returned before the scan began.
    pub fn scan(
        &self,
        q: &Query<'_>,
        s: &mut Scanner<E>,
        mut f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        let mut st = ScanStats::default();
        s.files.clear();
        s.mem.clear();
        s.mem_bytes.clear();
        s.live = 0;
        if q.start >= q.end {
            return Ok(st);
        }
        // Snapshot: files and buffers change only while both the file list
        // and the shard are locked, so every row is seen exactly once.
        let files = lock(&self.inner.files);
        for file in files.iter() {
            if file.meta.max_ts >= q.start && file.meta.min_ts < q.end {
                s.files.push(Arc::clone(file));
            }
        }
        for shard in &self.inner.shards {
            let g = lock(&shard.state);
            s.copy_arena(&g.active, q);
            for a in &g.pending {
                s.copy_arena(a, q);
            }
        }
        drop(files);
        st.files = s.files.len() as u64;
        st.memory_rows = s.mem.len() as u64;
        s.mem.sort_unstable_by_key(|r| r.ts);

        let Scanner { files, cursors, live, mem, mem_bytes, heap, codecs } = s;
        heap.clear();
        for (i, file) in files.iter().enumerate() {
            let source = match q.source {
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
            c.file = i;
            c.next_block = blocks.start;
            c.end_block = blocks.end;
            c.pos = 0;
            c.stop = 0;
            c.source = source;
            if let Some(ts) = c.settle(file, q, codecs, &mut st.blocks)? {
                heap.push(Reverse((ts, *live)));
            }
            *live += 1;
        }
        const MEM: usize = usize::MAX;
        let mut mem_pos = 0usize;
        if let Some(r) = mem.first() {
            heap.push(Reverse((r.ts, MEM)));
        }

        while let Some(Reverse((_, c))) = heap.pop() {
            // Emit from cursor `c` while it stays the smallest.
            loop {
                let next = if c == MEM {
                    let Some(r) = mem.get(mem_pos) else { break };
                    let row = Row {
                        ts: r.ts,
                        source: mem_bytes.get(r.src.0..r.src.0 + r.src.1).unwrap_or_default(),
                        severity: r.severity,
                        body: mem_bytes.get(r.body.0..r.body.0 + r.body.1).unwrap_or_default(),
                    };
                    st.rows += 1;
                    if !f(row) {
                        return Ok(st);
                    }
                    mem_pos += 1;
                    mem.get(mem_pos).map(|r| r.ts)
                } else {
                    let Some(cur) = cursors.get_mut(c) else { break };
                    let Some(file) = files.get(cur.file) else { break };
                    let Some(r) = cur.block.row(cur.pos) else { break };
                    let row = Row {
                        ts: r.ts,
                        source: file.source_name(r.source),
                        severity: r.severity,
                        body: r.body,
                    };
                    st.rows += 1;
                    if !f(row) {
                        return Ok(st);
                    }
                    cur.pos += 1;
                    cur.settle(file, q, codecs, &mut st.blocks)?
                };
                match next {
                    Some(ts) if heap.peek().is_none_or(|p| ts <= p.0.0) => continue,
                    Some(ts) => {
                        heap.push(Reverse((ts, c)));
                        break;
                    }
                    None => break,
                }
            }
        }
        Ok(st)
    }
}
