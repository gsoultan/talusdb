//! In-memory buffers (DESIGN.md 5.3). Rows are appended to chunks of
//! preallocated columns, so inserting never allocates once a buffer has been
//! used; full buffers are sorted and written out by the flusher, then reused.
//! Queries share the chunks that are full, and copy only the unfinished one.

use std::sync::Arc;

use talus_wal::Lsn;

use crate::batch;
use crate::error::{Error, Result};

/// Interns source names inside one buffer. Open addressing over a byte
/// buffer; `clear` keeps every allocation.
#[derive(Debug, Default)]
pub(crate) struct SourceDict {
    bytes: Vec<u8>,
    ends: Vec<u32>,
    /// 0 = empty, otherwise the high half of the name's hash above
    /// id + 1, so a probe compares names only when their hashes agree.
    slots: Vec<u64>,
}

#[inline]
fn slot_of(h: u64, id: u32) -> u64 {
    (h & !0xFFFF_FFFF) | u64::from(id.wrapping_add(1))
}

#[inline]
fn same_hash(slot: u64, h: u64) -> bool {
    (slot ^ h) >> 32 == 0
}

#[inline]
fn hash(b: &[u8]) -> u64 {
    talus_format::fuse::hash_bytes(b)
}

impl SourceDict {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn get(&self, id: u32) -> Option<&[u8]> {
        let i = id as usize;
        let end = *self.ends.get(i)? as usize;
        let start = if i == 0 { 0 } else { *self.ends.get(i - 1)? as usize };
        self.bytes.get(start..end)
    }

    pub fn find(&self, name: &[u8]) -> Option<u32> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let h = hash(name);
        let mut i = h as usize & mask;
        loop {
            match self.slots.get(i).copied() {
                Some(0) | None => return None,
                Some(s) if same_hash(s, h) && self.is(s, name) => return Some((s as u32).wrapping_sub(1)),
                Some(_) => i = (i + 1) & mask,
            }
        }
    }

    pub fn intern(&mut self, name: &[u8]) -> Result<u32> {
        if (self.ends.len() + 1) * 2 > self.slots.len() {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let h = hash(name);
        let mut i = h as usize & mask;
        loop {
            match self.slots.get(i).copied() {
                Some(0) => break,
                Some(s) if same_hash(s, h) && self.is(s, name) => return Ok((s as u32).wrapping_sub(1)),
                Some(_) => i = (i + 1) & mask,
                None => return Err(Error::Corrupt("source table")),
            }
        }
        // Ids stop one short of u32::MAX: a slot stores id + 1 in 32 bits.
        let id = u32::try_from(self.ends.len())
            .ok()
            .filter(|&id| id < u32::MAX)
            .ok_or(Error::TooLarge("sources"))?;
        self.bytes.extend_from_slice(name);
        let end = u32::try_from(self.bytes.len()).map_err(|_| Error::TooLarge("source names"))?;
        self.ends.push(end);
        if let Some(slot) = self.slots.get_mut(i) {
            *slot = slot_of(h, id);
        }
        Ok(id)
    }

    /// Whether the entry in `slot` is `name`.
    #[inline]
    fn is(&self, slot: u64, name: &[u8]) -> bool {
        self.get((slot as u32).wrapping_sub(1)).is_some_and(|n| talus_format::fuse::bytes_eq(n, name))
    }

    fn grow(&mut self) {
        let n = (self.slots.len() * 2).max(16);
        self.slots.clear();
        self.slots.resize(n, 0);
        let mask = n - 1;
        let mut start = 0usize;
        for (id, &end) in self.ends.iter().enumerate() {
            let name = self.bytes.get(start..end as usize).unwrap_or_default();
            start = end as usize;
            let h = hash(name);
            let mut i = h as usize & mask;
            while let Some(slot) = self.slots.get_mut(i) {
                if *slot == 0 {
                    *slot = slot_of(h, id as u32);
                    break;
                }
                i = (i + 1) & mask;
            }
        }
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
        self.slots.fill(0);
    }
}

/// Rows a chunk holds at most, as a power of two.
const CHUNK_BITS: u32 = 10;
/// Rows a chunk holds at most.
pub(crate) const CHUNK_ROWS: usize = 1 << CHUNK_BITS;
/// Bytes of log lines and fields a chunk holds at most, unless one row alone
/// is bigger.
const CHUNK_BYTES: usize = 128 << 10;

/// A run of rows in arrival order. A full chunk never changes, so queries
/// share it with the buffer instead of copying its rows.
#[derive(Debug)]
pub(crate) struct Chunk {
    ts: Vec<u64>,
    src: Vec<u32>,
    sev: Vec<u8>,
    /// Where each row's log line and raw fields (see `talus_format::fields`)
    /// end in `bytes`; the line comes first.
    ends: Vec<[u32; 2]>,
    bytes: Vec<u8>,
    dict: SourceDict,
    /// This chunk's source ids to the buffer's.
    global: Vec<u32>,
    min_ts: u64,
    max_ts: u64,
    /// Rows are in time order.
    sorted: bool,
}

/// A row borrowed from a [`Chunk`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChunkRow<'a> {
    pub ts: u64,
    /// Source id in the chunk.
    pub source: u32,
    pub severity: u8,
    pub body: &'a [u8],
    pub fields: &'a [u8],
}

impl Chunk {
    pub fn new() -> Self {
        Self {
            ts: Vec::with_capacity(CHUNK_ROWS),
            src: Vec::with_capacity(CHUNK_ROWS),
            sev: Vec::with_capacity(CHUNK_ROWS),
            ends: Vec::with_capacity(CHUNK_ROWS),
            bytes: Vec::with_capacity(CHUNK_BYTES),
            dict: SourceDict::default(),
            global: Vec::new(),
            min_ts: u64::MAX,
            max_ts: 0,
            sorted: true,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ts.is_empty()
    }

    fn fits(&self, bytes: usize) -> bool {
        self.ts.is_empty() || (self.ts.len() < CHUNK_ROWS && self.bytes.len() + bytes <= CHUNK_BYTES)
    }

    fn clear(&mut self) {
        self.ts.clear();
        self.src.clear();
        self.sev.clear();
        self.ends.clear();
        self.bytes.clear();
        // Do not keep what one huge row took.
        self.bytes.shrink_to(CHUNK_BYTES);
        self.dict.clear();
        self.global.clear();
        self.min_ts = u64::MAX;
        self.max_ts = 0;
        self.sorted = true;
    }

    /// Makes this a copy of `o`, reusing its memory.
    pub fn copy_from(&mut self, o: &Self) {
        self.ts.clone_from(&o.ts);
        self.src.clone_from(&o.src);
        self.sev.clone_from(&o.sev);
        self.ends.clone_from(&o.ends);
        self.bytes.clear();
        self.bytes.shrink_to(CHUNK_BYTES);
        self.bytes.extend_from_slice(&o.bytes);
        self.dict.bytes.clone_from(&o.dict.bytes);
        self.dict.ends.clone_from(&o.dict.ends);
        self.dict.slots.clone_from(&o.dict.slots);
        self.global.clone_from(&o.global);
        (self.min_ts, self.max_ts, self.sorted) = (o.min_ts, o.max_ts, o.sorted);
    }

    pub fn dict(&self) -> &SourceDict {
        &self.dict
    }

    pub fn time_range(&self) -> (u64, u64) {
        (self.min_ts, self.max_ts)
    }

    /// Whether a row may lie in `start..end`.
    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        !self.is_empty() && self.max_ts >= start && self.min_ts < end
    }

    pub fn is_sorted(&self) -> bool {
        self.sorted
    }

    pub fn timestamps(&self) -> &[u64] {
        &self.ts
    }

    #[inline]
    pub fn row(&self, i: usize) -> Option<ChunkRow<'_>> {
        let [b, f] = *self.ends.get(i)?;
        let start = if i == 0 { 0 } else { self.ends.get(i - 1)?[1] as usize };
        Some(ChunkRow {
            ts: *self.ts.get(i)?,
            source: *self.src.get(i)?,
            severity: *self.sev.get(i)?,
            body: self.bytes.get(start..b as usize)?,
            fields: self.bytes.get(b as usize..f as usize)?,
        })
    }
}

/// One in-memory buffer of rows, in arrival order.
#[derive(Debug)]
pub(crate) struct Arena {
    /// Full chunks, shared with running queries.
    full: Vec<Arc<Chunk>>,
    /// The chunk rows go to.
    open: Chunk,
    /// Empty chunks to use next.
    spare: Vec<Arc<Chunk>>,
    dict: SourceDict,
    rows: usize,
    bytes: usize,
    cap_rows: usize,
    cap_bytes: usize,
    /// Log position of the first record in this buffer.
    first: Option<Lsn>,
    /// Log position just after the last record in this buffer.
    end: Lsn,
}

/// A row borrowed from an [`Arena`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct ArenaRow<'a> {
    pub ts: u64,
    /// Source id in the buffer.
    pub source: u32,
    pub severity: u8,
    pub body: &'a [u8],
    pub fields: &'a [u8],
}

impl Arena {
    pub fn new(cap_rows: usize, cap_bytes: usize) -> Self {
        Self {
            full: Vec::with_capacity(cap_rows.div_ceil(CHUNK_ROWS)),
            open: Chunk::new(),
            spare: Vec::new(),
            dict: SourceDict::default(),
            rows: 0,
            bytes: 0,
            cap_rows,
            cap_bytes,
            first: None,
            end: Lsn::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.rows
    }

    pub fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// True if `rows` more rows with `body` more bytes fit.
    pub fn fits(&self, rows: usize, body: u64) -> bool {
        self.rows + rows <= self.cap_rows && self.bytes as u64 + body <= self.cap_bytes as u64
    }

    /// True if an empty buffer of this size could hold the batch.
    pub fn could_fit(&self, rows: usize, body: u64) -> bool {
        rows <= self.cap_rows && body <= self.cap_bytes as u64
    }

    pub fn end(&self) -> Lsn {
        self.end
    }

    pub fn dict(&self) -> &SourceDict {
        &self.dict
    }

    /// Appends the rows of an encoded batch stored in the log at `at`..`end`.
    /// The caller checked [`Arena::fits`].
    pub fn insert(&mut self, batch_bytes: &[u8], at: Lsn, end: Lsn) -> Result<()> {
        let Self { full, open, spare, dict, rows, bytes, .. } = self;
        batch::for_each_row(batch_bytes, |r| {
            let need = r.body.len() + r.fields.len();
            if !open.fits(need) {
                let mut next = spare.pop().unwrap_or_else(|| Arc::new(Chunk::new()));
                let c = Arc::get_mut(&mut next).ok_or(Error::Corrupt("spare chunk is shared"))?;
                core::mem::swap(c, open);
                full.push(next);
            }
            let off = |n: usize| u32::try_from(n).map_err(|_| Error::TooLarge("buffer bytes"));
            let id = open.dict.intern(r.source)?;
            if id as usize == open.global.len() {
                open.global.push(dict.intern(r.source)?);
            }
            open.bytes.extend_from_slice(r.body);
            let b = off(open.bytes.len())?;
            open.bytes.extend_from_slice(r.fields);
            open.ends.push([b, off(open.bytes.len())?]);
            open.ts.push(r.ts);
            open.src.push(id);
            open.sev.push(r.severity);
            open.sorted &= r.ts >= open.max_ts;
            open.min_ts = open.min_ts.min(r.ts);
            open.max_ts = open.max_ts.max(r.ts);
            *rows += 1;
            *bytes += need;
            Ok(())
        })?;
        if self.first.is_none() {
            self.first = Some(at);
        }
        self.end = end;
        Ok(())
    }

    /// Adds the chunks that overlap `start..end` to `out`. Full ones are
    /// shared; the one still being filled is copied into a chunk of `copies`.
    pub fn snapshot(&self, start: u64, end: u64, out: &mut Vec<Arc<Chunk>>, copies: &mut Copies) {
        out.extend(self.full.iter().filter(|c| c.overlaps(start, end)).cloned());
        if self.open.overlaps(start, end) {
            out.push(copies.copy(&self.open));
        }
    }

    fn chunks(&self) -> impl Iterator<Item = &Chunk> {
        self.full.iter().map(|c| &**c).chain([&self.open])
    }

    /// Every row's timestamp and id, ids rising in arrival order.
    pub fn timestamps(&self) -> impl Iterator<Item = (u64, u32)> {
        self.chunks().enumerate().flat_map(|(c, k)| {
            k.ts.iter().enumerate().map(move |(i, &ts)| (ts, ((c as u32) << CHUNK_BITS) | i as u32))
        })
    }

    /// The row with this id.
    #[inline]
    pub fn row(&self, id: u32) -> Option<ArenaRow<'_>> {
        let c = (id >> CHUNK_BITS) as usize;
        let k = match self.full.get(c) {
            Some(k) => k,
            None if c == self.full.len() => &self.open,
            None => return None,
        };
        let r = k.row(id as usize % CHUNK_ROWS)?;
        Some(ArenaRow {
            ts: r.ts,
            source: *k.global.get(r.source as usize)?,
            severity: r.severity,
            body: r.body,
            fields: r.fields,
        })
    }

    /// Empties the buffer, keeping its memory, except chunks a query still
    /// reads.
    pub fn clear(&mut self) {
        for mut k in self.full.drain(..) {
            if let Some(c) = Arc::get_mut(&mut k) {
                c.clear();
                self.spare.push(k);
            }
        }
        self.open.clear();
        self.dict.clear();
        self.rows = 0;
        self.bytes = 0;
        self.first = None;
        self.end = Lsn::default();
    }
}

/// Chunks a query copies unfinished ones into, reused by the next query.
#[derive(Debug, Default)]
pub(crate) struct Copies {
    chunks: Vec<Arc<Chunk>>,
    used: usize,
}

impl Copies {
    /// Call once the chunks given out before are dropped.
    pub fn reset(&mut self) {
        self.used = 0;
    }

    fn copy(&mut self, from: &Chunk) -> Arc<Chunk> {
        let i = self.used;
        self.used += 1;
        if let Some(k) = self.chunks.get_mut(i)
            && let Some(c) = Arc::get_mut(k)
        {
            c.copy_from(from);
            return Arc::clone(k);
        }
        let mut c = Chunk::new();
        c.copy_from(from);
        let c = Arc::new(c);
        match self.chunks.get_mut(i) {
            Some(k) => *k = Arc::clone(&c),
            None => self.chunks.push(Arc::clone(&c)),
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WriteBatch;

    /// Source names that differ only in their last bytes must spread over
    /// the slots (the old hash put 50 `svc-NN` names in 5 of 128).
    #[test]
    fn similar_sources_spread_over_slots() {
        let slots: std::collections::HashSet<u64> =
            (0..50).map(|i| hash(format!("svc-{i:02}").as_bytes()) & 127).collect();
        assert!(slots.len() >= 35, "50 names in {} of 128 slots", slots.len());
    }

    #[test]
    fn dict_interns_and_finds() {
        let mut d = SourceDict::default();
        let names: Vec<Vec<u8>> = (0..1000).map(|i| format!("host-{i}").into_bytes()).collect();
        for (i, n) in names.iter().enumerate() {
            assert_eq!(d.intern(n).unwrap(), i as u32);
        }
        for (i, n) in names.iter().enumerate() {
            assert_eq!(d.intern(n).unwrap(), i as u32);
            assert_eq!(d.find(n), Some(i as u32));
            assert_eq!(d.get(i as u32), Some(n.as_slice()));
        }
        assert_eq!(d.find(b"nope"), None);
        d.clear();
        assert_eq!(d.find(b"host-1"), None);
        assert_eq!(d.intern(b"").unwrap(), 0);
        assert_eq!(d.get(0), Some(&b""[..]));
    }

    #[test]
    fn arena_insert_and_read() {
        let mut a = Arena::new(4, 100);
        let mut b = WriteBatch::new();
        b.push(9, b"a", 1, b"x").unwrap();
        b.push(3, b"b", 2, b"yy").unwrap();
        assert!(a.fits(2, 3));
        a.insert(b.bytes(), Lsn { segment: 1, offset: 32 }, Lsn { segment: 1, offset: 80 }).unwrap();
        let r = a.row(1).unwrap();
        assert_eq!((r.ts, r.severity, r.body), (3, 2, &b"yy"[..]));
        assert_eq!(a.dict().get(r.source), Some(&b"b"[..]));
        assert!(!a.fits(3, 1));
        assert!(a.row(2).is_none());
        a.clear();
        assert!(a.is_empty());
    }

    #[test]
    fn queries_share_full_chunks() {
        let at = Lsn { segment: 1, offset: 32 };
        let n = 5 * CHUNK_ROWS + 7;
        let mut a = Arena::new(n * 2, 1 << 30);
        let fill = |a: &mut Arena| {
            for i in 0..n as u64 {
                let mut b = WriteBatch::new();
                // One row bigger than a chunk, among small ones.
                let body = vec![b'x'; if i == 2000 { 2 * CHUNK_BYTES } else { 5 }];
                b.push(i, format!("s{}", i % 3).as_bytes(), 1, &body).unwrap();
                a.insert(b.bytes(), at, at).unwrap();
            }
        };
        fill(&mut a);
        let ids: Vec<(u64, u32)> = a.timestamps().collect();
        assert_eq!(ids.len(), n);
        assert!(ids.is_sorted());
        for &(ts, id) in &ids {
            let r = a.row(id).unwrap();
            assert_eq!(r.ts, ts);
            assert_eq!(a.dict().get(r.source).unwrap(), format!("s{}", ts % 3).as_bytes());
        }
        let (mut out, mut copies) = (Vec::new(), Copies::default());
        a.snapshot(0, u64::MAX, &mut out, &mut copies);
        assert_eq!(out.iter().map(|c| c.timestamps().len()).sum::<usize>(), n);
        assert_eq!(out.iter().filter(|c| !a.full.iter().any(|f| Arc::ptr_eq(c, f))).count(), 1);
        // A query keeps its rows while the buffer is emptied and refilled.
        let full = a.full.len();
        a.clear();
        assert_eq!(a.spare.len(), 0);
        fill(&mut a);
        assert!(out.iter().flat_map(|c| c.timestamps()).copied().eq(0..n as u64));
        out.clear();
        a.clear();
        assert_eq!(a.spare.len(), full);
        assert!(a.spare.iter().all(|c| c.bytes.capacity() <= CHUNK_BYTES));
    }
}
