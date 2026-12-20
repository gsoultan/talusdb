//! In-memory buffers (DESIGN.md 5.3). Rows are appended to preallocated
//! columns, so inserting never allocates once a buffer has been used; full
//! buffers are sorted and written out by the flusher, then reused.

use talus_wal::Lsn;

use crate::batch;
use crate::error::{Error, Result};

/// Interns source names inside one buffer. Open addressing over a byte
/// buffer; `clear` keeps every allocation.
#[derive(Debug, Default)]
pub(crate) struct SourceDict {
    bytes: Vec<u8>,
    ends: Vec<u32>,
    /// 0 = empty, otherwise id + 1.
    slots: Vec<u32>,
}

#[inline]
fn hash(b: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = b.len() as u64;
    let (chunks, rest) = b.as_chunks::<8>();
    for c in chunks {
        h = (h.rotate_left(5) ^ u64::from_le_bytes(*c)).wrapping_mul(K);
    }
    let mut a = [0u8; 8];
    if let Some(dst) = a.get_mut(..rest.len()) {
        dst.copy_from_slice(rest);
    }
    h = (h.rotate_left(5) ^ u64::from_le_bytes(a)).wrapping_mul(K);
    h ^ (h >> 29)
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
        let mut i = hash(name) as usize & mask;
        loop {
            match self.slots.get(i).copied() {
                Some(0) | None => return None,
                Some(s) if self.get(s - 1) == Some(name) => return Some(s - 1),
                Some(_) => i = (i + 1) & mask,
            }
        }
    }

    pub fn intern(&mut self, name: &[u8]) -> Result<u32> {
        if (self.ends.len() + 1) * 2 > self.slots.len() {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut i = hash(name) as usize & mask;
        loop {
            match self.slots.get(i).copied() {
                Some(0) => break,
                Some(s) if self.get(s - 1) == Some(name) => return Ok(s - 1),
                Some(_) => i = (i + 1) & mask,
                None => return Err(Error::Corrupt("source table")),
            }
        }
        let id = u32::try_from(self.ends.len()).map_err(|_| Error::TooLarge("sources"))?;
        self.bytes.extend_from_slice(name);
        let end = u32::try_from(self.bytes.len()).map_err(|_| Error::TooLarge("source names"))?;
        self.ends.push(end);
        if let Some(slot) = self.slots.get_mut(i) {
            *slot = id + 1;
        }
        Ok(id)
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
            let mut i = hash(name) as usize & mask;
            while let Some(slot) = self.slots.get_mut(i) {
                if *slot == 0 {
                    *slot = id as u32 + 1;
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

/// One in-memory buffer of rows, in arrival order.
#[derive(Debug)]
pub(crate) struct Arena {
    ts: Vec<u64>,
    src: Vec<u32>,
    sev: Vec<u8>,
    ends: Vec<u32>,
    body: Vec<u8>,
    /// Raw fields of each row (see `talus_format::fields`), and where each
    /// row's fields end.
    fends: Vec<u32>,
    fields: Vec<u8>,
    dict: SourceDict,
    cap_rows: usize,
    cap_bytes: usize,
    /// Log position of the first record in this buffer.
    first: Option<Lsn>,
    /// Log position just after the last record in this buffer.
    end: Lsn,
    min_ts: u64,
    max_ts: u64,
}

/// A row borrowed from an [`Arena`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct ArenaRow<'a> {
    pub ts: u64,
    pub source: u32,
    pub severity: u8,
    pub body: &'a [u8],
    pub fields: &'a [u8],
}

impl Arena {
    pub fn new(cap_rows: usize, cap_bytes: usize) -> Self {
        Self {
            ts: Vec::with_capacity(cap_rows),
            src: Vec::with_capacity(cap_rows),
            sev: Vec::with_capacity(cap_rows),
            ends: Vec::with_capacity(cap_rows),
            body: Vec::with_capacity(cap_bytes),
            fends: Vec::with_capacity(cap_rows),
            fields: Vec::new(),
            dict: SourceDict::default(),
            cap_rows,
            cap_bytes,
            first: None,
            end: Lsn::default(),
            min_ts: u64::MAX,
            max_ts: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.ts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ts.is_empty()
    }

    /// True if `rows` more rows with `body` more bytes fit.
    pub fn fits(&self, rows: usize, body: u64) -> bool {
        self.ts.len() + rows <= self.cap_rows
            && (self.body.len() + self.fields.len()) as u64 + body <= self.cap_bytes as u64
    }

    /// True if an empty buffer of this size could hold the batch.
    pub fn could_fit(&self, rows: usize, body: u64) -> bool {
        rows <= self.cap_rows && body <= self.cap_bytes as u64
    }

    pub fn end(&self) -> Lsn {
        self.end
    }

    pub fn time_range(&self) -> (u64, u64) {
        (self.min_ts, self.max_ts)
    }

    pub fn dict(&self) -> &SourceDict {
        &self.dict
    }

    /// Appends the rows of an encoded batch stored in the log at `at`..`end`.
    /// The caller checked [`Arena::fits`].
    pub fn insert(&mut self, batch_bytes: &[u8], at: Lsn, end: Lsn) -> Result<()> {
        let Self { ts, src, sev, ends, body, fends, fields, dict, min_ts, max_ts, .. } = self;
        batch::for_each_row(batch_bytes, |r| {
            let id = dict.intern(r.source)?;
            body.extend_from_slice(r.body);
            let e = u32::try_from(body.len()).map_err(|_| Error::TooLarge("buffer bytes"))?;
            fields.extend_from_slice(r.fields);
            let fe = u32::try_from(fields.len()).map_err(|_| Error::TooLarge("buffer bytes"))?;
            fends.push(fe);
            ts.push(r.ts);
            src.push(id);
            sev.push(r.severity);
            ends.push(e);
            *min_ts = (*min_ts).min(r.ts);
            *max_ts = (*max_ts).max(r.ts);
            Ok(())
        })?;
        if self.first.is_none() {
            self.first = Some(at);
        }
        self.end = end;
        Ok(())
    }

    #[inline]
    pub fn timestamps(&self) -> &[u64] {
        &self.ts
    }

    #[inline]
    pub fn row(&self, i: usize) -> Option<ArenaRow<'_>> {
        let end = *self.ends.get(i)? as usize;
        let start = if i == 0 { 0 } else { *self.ends.get(i - 1)? as usize };
        let fend = *self.fends.get(i)? as usize;
        let fstart = if i == 0 { 0 } else { *self.fends.get(i - 1)? as usize };
        Some(ArenaRow {
            ts: *self.ts.get(i)?,
            source: *self.src.get(i)?,
            severity: *self.sev.get(i)?,
            body: self.body.get(start..end)?,
            fields: self.fields.get(fstart..fend)?,
        })
    }

    /// Empties the buffer, keeping its memory.
    pub fn clear(&mut self) {
        self.ts.clear();
        self.src.clear();
        self.sev.clear();
        self.ends.clear();
        self.body.clear();
        self.fends.clear();
        self.fields.clear();
        self.dict.clear();
        self.first = None;
        self.end = Lsn::default();
        self.min_ts = u64::MAX;
        self.max_ts = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WriteBatch;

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
        assert_eq!(a.time_range(), (3, 9));
        assert!(!a.fits(3, 1));
        assert!(a.row(2).is_none());
        a.clear();
        assert!(a.is_empty());
    }
}
