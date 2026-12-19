//! Write batches. A batch's bytes are also its write-ahead log record, so a
//! write copies each row once into the log buffer and once into memory.

use talus_format::cursor::Cursor;

use crate::error::{Error, Result};

/// Longest source name, in bytes.
pub const MAX_SOURCE: usize = u16::MAX as usize;
/// Longest log line, in bytes.
pub const MAX_BODY: usize = 16 << 20;

/// Row layout: ts u64 | severity u8 | source len u16 | body len u32 | source | body.
const ROW_HEADER: usize = 8 + 1 + 2 + 4;

/// Rows to write together. Reuse one batch: [`WriteBatch::clear`] keeps its
/// memory, so steady-state writes allocate nothing.
#[derive(Debug, Default, Clone)]
pub struct WriteBatch {
    buf: Vec<u8>,
    rows: u32,
    body_bytes: u64,
}

impl WriteBatch {
    /// Creates an empty batch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty batch with room for `bytes` bytes of rows.
    pub fn with_capacity(bytes: usize) -> Self {
        Self { buf: Vec::with_capacity(bytes), rows: 0, body_bytes: 0 }
    }

    /// Adds a row: timestamp (nanoseconds since the Unix epoch), source name
    /// (for example a host or service), severity and the log line.
    #[inline]
    pub fn push(&mut self, ts: u64, source: &[u8], severity: u8, body: &[u8]) -> Result<()> {
        let src_len = u16::try_from(source.len()).map_err(|_| Error::TooLarge("source name"))?;
        if body.len() > MAX_BODY {
            return Err(Error::TooLarge("log line"));
        }
        let rows = self.rows.checked_add(1).ok_or(Error::TooLarge("rows per batch"))?;
        self.buf.reserve(ROW_HEADER + source.len() + body.len());
        self.buf.extend_from_slice(&ts.to_le_bytes());
        self.buf.push(severity);
        self.buf.extend_from_slice(&src_len.to_le_bytes());
        self.buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(source);
        self.buf.extend_from_slice(body);
        self.rows = rows;
        self.body_bytes += body.len() as u64;
        Ok(())
    }

    /// Number of rows.
    pub fn len(&self) -> usize {
        self.rows as usize
    }

    /// True if the batch has no rows.
    pub fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// Encoded size in bytes.
    pub fn size(&self) -> usize {
        self.buf.len()
    }

    /// Removes all rows, keeping the memory.
    pub fn clear(&mut self) {
        self.buf.clear();
        self.rows = 0;
        self.body_bytes = 0;
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn body_bytes(&self) -> u64 {
        self.body_bytes
    }
}

/// One row of an encoded batch.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BatchRow<'a> {
    pub ts: u64,
    pub severity: u8,
    pub source: &'a [u8],
    pub body: &'a [u8],
}

/// Calls `f` for each row of an encoded batch.
pub(crate) fn for_each_row(bytes: &[u8], mut f: impl FnMut(BatchRow<'_>) -> Result<()>) -> Result<()> {
    let mut c = Cursor::new(bytes);
    while !c.is_empty() {
        let ts = c.u64().map_err(|_| Error::Corrupt("batch row"))?;
        let severity = c.u8().map_err(|_| Error::Corrupt("batch row"))?;
        let src = c.array::<2>().map_err(|_| Error::Corrupt("batch row"))?;
        let body_len = c.u32().map_err(|_| Error::Corrupt("batch row"))?;
        let source = c.bytes(u16::from_le_bytes(src) as usize).map_err(|_| Error::Corrupt("batch row"))?;
        let body = c.bytes(body_len as usize).map_err(|_| Error::Corrupt("batch row"))?;
        f(BatchRow { ts, severity, source, body })?;
    }
    Ok(())
}

/// Row count and body bytes of an encoded batch.
pub(crate) fn measure(bytes: &[u8]) -> Result<(usize, u64)> {
    let (mut rows, mut body) = (0usize, 0u64);
    for_each_row(bytes, |r| {
        rows += 1;
        body += r.body.len() as u64;
        Ok(())
    })?;
    Ok((rows, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_round_trip() {
        let mut b = WriteBatch::new();
        b.push(5, b"web-1", 3, b"GET /").unwrap();
        b.push(7, b"", 0, b"").unwrap();
        let mut got = Vec::new();
        for_each_row(b.bytes(), |r| {
            got.push((r.ts, r.severity, r.source.to_vec(), r.body.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(got, vec![(5, 3, b"web-1".to_vec(), b"GET /".to_vec()), (7, 0, vec![], vec![])]);
        assert_eq!(measure(b.bytes()).unwrap(), (2, 5));
        assert!(b.push(1, &vec![0; MAX_SOURCE + 1], 0, b"").is_err());
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn truncated_batch_is_an_error_not_a_panic() {
        let mut b = WriteBatch::new();
        b.push(5, b"web-1", 3, b"GET /").unwrap();
        for cut in 0..b.bytes().len() {
            let r = for_each_row(&b.bytes()[..cut], |_| Ok(()));
            assert_eq!(r.is_ok(), cut == 0, "cut {cut}");
        }
    }
}
