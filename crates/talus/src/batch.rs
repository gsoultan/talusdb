//! Write batches. A batch's bytes are also its write-ahead log record, so a
//! write copies each row once into the log buffer and once into memory.

use talus_format::cursor::Cursor;
use talus_format::fields::{self, Value};

use crate::error::{Error, Result};

/// Longest source name, in bytes.
pub const MAX_SOURCE: usize = u16::MAX as usize;
/// Longest log line, in bytes.
pub const MAX_BODY: usize = 16 << 20;

/// Longest run of fields of one row, in bytes.
pub const MAX_FIELDS_BYTES: usize = 1 << 20;

/// Most fields of one row.
pub const MAX_FIELDS: usize = fields::MAX_ROW_FIELDS;

/// Row layout: ts u64 | severity u8 | source len u16 | body len u32 | source
/// | body | [fields len u32 | fields]. Bit 31 of the body length says the
/// row has fields (raw encoding in [`talus_format::fields`]); rows written
/// before fields existed never set it.
const ROW_HEADER: usize = 8 + 1 + 2 + 4;
const HAS_FIELDS: u32 = 1 << 31;

/// Rows to write together. Reuse one batch: [`WriteBatch::clear`] keeps its
/// memory, so steady-state writes allocate nothing.
#[derive(Debug, Default, Clone)]
pub struct WriteBatch {
    buf: Vec<u8>,
    rows: u32,
    body_bytes: u64,
    /// Offset of the last row's header, and of its fields length if it has
    /// fields.
    last: Option<(usize, Option<usize>)>,
    /// How many fields the last row has.
    last_fields: usize,
}

impl WriteBatch {
    /// Creates an empty batch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty batch with room for `bytes` bytes of rows.
    pub fn with_capacity(bytes: usize) -> Self {
        Self { buf: Vec::with_capacity(bytes), rows: 0, body_bytes: 0, last: None, last_fields: 0 }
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
        self.last = Some((self.buf.len(), None));
        self.last_fields = 0;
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

    /// Adds a field to the row pushed last: a key (for example `status`,
    /// `host` or `trace_id`) and a value (an integer, float, bool or
    /// string). Fields are stored as columns and can be filtered on (see
    /// [`crate::Filter`]). The same key may have values of different kinds
    /// in different rows; within one row, the last value of a key and kind
    /// wins. A row has at most [`MAX_FIELDS`] fields, those replaced
    /// included.
    ///
    /// ```
    /// # fn main() -> talus::Result<()> {
    /// let mut batch = talus::WriteBatch::new();
    /// batch.push(1_766_000_000_000_000_000, b"api-1", 3, b"GET /users 200 12ms")?;
    /// batch.field("status", 200)?;
    /// batch.field("path", "/users")?;
    /// batch.field("latency_ms", 12.5)?;
    /// # Ok(()) }
    /// ```
    pub fn field<'v>(&mut self, key: impl AsRef<[u8]>, value: impl Into<Value<'v>>) -> Result<()> {
        let Some((row, fields_at)) = self.last else {
            return Err(Error::InvalidQuery("field added before any row"));
        };
        if self.last_fields >= MAX_FIELDS {
            return Err(Error::TooLarge("fields per row"));
        }
        let key = key.as_ref();
        let value = value.into();
        let at = match fields_at {
            Some(at) => at,
            None => {
                let len_at = row + 8 + 1 + 2;
                let len = self.buf.get_mut(len_at..len_at + 4).ok_or(Error::Corrupt("batch row"))?;
                let mut b = [0u8; 4];
                b.copy_from_slice(len);
                len.copy_from_slice(&(u32::from_le_bytes(b) | HAS_FIELDS).to_le_bytes());
                let at = self.buf.len();
                self.buf.extend_from_slice(&[0; 4]);
                self.last = Some((row, Some(at)));
                at
            }
        };
        let before = self.buf.len();
        if let Err(e) = fields::put_raw(&mut self.buf, key, value) {
            self.buf.truncate(before);
            return Err(e.into());
        }
        let total = self.buf.len() - at - 4;
        if total > MAX_FIELDS_BYTES {
            self.buf.truncate(before);
            return Err(Error::TooLarge("fields of one row"));
        }
        self.last_fields += 1;
        self.body_bytes += (self.buf.len() - before) as u64;
        let len = self.buf.get_mut(at..at + 4).ok_or(Error::Corrupt("batch row"))?;
        len.copy_from_slice(&(total as u32).to_le_bytes());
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
        self.last = None;
        self.last_fields = 0;
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.buf
    }

    /// The batch as encoded bytes: the form it takes in the write-ahead
    /// log, and what hub sync ships.
    pub fn as_encoded(&self) -> &[u8] {
        &self.buf
    }

    /// Appends the rows of `encoded` (bytes of another batch, see
    /// [`WriteBatch::as_encoded`]), with their fields, adding the field
    /// `tag` (key, value) to each row if given. Whenever the batch reaches
    /// `max_bytes` or `max_rows` it is handed to `full`, which must write
    /// it; it is cleared after. A hub uses this to store rows nodes ship, tagged with
    /// the node they came from. Damaged input is an error; rows before it
    /// stay in the batch.
    pub fn append_encoded(
        &mut self,
        encoded: &[u8],
        tag: Option<(&str, &str)>,
        max_bytes: usize,
        max_rows: usize,
        mut full: impl FnMut(&WriteBatch) -> Result<()>,
    ) -> Result<()> {
        for_each_row(encoded, |r| {
            fields::check_raw(r.fields).map_err(|_| Error::Corrupt("batch row fields"))?;
            self.push(r.ts, r.source, r.severity, r.body)?;
            for (k, v) in fields::RawIter::new(r.fields) {
                self.field(k, v)?;
            }
            if let Some((k, v)) = tag {
                self.field(k, v)?;
            }
            if self.buf.len() >= max_bytes || self.len() >= max_rows {
                full(self)?;
                self.clear();
            }
            Ok(())
        })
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
    /// Raw fields (see [`talus_format::fields`]); empty if none.
    pub fields: &'a [u8],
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
        let body = c.bytes((body_len & !HAS_FIELDS) as usize).map_err(|_| Error::Corrupt("batch row"))?;
        let fields = if body_len & HAS_FIELDS != 0 {
            let n = c.u32().map_err(|_| Error::Corrupt("batch row"))?;
            if n as usize > MAX_FIELDS_BYTES {
                return Err(Error::Corrupt("batch row fields"));
            }
            c.bytes(n as usize).map_err(|_| Error::Corrupt("batch row"))?
        } else {
            &[]
        };
        f(BatchRow { ts, severity, source, body, fields })?;
    }
    Ok(())
}

/// Row count and body plus field bytes of an encoded batch. Checks the
/// fields of every row.
pub(crate) fn measure(bytes: &[u8]) -> Result<(usize, u64)> {
    let (mut rows, mut body) = (0usize, 0u64);
    for_each_row(bytes, |r| {
        rows += 1;
        body += (r.body.len() + r.fields.len()) as u64;
        fields::check_raw(r.fields).map_err(|_| Error::Corrupt("batch row fields"))?;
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
        b.push(9, b"x", 1, b"y").unwrap();
        b.field("status", 500).unwrap();
        b.field("host", "api-1").unwrap();
        let mut seen = Vec::new();
        for_each_row(b.bytes(), |r| {
            seen.push((r.body.to_vec(), talus_format::fields::RawIter::new(r.fields).count()));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![(b"GET /".to_vec(), 0), (vec![], 0), (b"y".to_vec(), 2)]);
        assert!(b.field(vec![b'k'; 256], 1).is_err());
        assert!(b.field("big", &vec![b'v'; 70_000][..]).is_err());
        assert_eq!(measure(b.bytes()).unwrap().0, 3);
        b.clear();
        assert!(b.field("a", 1).is_err());
        b.push(1, b"", 0, b"").unwrap();
        assert!(b.push(1, &vec![0; MAX_SOURCE + 1], 0, b"").is_err());
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn append_encoded_copies_rows_and_tags_them() {
        let mut a = WriteBatch::new();
        a.push(5, b"web-1", 3, b"GET /").unwrap();
        a.field("status", 200).unwrap();
        a.field("node", "spoofed").unwrap();
        a.push(6, b"web-2", 4, b"POST /").unwrap();
        let mut b = WriteBatch::new();
        let mut flushed = Vec::new();
        b.append_encoded(a.as_encoded(), Some(("node", "edge-1")), 1 << 20, 100, |w| {
            flushed.push(w.len());
            Ok(())
        })
        .unwrap();
        assert!(flushed.is_empty());
        let mut rows = Vec::new();
        for_each_row(b.as_encoded(), |r| {
            let f: Vec<_> =
                fields::RawIter::new(r.fields).map(|(k, v)| (k.to_vec(), format!("{v:?}"))).collect();
            rows.push((r.ts, r.source.to_vec(), r.body.to_vec(), f));
            Ok(())
        })
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].3.len(), 3);
        let tag = (b"node".to_vec(), format!("{:?}", Value::from("edge-1")));
        assert_eq!(rows[0].3.last(), Some(&tag));
        assert_eq!(rows[1].3, vec![tag]);
        assert_eq!(
            (rows[1].0, rows[1].1.as_slice(), rows[1].2.as_slice()),
            (6, &b"web-2"[..], &b"POST /"[..])
        );
        // Splits when full; the tag is the last value of its key.
        let mut c = WriteBatch::new();
        let mut parts = 0;
        c.append_encoded(a.as_encoded(), Some(("node", "edge-1")), 1 << 20, 1, |w| {
            assert_eq!(w.len(), 1);
            parts += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((parts, c.len()), (2, 0));
        assert!(c.append_encoded(&a.as_encoded()[..10], None, 1 << 20, 100, |_| Ok(())).is_err());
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
