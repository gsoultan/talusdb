//! Structured fields (DESIGN.md 8.1): typed values attached to rows, stored
//! as one column per field key and type, plus a small per-block index that
//! lets a query skip blocks without reading them.
//!
//! Three encodings live here:
//!
//! **Raw fields** of one row, as written in batches and the write-ahead log:
//!
//! ```text
//! (key_len u8 | key | kind u8 | value)*
//! value: Int, Float: 8 bytes LE | Bool: 1 byte | Str: len u16 LE | bytes
//! ```
//!
//! **The field column** of a block ([`crate::block::COL_FIELDS`]):
//!
//! ```text
//! count varint
//! per column: key varint | kind u8 | present varint | presence | len varint | payload
//! presence: nothing if every row has the field, else
//!           1 u8 | bitmap of rows ((rows + 7) / 8 bytes) or
//!           2 u8 | intcol of the gaps between the rows that have it
//! payload (one value per row that has the field):
//!   Int:   0 u8 | min zigzag varint | intcol(value - min)
//!          1 u8 | n varint (<= 16) | n sorted values (zigzag deltas) | intcol(index)
//!   Float: intcol(bits)
//!   Bool:  intcol(0 or 1)
//!   Str:   0 u8 | dictionary column, or 1 u8 | byte column
//! ```
//!
//! **The block index entry**, stored outside the block in the data file:
//!
//! ```text
//! flags u8 (bit 0: token set follows) | [token set]
//! count varint
//! per column: key varint | kind u8 | present varint | stats
//!   Int:   min zigzag varint | max zigzag varint
//!   Float: min f64 | max f64 | nan u8   (min > max if every value is NaN)
//!   Bool:  trues varint
//!   Str:   set of value hashes (see crate::fuse::HashSet)
//! ```
//!
//! Key ids are file-local; the file's name tables map them to key names.

use crate::bytescol::{self, Codec, Codecs};
use crate::cursor::Cursor;
use crate::dict::{DictBuilder, DictColumn};
use crate::error::{Error, Result};
use crate::fuse::{FuseBuilder, HashSet, hash_bytes};
use crate::intcol;
use crate::varint;

/// Value kind: signed 64-bit integer.
pub const KIND_INT: u8 = 0;
/// Value kind: 64-bit float.
pub const KIND_FLOAT: u8 = 1;
/// Value kind: boolean.
pub const KIND_BOOL: u8 = 2;
/// Value kind: byte string.
pub const KIND_STR: u8 = 3;

/// Longest field key, in bytes.
pub const MAX_KEY: usize = 255;
/// Longest string value, in bytes.
pub const MAX_STR: usize = u16::MAX as usize;
/// Most distinct values a string column stores as a dictionary.
const DICT_MAX: usize = 4096;
/// Int columns with at most this many distinct values in a block may be
/// stored as ids into a sorted value list.
const INT_DICT_MAX: usize = 16;
const INT_PLAIN: u8 = 0;
const INT_DICT: u8 = 1;

/// Tokens shorter than this are not put in token sets.
pub const MIN_TOKEN: usize = 3;
/// Most field columns one block may have.
pub const MAX_COLUMNS: usize = 4096;

/// A field value, borrowed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value<'a> {
    /// Signed integer.
    Int(i64),
    /// Float.
    Float(f64),
    /// Boolean.
    Bool(bool),
    /// Byte string (usually UTF-8 text).
    Str(&'a [u8]),
}

impl Value<'_> {
    /// The kind tag of this value.
    pub fn kind(&self) -> u8 {
        match self {
            Value::Int(_) => KIND_INT,
            Value::Float(_) => KIND_FLOAT,
            Value::Bool(_) => KIND_BOOL,
            Value::Str(_) => KIND_STR,
        }
    }
}

impl From<i64> for Value<'_> {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}
impl From<i32> for Value<'_> {
    fn from(v: i32) -> Self {
        Value::Int(i64::from(v))
    }
}
impl From<u32> for Value<'_> {
    fn from(v: u32) -> Self {
        Value::Int(i64::from(v))
    }
}
impl From<u16> for Value<'_> {
    fn from(v: u16) -> Self {
        Value::Int(i64::from(v))
    }
}
impl From<u8> for Value<'_> {
    fn from(v: u8) -> Self {
        Value::Int(i64::from(v))
    }
}
impl From<f64> for Value<'_> {
    fn from(v: f64) -> Self {
        Value::Float(v)
    }
}
impl From<f32> for Value<'_> {
    fn from(v: f32) -> Self {
        Value::Float(f64::from(v))
    }
}
impl From<bool> for Value<'_> {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}
impl<'a> From<&'a str> for Value<'a> {
    fn from(v: &'a str) -> Self {
        Value::Str(v.as_bytes())
    }
}
impl<'a> From<&'a [u8]> for Value<'a> {
    fn from(v: &'a [u8]) -> Self {
        Value::Str(v)
    }
}
impl<'a, const N: usize> From<&'a [u8; N]> for Value<'a> {
    fn from(v: &'a [u8; N]) -> Self {
        Value::Str(v)
    }
}
impl<'a> From<&'a String> for Value<'a> {
    fn from(v: &'a String) -> Self {
        Value::Str(v.as_bytes())
    }
}

// ---------------------------------------------------------------------------
// Raw fields

/// Appends one raw field to `out`. Checks the limits.
pub fn put_raw(out: &mut Vec<u8>, key: &[u8], v: Value<'_>) -> Result<()> {
    if key.len() > MAX_KEY {
        return Err(Error::TooLarge("field key"));
    }
    out.push(key.len() as u8);
    out.extend_from_slice(key);
    out.push(v.kind());
    match v {
        Value::Int(i) => out.extend_from_slice(&i.to_le_bytes()),
        Value::Float(f) => out.extend_from_slice(&f.to_bits().to_le_bytes()),
        Value::Bool(b) => out.push(u8::from(b)),
        Value::Str(s) => {
            let len = u16::try_from(s.len()).map_err(|_| Error::TooLarge("field value"))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(s);
        }
    }
    Ok(())
}

/// Reads one raw field.
#[inline]
pub fn read_raw<'a>(c: &mut Cursor<'a>) -> Result<(&'a [u8], Value<'a>)> {
    let klen = c.u8()? as usize;
    let key = c.bytes(klen)?;
    let v = match c.u8()? {
        KIND_INT => Value::Int(c.u64()? as i64),
        KIND_FLOAT => Value::Float(f64::from_bits(c.u64()?)),
        KIND_BOOL => match c.u8()? {
            0 => Value::Bool(false),
            1 => Value::Bool(true),
            _ => return Err(Error::Corrupt("bool field")),
        },
        KIND_STR => {
            let n = u16::from_le_bytes(c.array()?) as usize;
            Value::Str(c.bytes(n)?)
        }
        _ => return Err(Error::Corrupt("unknown field kind")),
    };
    Ok((key, v))
}

/// Checks that `raw` is a well-formed run of raw fields.
pub fn check_raw(raw: &[u8]) -> Result<()> {
    let mut c = Cursor::new(raw);
    while !c.is_empty() {
        read_raw(&mut c)?;
    }
    Ok(())
}

/// Iterates the raw fields of one row. Stops at the first malformed field
/// (rows are checked with [`check_raw`] when they enter the database).
#[derive(Debug, Clone)]
pub struct RawIter<'a>(Cursor<'a>);

impl<'a> RawIter<'a> {
    /// Iterates `raw`.
    pub fn new(raw: &'a [u8]) -> Self {
        RawIter(Cursor::new(raw))
    }
}

impl<'a> Iterator for RawIter<'a> {
    type Item = (&'a [u8], Value<'a>);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        read_raw(&mut self.0).ok()
    }
}

/// Last value of `key` among raw fields (the last one wins, as in blocks),
/// preferring nothing about kind.
pub fn raw_get<'a>(raw: &'a [u8], key: &[u8]) -> Option<Value<'a>> {
    RawIter::new(raw).filter(|(k, _)| *k == key).last().map(|(_, v)| v)
}

// ---------------------------------------------------------------------------
// Tokens

#[inline]
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Tokens starting with a digit are indexed only from this length: short
/// numbers (`404`, `5120`, `830ms`) are most of the distinct tokens of a
/// typical log block but rarely searched as text, while long ones are ids.
pub const LONG_TOKEN: usize = 8;

/// Whether token `t` goes into token sets (and is looked up in them).
#[inline]
fn indexed(t: &[u8]) -> bool {
    t.len() >= MIN_TOKEN && (t.len() >= LONG_TOKEN || t.first().is_some_and(|b| !b.is_ascii_digit()))
}

/// Calls `f` for each indexed token of `text`: maximal runs of letters,
/// digits, `_` and non-ASCII bytes, at least [`MIN_TOKEN`] bytes long, and
/// at least [`LONG_TOKEN`] if they start with a digit.
#[inline]
pub fn for_each_token(text: &[u8], mut f: impl FnMut(&[u8])) {
    let mut start = None;
    for (i, &b) in text.iter().enumerate() {
        match (is_token_byte(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if let Some(t) = text.get(s..i)
                    && indexed(t)
                {
                    f(t);
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start
        && let Some(t) = text.get(s..)
        && indexed(t)
    {
        f(t);
    }
}

/// Calls `f` for each token of a substring query `needle` that must appear
/// whole in any line containing `needle`: tokens not touching either end of
/// the needle (an edge token may be part of a longer token in the line).
pub fn for_each_inner_token(needle: &[u8], mut f: impl FnMut(&[u8])) {
    let first_open = needle.first().is_some_and(|&b| is_token_byte(b));
    let last_open = needle.last().is_some_and(|&b| is_token_byte(b));
    let n = needle.len();
    for_each_token_span(needle, |s, e| {
        if (s == 0 && first_open) || (e == n && last_open) {
            return;
        }
        if let Some(t) = needle.get(s..e)
            && indexed(t)
        {
            f(t);
        }
    });
}

fn for_each_token_span(text: &[u8], mut f: impl FnMut(usize, usize)) {
    let mut start = None;
    for (i, &b) in text.iter().enumerate() {
        match (is_token_byte(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                f(s, i);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        f(s, text.len());
    }
}

/// Hash of a token, as stored in token sets.
#[inline]
pub fn token_hash(t: &[u8]) -> u64 {
    hash_bytes(t) ^ 0x51_7cc1_b727_220a
}

/// Hash of a string value, as stored in value sets.
#[inline]
pub fn value_hash(v: &[u8]) -> u64 {
    hash_bytes(v)
}

// ---------------------------------------------------------------------------
// Building

#[derive(Debug, Default)]
struct ColBuilder {
    key: u32,
    kind: u8,
    rows: Vec<u32>,
    nums: Vec<u64>,
    lens: Vec<u64>,
    bytes: Vec<u8>,
}

impl ColBuilder {
    fn push(&mut self, row: u32, v: Value<'_>) {
        if self.rows.last() == Some(&row) {
            // Same key and kind twice in a row: the last one wins.
            self.rows.pop();
            self.nums.pop();
            if let Some(l) = self.lens.pop() {
                self.bytes.truncate(self.bytes.len().saturating_sub(l as usize));
            }
        }
        self.rows.push(row);
        match v {
            Value::Int(i) => self.nums.push(i as u64),
            Value::Float(f) => self.nums.push(f.to_bits()),
            Value::Bool(b) => self.nums.push(u64::from(b)),
            Value::Str(s) => {
                self.lens.push(s.len() as u64);
                self.bytes.extend_from_slice(s);
            }
        }
    }
}

/// Builds the field column and index entry of a block. Kept inside
/// [`crate::BlockBuilder`]; reuse keeps every buffer.
#[derive(Debug, Default)]
pub struct FieldsBuilder {
    cols: Vec<ColBuilder>,
    used: usize,
    /// (key << 2 | kind) + 1 per slot; 0 = empty. Values are column numbers.
    slots: Vec<(u64, u32)>,
    order: Vec<u32>,
    tokens: Option<FuseBuilder>,
    values: FuseBuilder,
    dict: DictBuilder,
    scratch: Vec<u64>,
    ids: Vec<u32>,
    last_ids: Vec<(u32, u64)>,
    bytes: u64,
}

#[inline]
fn slot_hash(k: u64) -> u64 {
    k.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 17
}

impl FieldsBuilder {
    /// Turns the token set of log lines on or off.
    pub fn set_tokens(&mut self, on: bool) {
        match (on, &self.tokens) {
            (true, None) => self.tokens = Some(FuseBuilder::new()),
            (false, Some(_)) => self.tokens = None,
            _ => {}
        }
    }

    /// Key ids whose string values also go into the file-level id sets
    /// (see [`FieldsBuilder::ids`]).
    pub fn set_id_keys(&mut self, keys: &[u32]) {
        self.ids.clear();
        self.ids.extend_from_slice(keys);
    }

    /// Bytes of field values added since the last finish.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Adds the tokens of a log line.
    #[inline]
    pub fn add_body(&mut self, body: &[u8]) {
        if let Some(t) = &mut self.tokens {
            for_each_token(body, |tok| t.add(token_hash(tok)));
        }
    }

    /// Adds field `key` of row `row` (rows in order, starting at 0).
    pub fn add(&mut self, row: u32, key: u32, v: Value<'_>) -> Result<()> {
        let k = (u64::from(key) << 2 | u64::from(v.kind())) + 1;
        if (self.used + 1) * 2 > self.slots.len() {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut i = slot_hash(k) as usize & mask;
        let col = loop {
            match self.slots.get(i).copied() {
                Some((0, _)) => {
                    if self.used >= MAX_COLUMNS {
                        return Err(Error::TooLarge("field columns per block"));
                    }
                    let c = self.used;
                    if self.cols.len() <= c {
                        self.cols.push(ColBuilder::default());
                    }
                    let cb = self.cols.get_mut(c).ok_or(Error::Corrupt("field column"))?;
                    cb.key = key;
                    cb.kind = v.kind();
                    cb.rows.clear();
                    cb.nums.clear();
                    cb.lens.clear();
                    cb.bytes.clear();
                    if let Some(s) = self.slots.get_mut(i) {
                        *s = (k, c as u32);
                    }
                    self.used += 1;
                    break c;
                }
                Some((s, c)) if s == k => break c as usize,
                Some(_) => i = (i + 1) & mask,
                None => return Err(Error::Corrupt("field slots")),
            }
        };
        if let Value::Str(s) = v {
            self.bytes += s.len() as u64;
        }
        self.bytes += 8;
        self.cols.get_mut(col).ok_or(Error::Corrupt("field column"))?.push(row, v);
        Ok(())
    }

    fn grow(&mut self) {
        let n = (self.slots.len() * 2).max(32);
        self.slots.clear();
        self.slots.resize(n, (0, 0));
        let mask = n - 1;
        for (c, cb) in self.cols.iter().take(self.used).enumerate() {
            let k = (u64::from(cb.key) << 2 | u64::from(cb.kind)) + 1;
            let mut i = slot_hash(k) as usize & mask;
            while let Some(s) = self.slots.get_mut(i) {
                if s.0 == 0 {
                    *s = (k, c as u32);
                    break;
                }
                i = (i + 1) & mask;
            }
        }
    }

    /// True if the block has neither fields nor tokens.
    pub fn is_empty(&self) -> bool {
        self.used == 0 && self.tokens.as_ref().is_none_or(FuseBuilder::is_empty)
    }

    /// Number of field columns so far.
    pub fn columns(&self) -> usize {
        self.used
    }

    /// Writes the field column (only if there are fields) into `col` and
    /// the index entry into `index` (both appended), then clears.
    pub fn finish(
        &mut self,
        rows: usize,
        codec: Codec,
        codecs: &mut Codecs,
        col: &mut Vec<u8>,
        index: &mut Vec<u8>,
    ) -> Result<()> {
        self.last_ids.clear();
        match &mut self.tokens {
            Some(t) if !t.is_empty() => {
                index.push(1);
                t.finish(index)?;
            }
            _ => index.push(0),
        }
        self.order.clear();
        self.order.extend(0..self.used as u32);
        let cols = &self.cols;
        self.order.sort_unstable_by_key(|&c| cols.get(c as usize).map_or((0, 0), |b| (b.key, b.kind)));
        varint::put_u64(index, self.used as u64);
        if self.used > 0 {
            varint::put_u64(col, self.used as u64);
        }
        for &c in &self.order {
            let b = self.cols.get(c as usize).ok_or(Error::Corrupt("field column"))?;
            let present = b.rows.len();
            varint::put_u64(col, u64::from(b.key));
            col.push(b.kind);
            varint::put_u64(col, present as u64);
            varint::put_u64(index, u64::from(b.key));
            index.push(b.kind);
            varint::put_u64(index, present as u64);
            if present < rows {
                put_presence(&b.rows, rows, &mut self.scratch, col);
            }
            let at = col.len();
            match b.kind {
                KIND_INT => {
                    let min = b.nums.iter().map(|&v| v as i64).min().unwrap_or(0);
                    let max = b.nums.iter().map(|&v| v as i64).max().unwrap_or(0);
                    varint::put_u64(index, varint::zigzag(min));
                    varint::put_u64(index, varint::zigzag(max));
                    // Few distinct values (status codes, enums): ids into a
                    // sorted list, when ids are narrower than the range.
                    let mut uniq = [0i64; INT_DICT_MAX];
                    let mut n = 0usize;
                    for &v in &b.nums {
                        let v = v as i64;
                        let seen = uniq.get(..n).is_some_and(|u| u.contains(&v));
                        if !seen {
                            match uniq.get_mut(n) {
                                Some(slot) => *slot = v,
                                None => {
                                    n = INT_DICT_MAX + 1;
                                    break;
                                }
                            }
                            n += 1;
                        }
                    }
                    let range_bits = 64 - (max.wrapping_sub(min) as u64).leading_zeros();
                    let id_bits = 64 - (n.saturating_sub(1) as u64).leading_zeros();
                    self.scratch.clear();
                    match uniq.get_mut(..n) {
                        Some(u) if id_bits < range_bits => {
                            u.sort_unstable();
                            col.push(INT_DICT);
                            varint::put_u64(col, n as u64);
                            let mut prev = 0i64;
                            for &v in u.iter() {
                                varint::put_u64(col, varint::zigzag(v.wrapping_sub(prev)));
                                prev = v;
                            }
                            let u: &[i64] = u;
                            self.scratch.extend(
                                b.nums
                                    .iter()
                                    .map(|&v| u.binary_search(&(v as i64)).unwrap_or_default() as u64),
                            );
                        }
                        _ => {
                            col.push(INT_PLAIN);
                            varint::put_u64(col, varint::zigzag(min));
                            self.scratch.extend(b.nums.iter().map(|&v| (v as i64).wrapping_sub(min) as u64));
                        }
                    }
                    intcol::encode(&self.scratch, col);
                }
                KIND_FLOAT => {
                    let (mut min, mut max, mut nan) = (f64::INFINITY, f64::NEG_INFINITY, false);
                    for &bits in &b.nums {
                        let f = f64::from_bits(bits);
                        if f.is_nan() {
                            nan = true;
                        } else {
                            min = min.min(f);
                            max = max.max(f);
                        }
                    }
                    index.extend_from_slice(&min.to_bits().to_le_bytes());
                    index.extend_from_slice(&max.to_bits().to_le_bytes());
                    index.push(u8::from(nan));
                    intcol::encode(&b.nums, col);
                }
                KIND_BOOL => {
                    let trues = b.nums.iter().filter(|&&v| v != 0).count();
                    varint::put_u64(index, trues as u64);
                    intcol::encode(&b.nums, col);
                }
                _ => {
                    let id = self.ids.contains(&b.key);
                    let mut off = 0usize;
                    for &l in &b.lens {
                        let v = b.bytes.get(off..off + l as usize).unwrap_or_default();
                        off += l as usize;
                        self.values.add(value_hash(v));
                    }
                    let distinct = self.values.distinct().len();
                    if id {
                        self.last_ids.extend(self.values.distinct().iter().map(|&h| (b.key, h)));
                    }
                    self.values.finish(index)?;
                    // A dictionary pays off when values repeat often (ids into
                    // a short list) or are few (one-byte ids).
                    if distinct <= DICT_MAX && (distinct <= 256 || distinct * 8 <= present) {
                        col.push(0);
                        self.dict.clear();
                        let mut off = 0usize;
                        for &l in &b.lens {
                            self.dict.push(b.bytes.get(off..off + l as usize).unwrap_or_default())?;
                            off += l as usize;
                        }
                        self.dict.encode(codec, codecs, col)?;
                    } else {
                        col.push(1);
                        bytescol::encode(&b.lens, &b.bytes, codec, codecs, col)?;
                    }
                }
            }
            // Payload length goes before the payload: move it in place.
            let len = col.len() - at;
            let mut tmp = [0u8; 10];
            let n = varint::put_array(&mut tmp, len as u64);
            col.splice(at..at, tmp.get(..n).unwrap_or_default().iter().copied());
        }
        self.used = 0;
        self.slots.fill((0, 0));
        self.bytes = 0;
        Ok(())
    }

    /// Drops everything added since the last finish (after an error).
    pub fn reset(&mut self) {
        self.used = 0;
        self.slots.fill((0, 0));
        self.bytes = 0;
        self.values.clear();
        self.last_ids.clear();
        if let Some(t) = &mut self.tokens {
            t.clear();
        }
    }

    /// `(key, value hash)` of the id fields of the last finished block,
    /// distinct per key.
    pub fn ids(&self) -> &[(u32, u64)] {
        &self.last_ids
    }
}

fn put_presence(rows: &[u32], n: usize, scratch: &mut Vec<u64>, out: &mut Vec<u8>) {
    scratch.clear();
    let mut prev = 0u32;
    for (i, &r) in rows.iter().enumerate() {
        scratch.push(u64::from(if i == 0 { r } else { r - prev - 1 }));
        prev = r;
    }
    let list = intcol::encoded_len(scratch);
    let bitmap = n.div_ceil(8);
    if bitmap < list {
        out.push(1);
        let at = out.len();
        out.resize(at + bitmap, 0);
        for &r in rows {
            if let Some(b) = out.get_mut(at + r as usize / 8) {
                *b |= 1 << (r % 8);
            }
        }
    } else {
        out.push(2);
        intcol::encode(scratch, out);
    }
}

// ---------------------------------------------------------------------------
// Decoding the field column

/// One decoded field column. Values are spread over every row of the block;
/// rows without the field read as absent.
#[derive(Debug, Default)]
pub struct FieldCol {
    /// File-local key id.
    pub key: u32,
    /// Value kind.
    pub kind: u8,
    /// Number of rows that have the field.
    pub present: usize,
    /// Presence bitmap, one bit per row (all ones if every row has it).
    pub bits: Vec<u64>,
    /// Int, Float and Bool: one value per row (bits; 0 for absent rows).
    /// Str with a dictionary: the dictionary id per row.
    pub nums: Vec<u64>,
    /// Str: `rows + 1` offsets into `bytes` (empty for absent rows), unless
    /// the column has a dictionary.
    pub offs: Vec<u64>,
    /// Str: the values back to back.
    pub bytes: Vec<u8>,
    /// Str: dictionary column, if used.
    pub dict: Option<DictColumn>,
    /// Int stored as ids into a short sorted list of values: that list
    /// (empty otherwise). [`FieldCol::codes`] then holds each row's id.
    pub int_values: Vec<u64>,
    /// With [`FieldCol::int_values`]: the id of each row (0 for absent
    /// rows), like `nums` for a string dictionary.
    pub codes: Vec<u64>,
    dense: Vec<u64>,
    lens: Vec<u64>,
}

impl FieldCol {
    /// Whether row `i` has the field.
    #[inline]
    pub fn has(&self, i: usize) -> bool {
        self.bits.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 == 1)
    }

    /// Value of row `i`.
    #[inline]
    pub fn get(&self, i: usize) -> Option<Value<'_>> {
        if !self.has(i) {
            return None;
        }
        Some(match self.kind {
            KIND_INT => Value::Int(*self.nums.get(i)? as i64),
            KIND_FLOAT => Value::Float(f64::from_bits(*self.nums.get(i)?)),
            KIND_BOOL => Value::Bool(*self.nums.get(i)? != 0),
            _ => Value::Str(self.str_at(i)?),
        })
    }

    /// String value of row `i` (no presence check).
    #[inline]
    pub fn str_at(&self, i: usize) -> Option<&[u8]> {
        match &self.dict {
            Some(d) => d.entry_bytes(*self.nums.get(i)? as usize),
            None => {
                let a = *self.offs.get(i)? as usize;
                let b = *self.offs.get(i + 1)? as usize;
                self.bytes.get(a..b)
            }
        }
    }

    /// Decodes the next column of `c`, or only skips its values (returning
    /// `false`) if `keep` rejects its key.
    fn decode(
        &mut self,
        c: &mut Cursor<'_>,
        rows: usize,
        codecs: &mut Codecs,
        keep: &impl Fn(u32) -> bool,
    ) -> Result<bool> {
        self.key = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("field key id"))?;
        self.kind = c.u8()?;
        if self.kind > KIND_STR {
            return Err(Error::Corrupt("unknown field kind"));
        }
        let present = c.varint_len(rows)?;
        if !keep(self.key) {
            if present < rows {
                match c.u8()? {
                    1 => {
                        c.bytes(rows.div_ceil(8))?;
                    }
                    2 => intcol::decode(c, present, &mut self.dense)?,
                    _ => return Err(Error::Corrupt("unknown presence encoding")),
                }
            }
            let len = c.varint_len(c.remaining().len())?;
            c.bytes(len)?;
            return Ok(false);
        }
        self.present = present;
        let words = rows.div_ceil(64);
        self.bits.clear();
        if present == rows {
            self.bits.resize(words, u64::MAX);
            if !rows.is_multiple_of(64)
                && let Some(w) = self.bits.last_mut()
            {
                *w = (1u64 << (rows % 64)) - 1;
            }
        } else {
            self.bits.resize(words, 0);
            match c.u8()? {
                1 => {
                    let bm = c.bytes(rows.div_ceil(8))?;
                    for (i, &b) in bm.iter().enumerate() {
                        if let Some(w) = self.bits.get_mut(i / 8) {
                            *w |= u64::from(b) << ((i % 8) * 8);
                        }
                    }
                    if !rows.is_multiple_of(64)
                        && let Some(w) = self.bits.last_mut()
                    {
                        *w &= (1u64 << (rows % 64)) - 1;
                    }
                }
                2 => {
                    intcol::decode(c, present, &mut self.dense)?;
                    let mut r = 0u64;
                    for (i, &gap) in self.dense.iter().enumerate() {
                        r = if i == 0 {
                            gap
                        } else {
                            gap.checked_add(1)
                                .and_then(|g| r.checked_add(g))
                                .ok_or(Error::Corrupt("presence"))?
                        };
                        if r >= rows as u64 {
                            return Err(Error::Corrupt("presence row out of range"));
                        }
                        if let Some(w) = self.bits.get_mut(r as usize / 64) {
                            *w |= 1 << (r % 64);
                        }
                    }
                }
                _ => return Err(Error::Corrupt("unknown presence encoding")),
            }
            let ones: usize = self.bits.iter().map(|w| w.count_ones() as usize).sum();
            if ones != present {
                return Err(Error::Corrupt("presence count"));
            }
        }
        let len = c.varint_len(c.remaining().len())?;
        let mut p = Cursor::new(c.bytes(len)?);
        self.nums.clear();
        self.offs.clear();
        self.bytes.clear();
        self.int_values.clear();
        self.codes.clear();
        match self.kind {
            KIND_INT => {
                match p.u8()? {
                    INT_PLAIN => {
                        let min = varint::unzigzag(p.varint()?);
                        // Every row has a value: decode straight into `nums`.
                        let full = present == rows;
                        let out = if full { &mut self.nums } else { &mut self.dense };
                        intcol::decode(&mut p, present, out)?;
                        for d in out.iter_mut() {
                            *d = min.wrapping_add(*d as i64) as u64;
                        }
                        if full {
                            return self.finish_decode(&p);
                        }
                    }
                    INT_DICT => {
                        let n = p.varint_len(INT_DICT_MAX)?;
                        let mut uniq = [0u64; INT_DICT_MAX];
                        let mut prev = 0i64;
                        for slot in uniq.iter_mut().take(n) {
                            prev = prev.wrapping_add(varint::unzigzag(p.varint()?));
                            *slot = prev as u64;
                        }
                        let u = uniq.get(..n).unwrap_or_default();
                        // Writers sort the list; readers rely on it (a
                        // comparison matches a run of ids).
                        if u.windows(2).any(|w| matches!(w, [a, b] if *a as i64 >= *b as i64)) {
                            return Err(Error::Corrupt("int dictionary not sorted"));
                        }
                        if present == rows {
                            // Ids straight into `codes`, values into `nums`.
                            intcol::decode(&mut p, present, &mut self.codes)?;
                            if self.codes.iter().any(|&d| d >= n as u64) {
                                return Err(Error::Corrupt("int dictionary id"));
                            }
                            self.int_values.extend_from_slice(u);
                            // Ids are below 16: a lookup with no bounds check.
                            self.nums.extend(
                                self.codes.iter().map(|&d| {
                                    uniq.get(d as usize & (INT_DICT_MAX - 1)).copied().unwrap_or(0)
                                }),
                            );
                            return self.finish_decode(&p);
                        }
                        intcol::decode(&mut p, present, &mut self.dense)?;
                        if self.dense.iter().any(|&d| d >= n as u64) {
                            return Err(Error::Corrupt("int dictionary id"));
                        }
                        self.int_values.extend_from_slice(u);
                        if self.present == rows {
                            self.codes.extend_from_slice(&self.dense);
                        } else {
                            self.codes.resize(rows, 0);
                            let mut k = 0usize;
                            for (i, c) in self.codes.iter_mut().enumerate() {
                                if self.bits.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 == 1) {
                                    *c = self.dense.get(k).copied().unwrap_or(0);
                                    k += 1;
                                }
                            }
                        }
                        for d in self.dense.iter_mut() {
                            *d = u.get(*d as usize).copied().unwrap_or(0);
                        }
                    }
                    _ => return Err(Error::Corrupt("unknown int column encoding")),
                }
                self.spread(rows);
            }
            KIND_FLOAT | KIND_BOOL => {
                intcol::decode(&mut p, present, &mut self.dense)?;
                if self.kind == KIND_BOOL && self.dense.iter().any(|&v| v > 1) {
                    return Err(Error::Corrupt("bool field"));
                }
                self.spread(rows);
            }
            _ => match p.u8()? {
                0 => {
                    let d = self.dict.get_or_insert_with(DictColumn::new);
                    if present == rows {
                        // Ids straight into `nums`.
                        d.decode_ids_into(&mut p, present, codecs, &mut self.nums)?;
                        return self.finish_decode(&p);
                    }
                    d.decode(&mut p, present, codecs)?;
                    self.dense.clear();
                    self.dense.extend_from_slice(d.ids());
                    self.spread(rows);
                }
                1 => {
                    self.dict = None;
                    bytescol::decode(&mut p, present, codecs, &mut self.lens, &mut self.bytes)?;
                    self.offs.reserve(rows + 1);
                    let mut off = 0u64;
                    let mut k = 0usize;
                    for i in 0..rows {
                        self.offs.push(off);
                        if self.has(i) {
                            off += self.lens.get(k).copied().unwrap_or(0);
                            k += 1;
                        }
                    }
                    self.offs.push(off);
                }
                _ => return Err(Error::Corrupt("unknown string column encoding")),
            },
        }
        if self.kind != KIND_STR {
            self.dict = None;
        } else if self.dict.is_some() && !self.offs.is_empty() {
            return Err(Error::Corrupt("string column"));
        }
        if !p.is_empty() {
            return Err(Error::Corrupt("trailing bytes in field column"));
        }
        Ok(true)
    }

    /// Checks the end of a column decoded without spreading.
    fn finish_decode(&mut self, p: &Cursor<'_>) -> Result<bool> {
        if self.kind != KIND_STR {
            self.dict = None;
        }
        if !p.is_empty() {
            return Err(Error::Corrupt("trailing bytes in field column"));
        }
        Ok(true)
    }

    fn spread(&mut self, rows: usize) {
        if self.present == rows && self.dense.len() == rows {
            // Every row has a value: no gaps to spread. (A copy, not a
            // swap, so each buffer keeps its own capacity across blocks.)
            self.nums.clear();
            self.nums.extend_from_slice(&self.dense);
            return;
        }
        self.nums.clear();
        self.nums.resize(rows, 0);
        let mut k = 0usize;
        for i in 0..rows {
            if self.has(i) {
                if let (Some(d), Some(&v)) = (self.nums.get_mut(i), self.dense.get(k)) {
                    *d = v;
                }
                k += 1;
            }
        }
    }
}

/// The decoded field columns of a block. Reuse one: decoding keeps every
/// buffer.
#[derive(Debug, Default)]
pub struct DecodedFields {
    cols: Vec<FieldCol>,
    used: usize,
}

impl DecodedFields {
    /// Creates an empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes every column (keeps memory).
    pub fn clear(&mut self) {
        self.used = 0;
    }

    /// Decodes a field column of a block with `rows` rows.
    pub fn decode(&mut self, col: &[u8], rows: usize, codecs: &mut Codecs) -> Result<()> {
        self.decode_where(col, rows, codecs, |_| true)
    }

    /// Like [`DecodedFields::decode`], keeping only the columns whose key
    /// `keep` accepts; the values of the others are skipped, not decoded.
    pub fn decode_where(
        &mut self,
        col: &[u8],
        rows: usize,
        codecs: &mut Codecs,
        keep: impl Fn(u32) -> bool,
    ) -> Result<()> {
        self.used = 0;
        let mut c = Cursor::new(col);
        let n = c.varint_len(MAX_COLUMNS)?;
        let mut prev: Option<(u32, u8)> = None;
        for _ in 0..n {
            let i = self.used;
            if self.cols.len() <= i {
                self.cols.push(FieldCol::default());
            }
            let fc = self.cols.get_mut(i).ok_or(Error::Corrupt("field column"))?;
            let kept = fc.decode(&mut c, rows, codecs, &keep)?;
            if prev.is_some_and(|p| p >= (fc.key, fc.kind)) {
                return Err(Error::Corrupt("field columns out of order"));
            }
            prev = Some((fc.key, fc.kind));
            if kept {
                self.used = i + 1;
            }
        }
        if !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in field columns"));
        }
        Ok(())
    }

    /// Decodes one field column cut out of a block's field column (a range
    /// from [`column_ranges`], read on its own), after the columns decoded
    /// so far. Columns must come in the block's (key, kind) order; start
    /// with [`DecodedFields::clear`].
    pub fn decode_one(&mut self, bytes: &[u8], rows: usize, codecs: &mut Codecs) -> Result<()> {
        let i = self.used;
        if self.cols.len() <= i {
            self.cols.push(FieldCol::default());
        }
        let prev = i.checked_sub(1).and_then(|p| self.cols.get(p)).map(|c| (c.key, c.kind));
        let fc = self.cols.get_mut(i).ok_or(Error::Corrupt("field column"))?;
        let mut c = Cursor::new(bytes);
        fc.decode(&mut c, rows, codecs, &|_| true)?;
        if !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in field column"));
        }
        if prev.is_some_and(|p| p >= (fc.key, fc.kind)) {
            return Err(Error::Corrupt("field columns out of order"));
        }
        self.used = i + 1;
        Ok(())
    }

    /// The decoded columns, sorted by (key, kind).
    pub fn columns(&self) -> &[FieldCol] {
        self.cols.get(..self.used).unwrap_or_default()
    }

    /// Column of `key` and `kind`, if the block has it.
    #[inline]
    pub fn column(&self, key: u32, kind: u8) -> Option<&FieldCol> {
        let cols = self.columns();
        cols.binary_search_by(|c| (c.key, c.kind).cmp(&(key, kind))).ok().and_then(|i| cols.get(i))
    }

    /// Changes each column's key id with `map(old) -> new`, keeping the
    /// columns sorted. Used when merging files with different key tables.
    pub fn remap_keys(&mut self, mut map: impl FnMut(u32) -> Result<u32>) -> Result<()> {
        for c in self.cols.iter_mut().take(self.used) {
            c.key = map(c.key)?;
        }
        let used = self.used;
        if let Some(cols) = self.cols.get_mut(..used) {
            cols.sort_unstable_by_key(|c| (c.key, c.kind));
        }
        Ok(())
    }
}

/// Calls `f(key, kind, range)` for each column of a block's field column
/// ([`crate::block::COL_FIELDS`] bytes of a block with `rows` rows), with
/// the byte range that [`DecodedFields::decode_one`] decodes on its own.
/// Checks the layout, not the values.
pub fn column_ranges(
    col: &[u8],
    rows: usize,
    scratch: &mut Vec<u64>,
    mut f: impl FnMut(u32, u8, core::ops::Range<usize>),
) -> Result<()> {
    let mut c = Cursor::new(col);
    let n = c.varint_len(MAX_COLUMNS)?;
    let pos = |c: &Cursor<'_>| col.len() - c.remaining().len();
    for _ in 0..n {
        let start = pos(&c);
        let key = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("field key id"))?;
        let kind = c.u8()?;
        if kind > KIND_STR {
            return Err(Error::Corrupt("unknown field kind"));
        }
        let present = c.varint_len(rows)?;
        if present < rows {
            match c.u8()? {
                1 => {
                    c.bytes(rows.div_ceil(8))?;
                }
                2 => intcol::decode(&mut c, present, scratch)?,
                _ => return Err(Error::Corrupt("unknown presence encoding")),
            }
        }
        let len = c.varint_len(c.remaining().len())?;
        c.bytes(len)?;
        f(key, kind, start..pos(&c));
    }
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in field columns"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Block index entries

/// Statistics of one field column in a block index entry.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ColStats {
    /// File-local key id.
    pub key: u32,
    /// Value kind.
    pub kind: u8,
    /// Rows that have the field.
    pub present: u32,
    /// Int: min and max. Bool: (trues, 0).
    pub ints: (i64, i64),
    /// Float: min and max of the non-NaN values, and whether any is NaN.
    pub floats: (f64, f64, bool),
    /// Str: byte range of the value set in the entry.
    pub set: (u32, u32),
}

/// A parsed block index entry. Reuse one: parsing keeps its memory.
#[derive(Debug, Default)]
pub struct BlockIndex {
    /// The entry bytes (fill, then call [`BlockIndex::parse`]).
    pub buf: Vec<u8>,
    tokens: Option<(u32, u32)>,
    cols: Vec<ColStats>,
}

impl BlockIndex {
    /// Creates an empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses `buf`.
    pub fn parse(&mut self) -> Result<()> {
        self.tokens = None;
        self.cols.clear();
        let base = self.buf.as_ptr() as usize;
        let mut c = Cursor::new(&self.buf);
        let flags = c.u8()?;
        if flags & 1 != 0 {
            let at = c.remaining().as_ptr() as usize - base;
            HashSet::read(&mut c)?;
            let end = c.remaining().as_ptr() as usize - base;
            self.tokens = Some((at as u32, end as u32));
        }
        let n = c.varint_len(MAX_COLUMNS)?;
        for _ in 0..n {
            let key = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("field key id"))?;
            let kind = c.u8()?;
            let present = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("field rows"))?;
            let mut s = ColStats { key, kind, present, ints: (0, 0), floats: (0.0, 0.0, false), set: (0, 0) };
            match kind {
                KIND_INT => s.ints = (varint::unzigzag(c.varint()?), varint::unzigzag(c.varint()?)),
                KIND_FLOAT => {
                    s.floats = (f64::from_bits(c.u64()?), f64::from_bits(c.u64()?), c.u8()? != 0);
                }
                KIND_BOOL => s.ints = (c.varint()? as i64, 0),
                KIND_STR => {
                    let at = c.remaining().as_ptr() as usize - base;
                    HashSet::read(&mut c)?;
                    let end = c.remaining().as_ptr() as usize - base;
                    s.set = (at as u32, end as u32);
                }
                _ => return Err(Error::Corrupt("unknown field kind")),
            }
            self.cols.push(s);
        }
        if !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in block index"));
        }
        Ok(())
    }

    fn set(&self, r: (u32, u32)) -> Option<HashSet<'_>> {
        let b = self.buf.get(r.0 as usize..r.1 as usize)?;
        HashSet::read(&mut Cursor::new(b)).ok()
    }

    /// Token set of the block's log lines, if stored.
    pub fn tokens(&self) -> Option<HashSet<'_>> {
        self.tokens.and_then(|r| self.set(r))
    }

    /// Statistics of the column with `key` and `kind`.
    pub fn column(&self, key: u32, kind: u8) -> Option<&ColStats> {
        self.cols.iter().find(|c| c.key == key && c.kind == kind)
    }

    /// Whether the block has `key` with any kind.
    pub fn has_key(&self, key: u32) -> bool {
        self.cols.iter().any(|c| c.key == key)
    }

    /// Rows that have `key` with any kind (an upper bound if the key comes
    /// with several kinds).
    pub fn key_rows(&self, key: u32) -> u64 {
        self.cols.iter().filter(|c| c.key == key).map(|c| u64::from(c.present)).sum()
    }

    /// Value set of a string column.
    pub fn values(&self, s: &ColStats) -> Option<HashSet<'_>> {
        if s.kind != KIND_STR {
            return None;
        }
        self.set(s.set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum V {
        I(i64),
        F(f64),
        B(bool),
        S(Vec<u8>),
    }

    impl V {
        fn as_value(&self) -> Value<'_> {
            match self {
                V::I(i) => Value::Int(*i),
                V::F(f) => Value::Float(*f),
                V::B(b) => Value::Bool(*b),
                V::S(s) => Value::Str(s),
            }
        }
    }

    fn arb_v() -> impl Strategy<Value = V> {
        prop_oneof![
            any::<i64>().prop_map(V::I),
            (-5i64..5).prop_map(V::I),
            any::<f64>().prop_map(V::F),
            any::<bool>().prop_map(V::B),
            proptest::sample::select(vec!["a", "bb", "ccc", ""]).prop_map(|s| V::S(s.as_bytes().to_vec())),
            proptest::collection::vec(any::<u8>(), 0..20).prop_map(V::S),
        ]
    }

    fn same(a: Value<'_>, b: Value<'_>) -> bool {
        match (a, b) {
            (Value::Float(x), Value::Float(y)) => x.to_bits() == y.to_bits(),
            _ => a == b,
        }
    }

    proptest! {
        #[test]
        fn columns_round_trip(rows in proptest::collection::vec(proptest::collection::vec((0u32..6, arb_v()), 0..5), 0..300)) {
            let mut b = FieldsBuilder::default();
            b.set_tokens(true);
            for (r, fields) in rows.iter().enumerate() {
                b.add_body(b"GET /api/v1 took 12ms");
                for (k, v) in fields {
                    b.add(r as u32, *k, v.as_value()).unwrap();
                }
            }
            let (mut col, mut idx) = (Vec::new(), Vec::new());
            let mut codecs = Codecs::new();
            let had = b.columns();
            b.finish(rows.len(), Codec::Lz4, &mut codecs, &mut col, &mut idx).unwrap();
            let mut d = DecodedFields::new();
            if had > 0 {
                d.decode(&col, rows.len(), &mut codecs).unwrap();
            }
            let mut bi = BlockIndex::new();
            bi.buf = idx;
            bi.parse().unwrap();
            for (r, fields) in rows.iter().enumerate() {
                // Expected: per (key, kind), the last value in the row.
                for (k, v) in fields {
                    let kind = v.as_value().kind();
                    let want = fields.iter().rev().find(|(k2, v2)| k2 == k && v2.as_value().kind() == kind).unwrap();
                    let c = d.column(*k, kind).unwrap();
                    prop_assert!(same(c.get(r).unwrap(), want.1.as_value()));
                    let st = bi.column(*k, kind).unwrap();
                    match want.1.as_value() {
                        Value::Int(i) => prop_assert!(st.ints.0 <= i && i <= st.ints.1),
                        Value::Float(f) if f.is_nan() => prop_assert!(st.floats.2),
                        Value::Float(f) => prop_assert!(st.floats.0 <= f && f <= st.floats.1),
                        Value::Bool(t) => prop_assert!(!t || st.ints.0 > 0),
                        Value::Str(s) => prop_assert!(bi.values(st).unwrap().contains(value_hash(s))),
                    }
                }
                for c in d.columns() {
                    let has = fields.iter().any(|(k, v)| *k == c.key && v.as_value().kind() == c.kind);
                    prop_assert_eq!(c.has(r), has);
                }
            }
            if !rows.is_empty() {
                prop_assert!(bi.tokens().unwrap().contains(token_hash(b"api")));
            }
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300), rows in 0usize..200) {
            let mut d = DecodedFields::new();
            let _ = d.decode(&bytes, rows, &mut Codecs::new());
            let mut bi = BlockIndex::new();
            bi.buf = bytes.clone();
            let _ = bi.parse();
            let _ = check_raw(&bytes);
            let _ = RawIter::new(&bytes).count();
        }

        #[test]
        fn raw_round_trip(fields in proptest::collection::vec((proptest::collection::vec(any::<u8>(), 0..10), arb_v()), 0..10)) {
            let mut out = Vec::new();
            for (k, v) in &fields {
                put_raw(&mut out, k, v.as_value()).unwrap();
            }
            check_raw(&out).unwrap();
            let got: Vec<_> = RawIter::new(&out).collect();
            prop_assert_eq!(got.len(), fields.len());
            for ((k, v), (gk, gv)) in fields.iter().zip(got) {
                prop_assert_eq!(k.as_slice(), gk);
                prop_assert!(same(v.as_value(), gv));
            }
        }
    }

    /// Status-code-like columns are stored as small ids, and wrap-around
    /// extremes survive the delta-coded value list.
    #[test]
    fn few_distinct_ints_use_ids() {
        for vals in [&[200i64, 201, 301, 404, 500, 503][..], &[i64::MIN, -1, 0, i64::MAX]] {
            let mut b = FieldsBuilder::default();
            let n = 4096;
            for r in 0..n {
                b.add(r as u32, 0, Value::Int(vals[r * 7 % vals.len()])).unwrap();
            }
            let (mut col, mut idx) = (Vec::new(), Vec::new());
            let mut codecs = Codecs::new();
            b.finish(n, Codec::None, &mut codecs, &mut col, &mut idx).unwrap();
            assert!(col.len() < n * 3 / 8 + 600, "{} bytes", col.len());
            let mut d = DecodedFields::new();
            d.decode(&col, n, &mut codecs).unwrap();
            let c = d.column(0, KIND_INT).unwrap();
            for r in 0..n {
                assert!(same(c.get(r).unwrap(), Value::Int(vals[r * 7 % vals.len()])));
            }
        }
    }

    #[test]
    fn tokens_and_inner_tokens() {
        let mut t = Vec::new();
        for_each_token(b"GET /api/v1/users?id=42 req-8f3a timeout 830ms user 12345678 x9f", |x| {
            t.push(x.to_vec())
        });
        // Short tokens and short tokens starting with a digit are left out.
        let want: Vec<Vec<u8>> = ["GET", "api", "users", "req", "timeout", "user", "12345678", "x9f"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        assert_eq!(t, want);
        let mut t = Vec::new();
        for_each_inner_token(b"out of memory", |x| t.push(x.to_vec()));
        assert_eq!(t, Vec::<Vec<u8>>::new()); // "out" and "memory" touch the ends; "of" is short
        let mut t = Vec::new();
        for_each_inner_token(b" connection refused ", |x| t.push(x.to_vec()));
        assert_eq!(t, vec![b"connection".to_vec(), b"refused".to_vec()]);
        let mut t = Vec::new();
        for_each_inner_token(b"a connection refused b", |x| t.push(x.to_vec()));
        assert_eq!(t, vec![b"connection".to_vec(), b"refused".to_vec()]);
    }

    /// Fuzz find: a presence gap of `u64::MAX` overflowed `gap + 1`.
    #[test]
    fn huge_presence_gap_is_an_error() {
        let data = [
            253u8, 2, 2, 2, 255, 2, 2, 2, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1, 1, 255,
            0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
            255, 255, 255, 255, 1, 0, 1, 253, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 35, 42,
        ];
        let mut d = DecodedFields::new();
        assert!(d.decode(&data[1..], 253 * 3, &mut Codecs::new()).is_err());
    }
}
