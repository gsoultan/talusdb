//! Aggregations (DESIGN.md 8.5, build steps 5c and 7): counts and number
//! statistics over a time range, grouped by time window, source, severity
//! or any field, filtered by anything a scan takes, without returning rows.
//!
//! Aggregations never rebuild log lines from templates and never decompress
//! bodies unless a filter or a message pattern needs them. A block that
//! lies wholly inside the range and inside one time window, with no row
//! filter, is counted from the file index or the block summary without
//! being read at all; blocks a filter rules out from their index entries
//! are skipped. Blocks are spread over the [looma] thread pool in fixed
//! shares; each thread has its own buffers and group table, merged at the
//! end. Rows are counted, never put in time order.

use core::cmp::Ordering;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use talus_env::Env;
use talus_format::block::{COL_SEVERITY, COL_SOURCE, COL_WORDS, Columns, is_word_index};
use talus_format::colmap::ColRange;
use talus_format::fields::{BlockIndex, FieldCol, KIND_BOOL, KIND_FLOAT, KIND_INT, KIND_STR, Value};
use talus_format::template::Pattern;
use talus_format::{Codecs, DecodedBlock};

use crate::arena::{Chunk, Copies, SourceDict};
use crate::datafile::{DataFile, IndexWindow};
use crate::db::{Source, Talus};
use crate::error::{Error, Result};
use crate::filter::{BlockFacts, BlockRows, FileChecks, Filter, MemRow, Program, Tri, last_per_kind};
use crate::scan::{Query, bit, range_bits};

/// Most buckets one aggregation may produce (windows times groups); more
/// fails with [`Error::TooLarge`].
pub const MAX_BUCKETS: usize = 1 << 22;

/// What to group rows by, besides the time window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupBy<'a> {
    /// One group.
    #[default]
    Nothing,
    /// One group per source.
    Source,
    /// One group per severity.
    Severity,
    /// One group per value of this field ([`Key::Value`]), plus one for
    /// rows without it ([`Key::Missing`]). A row whose field has values of
    /// two kinds (an integer and a string under the same key) is grouped by
    /// the first of integer, float, bool, string.
    Field(&'a str),
}

/// An aggregation: which rows, how to bucket them, and what to measure.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Aggregate<'a> {
    /// Time range, source and filter ([`Query::filter`]: fields, text,
    /// severity, source). Ordering, limits and projections are ignored.
    pub query: Query<'a>,
    /// Only rows with at least this severity.
    pub min_severity: u8,
    /// Bucket width in nanoseconds; 0 for one bucket over the whole range.
    /// Windows are aligned to multiples of the width (minute windows start
    /// on the minute).
    pub window: u64,
    /// Grouping inside each window.
    pub group: GroupBy<'a>,
    /// Only rows whose line matches this message pattern, such as
    /// `"GET /api/v1/users HTTP/1.1\" 200 {*} {}ms"`. A `{}` in it marks a
    /// number to measure: buckets then get its sum, minimum and maximum.
    /// See [`talus_format::template::Pattern`] for the syntax.
    pub message: Option<&'a str>,
    /// Measure this integer (or bool) field: buckets get the sum, minimum
    /// and maximum of its values. Rows without it, or with a float value,
    /// are counted but not measured ([`Bucket::measured`]). Cannot be
    /// combined with a `{}` in [`Aggregate::message`].
    pub measure: Option<&'a str>,
    /// Keep only the `top` groups with the most rows in each window; 0
    /// keeps every group.
    pub top: usize,
}

impl<'a> Aggregate<'a> {
    /// Counts the rows `query` matches, in one bucket.
    pub fn count(query: Query<'a>) -> Self {
        Self {
            query,
            min_severity: 0,
            window: 0,
            group: GroupBy::Nothing,
            message: None,
            measure: None,
            top: 0,
        }
    }

    /// One bucket per `nanos` of time (a histogram).
    pub fn window(mut self, nanos: u64) -> Self {
        self.window = nanos;
        self
    }

    /// One bucket per source in each window.
    pub fn by_source(mut self) -> Self {
        self.group = GroupBy::Source;
        self
    }

    /// One bucket per severity in each window.
    pub fn by_severity(mut self) -> Self {
        self.group = GroupBy::Severity;
        self
    }

    /// One bucket per value of field `key` in each window (see
    /// [`GroupBy::Field`]).
    pub fn by_field(mut self, key: &'a str) -> Self {
        self.group = GroupBy::Field(key);
        self
    }

    /// Only rows with severity `>= s`.
    pub fn min_severity(mut self, s: u8) -> Self {
        self.min_severity = s;
        self
    }

    /// Only rows whose line matches `pattern` (see [`Aggregate::message`]).
    pub fn message(mut self, pattern: &'a str) -> Self {
        self.message = Some(pattern);
        self
    }

    /// Sum, minimum and maximum of field `key` (see [`Aggregate::measure`]).
    pub fn measure(mut self, key: &'a str) -> Self {
        self.measure = Some(key);
        self
    }

    /// Only the `n` groups with the most rows in each window (`top N`).
    pub fn top(mut self, n: usize) -> Self {
        self.top = n;
        self
    }
}

/// The key of a bucket's group.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Key<'a> {
    /// No grouping.
    All,
    /// A source name.
    Source(&'a [u8]),
    /// A severity.
    Severity(u8),
    /// A value of the field grouped by.
    Value(Value<'a>),
    /// Rows without the field grouped by.
    Missing,
}

/// One result bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bucket<'a> {
    /// Start of the time window (the range start when there are no windows).
    pub window: u64,
    /// Group.
    pub key: Key<'a>,
    /// Matching rows.
    pub count: u64,
    /// Rows with a measured number (a `{}` in the message pattern, or the
    /// measured field).
    pub measured: u64,
    /// Sum of the measured numbers (0 if none).
    pub sum: i128,
    /// Smallest measured number (0 if none).
    pub min: i64,
    /// Largest measured number (0 if none).
    pub max: i64,
}

impl Bucket<'_> {
    /// Mean of the measured numbers, if any.
    pub fn avg(&self) -> Option<f64> {
        (self.measured > 0).then_some(self.sum as f64 / self.measured as f64)
    }
}

/// What an aggregation read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AggStats {
    /// Rows counted.
    pub rows: u64,
    /// Blocks counted from the file index without reading them, or ruled
    /// out by the filter from their index entries.
    pub blocks_skipped: u64,
    /// Blocks read and decoded.
    pub blocks_read: u64,
    /// Lines decompressed and split to match the message pattern (rows in
    /// files not stored as templates, and rows still in memory).
    pub lines_parsed: u64,
    /// Damaged blocks left out ([`crate::Options::skip_damaged`]): if this
    /// is not 0, the numbers may be too low.
    pub damaged_blocks: u64,
}

#[derive(Debug, Clone, Copy)]
struct Acc {
    window: u64,
    key: u32,
    count: u64,
    measured: u64,
    sum: i128,
    /// `i64::MAX` until a number is added.
    min: i64,
    max: i64,
}

impl Acc {
    #[inline]
    fn add(&mut self, n: u64, v: Option<i64>) {
        self.count += n;
        if let Some(v) = v {
            self.measured += 1;
            self.sum += i128::from(v);
            self.min = self.min.min(v);
            self.max = self.max.max(v);
        }
    }

    /// Adds `n` rows and the numbers `m` measured on them.
    #[inline]
    fn add_many(&mut self, n: u64, m: &Measured) {
        self.count += n;
        if m.n > 0 {
            self.measured += m.n;
            self.sum += m.sum;
            self.min = self.min.min(m.min);
            self.max = self.max.max(m.max);
        }
    }

    fn merge(&mut self, o: &Acc) {
        self.count += o.count;
        self.measured += o.measured;
        self.sum += o.sum;
        self.min = self.min.min(o.min);
        self.max = self.max.max(o.max);
    }
}

/// Numbers measured on a run of rows.
#[derive(Debug, Clone, Copy)]
struct Measured {
    n: u64,
    sum: i128,
    min: i64,
    max: i64,
}

impl Measured {
    const NONE: Measured = Measured { n: 0, sum: 0, min: i64::MAX, max: i64::MIN };

    #[inline]
    fn add(&mut self, v: i64) {
        self.n += 1;
        self.sum += i128::from(v);
        self.min = self.min.min(v);
        self.max = self.max.max(v);
    }
}

/// Set bits of `sel` in rows `lo..hi`.
#[inline]
fn count_bits(sel: &[u64], lo: usize, hi: usize) -> u64 {
    if lo >= hi {
        return 0;
    }
    let (a, b) = (lo / 64, (hi - 1) / 64);
    let mut n = 0u64;
    for w in a..=b {
        let mut word = sel.get(w).copied().unwrap_or(0);
        if w == a {
            word &= u64::MAX << (lo % 64);
        }
        if w == b && !hi.is_multiple_of(64) {
            word &= (1u64 << (hi % 64)) - 1;
        }
        n += u64::from(word.count_ones());
    }
    n
}

/// Per-block buckets of one thread, for one time window at a time:
/// indexed by group slot ([`Local::slot`]), so rows add to an array
/// instead of the hash table, which gets each group once per run.
#[derive(Default)]
struct Local {
    accs: Vec<(u64, Measured)>,
    touched: Vec<u32>,
    /// Rows that all have a measured number, added by [`Local::add_all`]:
    /// cheaper per row than `accs`, moved there by [`Local::flush`].
    full: Vec<Full>,
    full_touched: Vec<u32>,
}

/// Count, sum, min and max of rows that all have a number. The sum wraps
/// in an `i64`; `carry` counts the wraps, so no row pays for an `i128`.
#[derive(Clone, Copy)]
struct Full {
    n: u64,
    sum: i64,
    carry: i64,
    min: i64,
    max: i64,
}

impl Full {
    const NONE: Full = Full { n: 0, sum: 0, carry: 0, min: i64::MAX, max: i64::MIN };

    fn measured(&self) -> Measured {
        Measured {
            n: self.n,
            sum: i128::from(self.sum) + (i128::from(self.carry) << 64),
            min: self.min,
            max: self.max,
        }
    }
}

impl Local {
    /// Array slot of group id `k`.
    #[inline]
    fn slot(k: u32) -> usize {
        match k {
            UNSET => 0,
            MISSING => 1,
            k if k < SOURCE_KEY => 2 + k as usize,
            k => 2 + 256 + (k - SOURCE_KEY) as usize,
        }
    }

    /// Group id of slot `s`.
    #[inline]
    fn key(s: usize) -> u32 {
        match s {
            0 => UNSET,
            1 => MISSING,
            s if s < 258 => (s - 2) as u32,
            s => SOURCE_KEY + (s - 258) as u32,
        }
    }

    #[inline]
    fn add(&mut self, s: usize, v: Option<i64>) {
        if s >= self.accs.len() {
            self.grow(s);
        }
        if let Some(e) = self.accs.get_mut(s) {
            if e.0 == 0 {
                self.touched.push(s as u32);
            }
            e.0 += 1;
            if let Some(v) = v {
                e.1.add(v);
            }
        }
    }

    /// Adds rows with slots `slots` and measured numbers `nums`.
    fn add_all(&mut self, slots: &[u32], nums: &[u64]) {
        let top = slots.iter().copied().max().unwrap_or(0);
        self.add_full(top, slots.iter().copied(), nums);
    }

    /// Adds rows with dictionary ids `ids`, slot `map[id]`, and measured
    /// numbers `nums`.
    fn add_all_mapped(&mut self, ids: &[u64], map: &[u32], nums: &[u64]) {
        let top = map.iter().copied().max().unwrap_or(0);
        self.add_full(top, ids.iter().map(|&id| map.get(id as usize).copied().unwrap_or(1)), nums);
    }

    /// Counts rows with dictionary ids `ids`, slot `map[id]`.
    fn count_mapped(&mut self, ids: &[u64], map: &[u32]) {
        for &id in ids {
            self.add(map.get(id as usize).copied().unwrap_or(1) as usize, None);
        }
    }

    #[inline]
    fn add_full(&mut self, top: u32, slots: impl Iterator<Item = u32>, nums: &[u64]) {
        let top = top as usize;
        if top >= self.full.len() {
            self.full.resize((top + 1).next_power_of_two().max(512), Full::NONE);
        }
        for (s, &v) in slots.zip(nums) {
            let v = v as i64;
            if let Some(e) = self.full.get_mut(s as usize) {
                if e.n == 0 {
                    self.full_touched.push(s);
                }
                e.n += 1;
                let (sum, wrapped) = e.sum.overflowing_add(v);
                e.sum = sum;
                if wrapped {
                    e.carry += if v < 0 { -1 } else { 1 };
                }
                e.min = e.min.min(v);
                e.max = e.max.max(v);
            }
        }
    }

    #[cold]
    fn grow(&mut self, s: usize) {
        self.accs.resize((s + 1).next_power_of_two().max(512), (0, Measured::NONE));
    }

    /// Moves the counts into `t` under `window`; returns the rows moved.
    fn flush(&mut self, t: &mut Table, window: u64) -> Result<u64> {
        let mut rows = 0;
        for &s in &self.full_touched {
            if let Some(e) = self.full.get_mut(s as usize) {
                t.acc(window, Local::key(s as usize))?.add_many(e.n, &e.measured());
                rows += e.n;
                *e = Full::NONE;
            }
        }
        self.full_touched.clear();
        for &s in &self.touched {
            if let Some(e) = self.accs.get_mut(s as usize) {
                t.acc(window, Local::key(s as usize))?.add_many(e.0, &e.1);
                rows += e.0;
                *e = (0, Measured::NONE);
            }
        }
        self.touched.clear();
        Ok(rows)
    }
}

/// Bits of word `w` of `sel` that are rows in `lo..hi`.
#[inline]
fn word_in(sel: &[u64], w: usize, lo: usize, hi: usize) -> u64 {
    let start = w * 64;
    let mut word = sel.get(w).copied().unwrap_or(0);
    if lo > start {
        word &= if lo - start >= 64 { 0 } else { u64::MAX << (lo - start) };
    }
    if hi < start + 64 {
        word &= if hi <= start { 0 } else { (1u64 << (hi - start)) - 1 };
    }
    word
}

/// A number from a message pattern, as a measured value.
#[inline]
fn pattern_num(v: Option<u64>) -> Option<i64> {
    v.map(|v| i64::try_from(v).unwrap_or(i64::MAX))
}

/// A fast hash for small integer keys (windows and group ids, which callers
/// do not choose freely).
#[derive(Default, Clone, Copy)]
struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.write_u64(u64::from(v));
    }

    #[inline]
    fn write_u8(&mut self, v: u8) {
        self.write_u64(u64::from(v));
    }
}

/// In-memory chunks per thread at least.
const MEM_CHUNKS: usize = 8;

const UNSET: u32 = u32::MAX;
/// A field key or source the file does not have.
const UNBOUND: u32 = u32::MAX;
/// Group ids at or above this are names (`SOURCE_KEY + id` in the table's
/// name dictionary: sources, or encoded field values); below it,
/// severities and [`MISSING`].
const SOURCE_KEY: u32 = 1 << 16;
/// Rows without the field grouped by.
const MISSING: u32 = SOURCE_KEY - 1;
/// Blocks a thread takes from the shared list at a time.
const CHUNK: usize = 4;
/// After this many index entries in a row that neither ruled a block out
/// nor in, only one of [`USELESS_STEP`] blocks has its entry read.
const USELESS: u32 = 8;
const USELESS_STEP: usize = 8;

/// What rows are grouped by, without the field name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum GKind {
    #[default]
    Nothing,
    Source,
    Severity,
    Field,
}

impl From<GroupBy<'_>> for GKind {
    fn from(g: GroupBy<'_>) -> Self {
        match g {
            GroupBy::Nothing => GKind::Nothing,
            GroupBy::Source => GKind::Source,
            GroupBy::Severity => GKind::Severity,
            GroupBy::Field(_) => GKind::Field,
        }
    }
}

/// Buckets of one thread (or the merged result).
#[derive(Default)]
struct Table {
    index: HashMap<(u64, u32), usize, BuildHasherDefault<Fx>>,
    accs: Vec<Acc>,
    names: SourceDict,
    /// The bucket used last: rows come in time order, so it is often next.
    last: Option<(u64, u32, usize)>,
}

impl Table {
    fn clear(&mut self) {
        self.index.clear();
        self.accs.clear();
        self.names.clear();
        self.last = None;
    }

    #[inline]
    fn acc(&mut self, window: u64, key: u32) -> Result<&mut Acc> {
        let i = match self.last {
            Some((w, k, i)) if w == window && k == key => i,
            _ => {
                let n = self.accs.len();
                let i = *self.index.entry((window, key)).or_insert(n);
                if i == n {
                    if n >= MAX_BUCKETS {
                        self.index.remove(&(window, key));
                        return Err(Error::TooLarge("aggregation buckets"));
                    }
                    self.accs.push(Acc {
                        window,
                        key,
                        count: 0,
                        measured: 0,
                        sum: 0,
                        min: i64::MAX,
                        max: i64::MIN,
                    });
                }
                self.last = Some((window, key, i));
                i
            }
        };
        self.accs.get_mut(i).ok_or(Error::Corrupt("bucket"))
    }

    fn source_key(&mut self, name: &[u8]) -> Result<u32> {
        Ok(SOURCE_KEY + self.names.intern(name)?)
    }

    /// The name bytes of group `k`, if it is a name.
    fn name(&self, k: u32) -> Option<&[u8]> {
        if k != UNSET && k >= SOURCE_KEY { self.names.get(k - SOURCE_KEY) } else { None }
    }
}

/// Field values to group ids, for one thread. Values are interned in the
/// table's name dictionary as one kind byte and the value (8 bytes for
/// numbers and bools, the bytes for strings).
#[derive(Default)]
struct GroupKeys {
    /// (kind, value bits) to group id, for numbers and bools.
    nums: HashMap<(u8, u64), u32, BuildHasherDefault<Fx>>,
    /// Dictionary id to group id, for the current block's string column.
    dict: Vec<u32>,
    /// Dictionary id to group slot, and the dictionary entries it was
    /// made for: blocks with the same entries reuse it.
    slots: Vec<u32>,
    slots_lens: Vec<u64>,
    slots_bytes: Vec<u8>,
    slots_ok: bool,
    buf: Vec<u8>,
    /// Group slot of each row of the current block ([`Local::slot`]).
    rows: Vec<u32>,
    /// Recent (value bits, slot) pairs of the current number column.
    recent: Vec<(u64, u32)>,
}

impl GroupKeys {
    fn clear(&mut self) {
        self.nums.clear();
        self.dict.clear();
        self.slots_ok = false;
    }

    #[inline]
    fn num(&mut self, t: &mut Table, kind: u8, bits: u64) -> Result<u32> {
        if let Some(&k) = self.nums.get(&(kind, bits)) {
            return Ok(k);
        }
        self.buf.clear();
        self.buf.push(kind);
        self.buf.extend_from_slice(&bits.to_le_bytes());
        let k = t.source_key(&self.buf)?;
        self.nums.insert((kind, bits), k);
        Ok(k)
    }

    #[inline]
    fn str(&mut self, t: &mut Table, s: &[u8]) -> Result<u32> {
        self.buf.clear();
        self.buf.push(KIND_STR);
        self.buf.extend_from_slice(s);
        t.source_key(&self.buf)
    }

    /// Sets the group slot in `rows` of every row that has a value in `c`.
    /// With `only`, just the rows set in it.
    /// The slot of each id of string dictionary column `c`, in `slots`.
    fn dict_slots(&mut self, t: &mut Table, c: &FieldCol) -> Result<()> {
        if c.kind == KIND_STR
            && let Some(d) = &c.dict
        {
            let (lens, bytes) = d.raw_entries();
            if !(self.slots_ok && self.slots_lens == lens && self.slots_bytes == bytes) {
                self.slots_ok = false;
                self.slots.clear();
                for id in 0..d.len() {
                    let k = self.str(t, d.entry_bytes(id).ok_or(Error::Corrupt("field dictionary"))?)?;
                    self.slots.push(Local::slot(k) as u32);
                }
                self.slots_lens.clear();
                self.slots_lens.extend_from_slice(lens);
                self.slots_bytes.clear();
                self.slots_bytes.extend_from_slice(bytes);
                self.slots_ok = true;
            }
        }
        Ok(())
    }

    fn fill(&mut self, t: &mut Table, c: &FieldCol, only: Option<&[u64]>) -> Result<()> {
        self.dict_slots(t, c)?;
        self.recent.clear();
        // Every row has a value: one plain pass, no bitmap.
        if c.present == self.rows.len() && c.nums.len() == self.rows.len() {
            if c.kind == KIND_STR && c.dict.is_some() {
                // Dictionary ids were checked against its length on decode.
                let dict = &self.slots;
                match only {
                    Some(sel) => {
                        for (w, &word) in sel.iter().enumerate() {
                            let mut bits = word;
                            while bits != 0 {
                                let r = w * 64 + bits.trailing_zeros() as usize;
                                bits &= bits - 1;
                                if let (Some(x), Some(&id)) = (self.rows.get_mut(r), c.nums.get(r)) {
                                    *x = dict.get(id as usize).copied().unwrap_or(1);
                                }
                            }
                        }
                    }
                    None => {
                        for (x, &id) in self.rows.iter_mut().zip(&c.nums) {
                            *x = dict.get(id as usize).copied().unwrap_or(1);
                        }
                    }
                }
                return Ok(());
            }
            if c.kind == KIND_INT && !c.int_values.is_empty() && c.codes.len() == self.rows.len() {
                // Ids into a short list of values: a slot per id.
                let mut code_slots = [0u32; 16];
                for (slot, &v) in code_slots.iter_mut().zip(&c.int_values) {
                    *slot = Local::slot(self.num(t, KIND_INT, v)?) as u32;
                }
                for (x, &code) in self.rows.iter_mut().zip(&c.codes) {
                    *x = code_slots.get(code as usize).copied().unwrap_or(1);
                }
                return Ok(());
            }
            if c.kind != KIND_STR {
                let Self { rows, recent, .. } = self;
                let (mut last, mut last_slot) = (u64::MAX, u32::MAX);
                for (x, &bits) in rows.iter_mut().zip(&c.nums) {
                    if bits != last || last_slot == u32::MAX {
                        last_slot = match recent.iter().find(|e| e.0 == bits) {
                            Some(&(_, s)) => s,
                            None => {
                                let mut buf = core::mem::take(&mut self.buf);
                                buf.clear();
                                let k = match self.nums.get(&(c.kind, bits)) {
                                    Some(&k) => k,
                                    None => {
                                        buf.push(c.kind);
                                        buf.extend_from_slice(&bits.to_le_bytes());
                                        let k = t.source_key(&buf)?;
                                        self.nums.insert((c.kind, bits), k);
                                        k
                                    }
                                };
                                self.buf = buf;
                                let s = Local::slot(k) as u32;
                                if recent.len() < 16 {
                                    recent.push((bits, s));
                                }
                                s
                            }
                        };
                        last = bits;
                    }
                    *x = last_slot;
                }
                return Ok(());
            }
        }
        for (w, &word) in c.bits.iter().enumerate() {
            let mut bits = match only {
                Some(sel) => word & sel.get(w).copied().unwrap_or(0),
                None => word,
            };
            while bits != 0 {
                let r = w * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let v = c.nums.get(r).copied();
                let slot = match (c.kind, &c.dict) {
                    (KIND_STR, Some(_)) => {
                        let id = v.ok_or(Error::Corrupt("field column"))? as usize;
                        self.slots.get(id).copied().ok_or(Error::Corrupt("field dictionary"))?
                    }
                    (KIND_STR, None) => {
                        Local::slot(self.str(t, c.str_at(r).ok_or(Error::Corrupt("field column"))?)?) as u32
                    }
                    (kind, _) => {
                        let bits = v.ok_or(Error::Corrupt("field column"))?;
                        match self.recent.iter().find(|e| e.0 == bits) {
                            Some(&(_, s)) => s,
                            None => {
                                let s = Local::slot(self.num(t, kind, bits)?) as u32;
                                if self.recent.len() < 16 {
                                    self.recent.push((bits, s));
                                }
                                s
                            }
                        }
                    }
                };
                if let Some(x) = self.rows.get_mut(r) {
                    *x = slot;
                }
            }
        }
        Ok(())
    }

    fn value(&mut self, t: &mut Table, v: Value<'_>) -> Result<u32> {
        match v {
            Value::Int(i) => self.num(t, KIND_INT, i as u64),
            Value::Float(f) => self.num(t, KIND_FLOAT, f.to_bits()),
            Value::Bool(b) => self.num(t, KIND_BOOL, u64::from(b)),
            Value::Str(s) => self.str(t, s),
        }
    }
}

/// Decodes a field value interned by [`GroupKeys`].
fn decode_value(b: &[u8]) -> Option<Value<'_>> {
    let (&kind, rest) = b.split_first()?;
    let num = || rest.try_into().ok().map(u64::from_le_bytes);
    Some(match kind {
        KIND_INT => Value::Int(num()? as i64),
        KIND_FLOAT => Value::Float(f64::from_bits(num()?)),
        KIND_BOOL => Value::Bool(num()? != 0),
        _ => Value::Str(rest),
    })
}

/// Order of field values: integers, floats, bools, then strings.
fn value_cmp(a: Value<'_>, b: Value<'_>) -> Ordering {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => x.cmp(&y),
        (Value::Float(x), Value::Float(y)) => x.total_cmp(&y),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(&y),
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        _ => a.kind().cmp(&b.kind()),
    }
}

/// The columns of a decoded block a row's group and measured number come
/// from, in kind order.
#[derive(Default)]
struct Cols<'a> {
    group: [Option<&'a FieldCol>; 4],
    measure: [Option<&'a FieldCol>; 2],
}

impl Cols<'_> {
    #[inline]
    fn measure(&self, i: usize) -> Option<i64> {
        self.measure.iter().flatten().find(|c| c.has(i)).and_then(|c| c.nums.get(i)).map(|&v| v as i64)
    }
}

/// One thread's buffers.
struct Worker {
    table: Table,
    /// File-local source id to group id, for file `remap_file`.
    remap: Vec<u32>,
    remap_file: usize,
    buf: Vec<u8>,
    block: DecodedBlock,
    codecs: Codecs,
    pat: Pattern,
    pairs: Vec<(usize, Option<u64>)>,
    /// Row spans in time order of the current block: the whole selected
    /// range, or each run of a series-ordered block.
    spans: Vec<(usize, usize)>,
    span_pos: Vec<usize>,
    st: AggStats,
    err: Option<Error>,
    /// Index among the threads of the current aggregation.
    id: usize,
    prog: Program,
    /// Selected rows of the current block, and a scratch bitmap.
    sel: Vec<u64>,
    tmp: Vec<u64>,
    index: BlockIndex,
    window: IndexWindow,
    summary: Vec<(u32, u8, u64)>,
    /// Key ids of the current file to decode, sorted.
    need: Vec<u32>,
    /// Blocks to read index entries of at once.
    range: Range<usize>,
    keys: GroupKeys,
    local: Local,
    /// Columns read on their own, and where they are in `buf`.
    got: Vec<(ColRange, usize)>,
    /// What was read of the last block: columns, fields too, or all of it.
    /// Tells what to fetch ahead of the next blocks.
    loaded: Option<(Columns, bool, bool)>,
    /// Blocks in a row whose index entry was read and settled nothing.
    useless: u32,
}

impl Default for Worker {
    fn default() -> Self {
        Self {
            table: Table::default(),
            remap: Vec::new(),
            remap_file: usize::MAX,
            buf: Vec::new(),
            block: DecodedBlock::new(),
            codecs: Codecs::new(),
            pat: Pattern::new(),
            pairs: Vec::new(),
            spans: Vec::new(),
            span_pos: Vec::new(),
            st: AggStats::default(),
            err: None,
            id: 0,
            prog: Program::default(),
            sel: Vec::new(),
            tmp: Vec::new(),
            index: BlockIndex::new(),
            window: IndexWindow::default(),
            summary: Vec::new(),
            need: Vec::new(),
            range: 0..0,
            keys: GroupKeys::default(),
            local: Local::default(),
            got: Vec::new(),
            loaded: None,
            useless: 0,
        }
    }
}

/// Reusable aggregation state: keep one per thread and pass it to
/// [`Talus::aggregate`], so repeated aggregations reuse their memory.
pub struct Aggregator<E: Env> {
    files: Vec<Arc<DataFile<E>>>,
    /// Per file: the id of the query's source in it, if the query has one.
    file_src: Vec<Option<u32>>,
    /// Per file: whether the filter can match it, and its ids there.
    checks: FileChecks,
    /// Per file: key ids of the field grouped by and the field measured.
    fkeys: Vec<[u32; 2]>,
    /// Blocks to read: (index in `files`, block).
    units: Vec<(u32, u32)>,
    /// In-memory chunks in the range.
    chunks: Vec<Arc<Chunk>>,
    copies: Copies,
    /// The merged result.
    main: Worker,
    workers: Vec<Worker>,
    order: Vec<usize>,
    group: GKind,
}

impl<E: Env> core::fmt::Debug for Aggregator<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aggregator").field("buckets", &self.main.table.accs.len()).finish_non_exhaustive()
    }
}

impl<E: Env> Default for Aggregator<E> {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            file_src: Vec::new(),
            checks: FileChecks::default(),
            fkeys: Vec::new(),
            units: Vec::new(),
            chunks: Vec::new(),
            copies: Copies::default(),
            main: Worker::default(),
            workers: Vec::new(),
            order: Vec::new(),
            group: GKind::Nothing,
        }
    }
}

/// The compiled parts of an [`Aggregate`].
#[derive(Clone, Copy)]
struct Plan {
    start: u64,
    end: u64,
    window: u64,
    group: GKind,
    min_severity: u8,
    /// Rows must match the workers' pattern.
    message: bool,
    /// A field is measured.
    measure: bool,
    /// The query names a source.
    by_source: bool,
    /// The query has a filter.
    filter: bool,
    /// The filter reads sources or severities.
    filter_meta: bool,
}

impl Plan {
    #[inline]
    fn window_of(&self, ts: u64) -> u64 {
        if self.window == 0 { self.start } else { ts - ts % self.window }
    }

    /// No row filter: every row in the range counts.
    fn counts_all(&self) -> bool {
        !self.by_source && self.min_severity == 0 && !self.message && !self.rows_needed()
    }

    /// Rows must be looked at one by one for a filter, a field group or a
    /// measured field.
    fn rows_needed(&self) -> bool {
        self.filter || self.measure || self.group == GKind::Field
    }
}

/// A block to read: index of its file, and its number there.
type Unit = (u32, u32);

/// What every thread reads.
struct Ctx<'a, E: Env> {
    files: &'a [Arc<DataFile<E>>],
    file_src: &'a [Option<u32>],
    units: &'a [Unit],
    plan: Plan,
    threads: usize,
    /// First unit no thread has taken yet.
    next: AtomicUsize,
    filter: Option<&'a Filter>,
    checks: &'a FileChecks,
    fkeys: &'a [[u32; 2]],
    /// [`crate::Options::skip_damaged`].
    skip: bool,
}

impl<E: Env> Ctx<'_, E> {
    /// The next units for one thread to work on, none when all are taken;
    /// and units that some thread gets to about when these are done.
    fn take(&self) -> (&[Unit], &[Unit]) {
        let at = self.next.fetch_add(CHUNK, Relaxed);
        let chunk = |at: usize| self.units.get(at..self.units.len().min(at + CHUNK)).unwrap_or_default();
        (chunk(at), chunk(at + self.threads * CHUNK))
    }

    /// The filter's ids bound to file `fi`.
    fn bound(&self, fi: usize) -> &[u32] {
        self.checks.bound(fi)
    }
}

impl<E: Env> Aggregator<E> {
    /// Creates an empty aggregator.
    pub fn new() -> Self {
        Self::default()
    }

    /// The buckets of the last aggregation, sorted by window, then group
    /// (with [`Aggregate::top`]: by window, then most rows first). Buckets
    /// with no rows are left out.
    pub fn buckets(&self) -> impl Iterator<Item = Bucket<'_>> + '_ {
        let t = &self.main.table;
        let group = self.group;
        self.order.iter().filter_map(move |&i| {
            let a = t.accs.get(i)?;
            let key = match a.key {
                UNSET => Key::All,
                MISSING if group == GKind::Field => Key::Missing,
                k if k >= SOURCE_KEY => {
                    let name = t.name(k).unwrap_or_default();
                    match group {
                        GKind::Field => Key::Value(decode_value(name)?),
                        _ => Key::Source(name),
                    }
                }
                k => Key::Severity(k as u8),
            };
            let (min, max) = if a.measured == 0 { (0, 0) } else { (a.min, a.max) };
            Some(Bucket { window: a.window, key, count: a.count, measured: a.measured, sum: a.sum, min, max })
        })
    }
}

/// Rows of `ts` (in time order) before `next`: a short linear look first,
/// since a window of a series run is often a few rows.
fn until(ts: &[u64], next: u64) -> usize {
    let head = ts.get(..16).unwrap_or(ts);
    match head.iter().position(|&t| t >= next) {
        Some(k) => k,
        None => head.len() + ts.get(head.len()..).map_or(0, |t| t.partition_point(|&t| t < next)),
    }
}

/// Group id of file-local source `src`.
#[inline]
fn source_group<E: Env>(t: &mut Table, remap: &mut [u32], f: &DataFile<E>, src: u32) -> Result<u32> {
    match remap.get(src as usize).copied() {
        Some(k) if k != UNSET => Ok(k),
        Some(_) => {
            let k = t.source_key(f.source_name(src))?;
            if let Some(s) = remap.get_mut(src as usize) {
                *s = k;
            }
            Ok(k)
        }
        None => Err(Error::Corrupt("source id")),
    }
}

/// Group id of row `i` from the group columns of its block.
#[inline]
fn field_group(t: &mut Table, keys: &mut GroupKeys, cols: &Cols<'_>, i: usize) -> Result<u32> {
    for c in cols.group.iter().flatten() {
        if !c.has(i) {
            continue;
        }
        let v = c.nums.get(i).copied();
        if c.kind != KIND_STR {
            return keys.num(t, c.kind, v.ok_or(Error::Corrupt("field column"))?);
        }
        return match &c.dict {
            Some(d) => {
                let id = v.ok_or(Error::Corrupt("field column"))? as usize;
                match keys.dict.get(id).copied() {
                    Some(k) if k != UNSET => Ok(k),
                    _ => {
                        let k = keys.str(t, d.entry_bytes(id).ok_or(Error::Corrupt("field dictionary"))?)?;
                        if let Some(s) = keys.dict.get_mut(id) {
                            *s = k;
                        }
                        Ok(k)
                    }
                }
            }
            None => keys.str(t, c.str_at(i).ok_or(Error::Corrupt("field column"))?),
        };
    }
    Ok(MISSING)
}

impl Worker {
    fn reset(&mut self) {
        self.table.clear();
        self.keys.clear();
        self.remap_file = usize::MAX;
        self.st = AggStats::default();
        self.err = None;
        self.loaded = None;
        self.useless = 0;
    }

    /// Adds this thread's share of the in-memory rows.
    fn memory(&mut self, chunks: &[Arc<Chunk>], threads: usize, p: &Plan, agg: &Aggregate<'_>) -> Result<()> {
        chunks.iter().skip(self.id).step_by(threads).try_for_each(|c| self.chunk(c, p, agg))
    }

    /// Adds the rows of an in-memory chunk.
    fn chunk(&mut self, a: &Chunk, p: &Plan, agg: &Aggregate<'_>) -> Result<()> {
        let want = match agg.query.source {
            Some(name) => match a.dict().find(name) {
                Some(id) => Some(id),
                None => return Ok(()),
            },
            None => None,
        };
        let group_key = match agg.group {
            GroupBy::Field(k) => Some(k.as_bytes()),
            _ => None,
        };
        let measure_key = agg.measure.map(str::as_bytes);
        let mut last = None;
        for (i, &ts) in a.timestamps().iter().enumerate() {
            if ts < p.start || ts >= p.end {
                continue;
            }
            let Some(r) = a.row(i) else { continue };
            if want.is_some_and(|id| id != r.source) || r.severity < p.min_severity {
                continue;
            }
            let source = a.dict().get(r.source).unwrap_or_default();
            if let Some(flt) = agg.query.filter {
                let row = MemRow { severity: r.severity, source, body: r.body, fields: r.fields };
                if !self.prog.eval_row(flt, &row) {
                    continue;
                }
            }
            let mut v = if p.message {
                self.st.lines_parsed += 1;
                match self.pat.match_line(r.body) {
                    Some(v) => pattern_num(v),
                    None => continue,
                }
            } else {
                None
            };
            if let Some(mk) = measure_key {
                v = last_per_kind(r.fields, mk).find_map(|v| match v {
                    Value::Int(i) => Some(i),
                    Value::Bool(b) => Some(i64::from(b)),
                    _ => None,
                });
            }
            let key = match p.group {
                GKind::Nothing => UNSET,
                GKind::Severity => u32::from(r.severity),
                GKind::Source => match last {
                    Some((src, key)) if src == r.source => key,
                    _ => {
                        let key = self.table.source_key(source)?;
                        last = Some((r.source, key));
                        key
                    }
                },
                GKind::Field => {
                    let first = group_key.and_then(|k| last_per_kind(r.fields, k).next());
                    match first {
                        Some(v) => self.keys.value(&mut self.table, v)?,
                        None => MISSING,
                    }
                }
            };
            self.table.acc(p.window_of(ts), key)?.add(1, v);
            self.st.rows += 1;
        }
        Ok(())
    }

    /// Reads this thread's share of the blocks. The share is fixed (chunk
    /// `id`, `id + threads`, ...), not taken from a shared counter, so a
    /// repeated aggregation gives each thread the same blocks and its
    /// buffers, sized by the first run, never grow again.
    fn run<E: Env>(&mut self, ctx: &Ctx<'_, E>) -> Result<()> {
        loop {
            let (units, later) = ctx.take();
            if units.is_empty() {
                return Ok(());
            }
            self.fetch(later, ctx);
            let read = self.st.blocks_read;
            let last = units.last().copied().unwrap_or_default();
            for &(fi, b) in units {
                let fi = fi as usize;
                let f = ctx.files.get(fi).ok_or(Error::Corrupt("file number"))?;
                let source = ctx.file_src.get(fi).copied().flatten();
                if self.remap_file != fi {
                    self.remap.clear();
                    self.remap.resize(f.source_ids(), UNSET);
                    self.remap_file = fi;
                    self.need.clear();
                    if let Some(flt) = ctx.filter {
                        Program::keys(flt, ctx.bound(fi), |k| self.need.push(k));
                    }
                    let fk = ctx.fkeys.get(fi).copied().unwrap_or([UNBOUND; 2]);
                    self.need.extend(fk.iter().filter(|&&k| k != UNBOUND));
                    self.need.sort_unstable();
                    self.need.dedup();
                    self.window.reset();
                }
                // Index entries are read for this thread's blocks only: the
                // ones after them are another thread's.
                let end = if last.0 as usize == fi { last.1 as usize } else { usize::MAX };
                self.range = b as usize..end.min(b as usize + CHUNK - 1) + 1;
                // Both read and check a block before counting any of it.
                let res = if ctx.plan.rows_needed() {
                    self.rows_unit(f, fi, source, b as usize, ctx)
                } else {
                    self.block_unit(f, source, b as usize, &ctx.plan)
                };
                if let Err(e) = res {
                    f.damaged(b as usize, e, true, ctx.skip)?;
                    self.st.damaged_blocks += 1;
                }
            }
            // Blocks mostly skipped unread are not worth fetching ahead.
            if (self.st.blocks_read - read) * 2 < units.len() as u64 {
                self.loaded = None;
            }
        }
    }

    /// Has the system fetch what will be read of `units`, going by what the
    /// last block needed, while the blocks before them are worked on. On
    /// data not in memory this keeps the disk busy.
    fn fetch<E: Env>(&mut self, units: &[Unit], ctx: &Ctx<'_, E>) {
        // Another file may number its fields differently.
        let units = units.iter().filter(|u| u.0 as usize == self.remap_file);
        if self.useless < USELESS && ctx.filter.is_some_and(Filter::has_index_terms) {
            for &(fi, b) in units.clone() {
                if let Some(f) = ctx.files.get(fi as usize) {
                    f.will_read_index(b as usize);
                }
            }
        }
        let Some((cols, fields, whole)) = self.loaded else { return };
        let Self { need, got, .. } = self;
        let keep = fields.then_some(|k: u32| need.binary_search(&k).is_ok());
        for &(fi, b) in units {
            if let Some(f) = ctx.files.get(fi as usize) {
                f.will_load(b as usize, cols, keep, whole, got);
            }
        }
    }

    fn block_unit<E: Env>(&mut self, f: &DataFile<E>, source: Option<u32>, b: usize, p: &Plan) -> Result<()> {
        let m = f.block_meta(b).ok_or(Error::Corrupt("block number"))?;
        let whole = m.min_ts >= p.start && m.max_ts < p.end;
        if p.counts_all() && p.group == GKind::Nothing {
            // Whole block in range and in one window: the index has the count.
            if whole && p.window_of(m.min_ts) == p.window_of(m.max_ts) {
                self.table.acc(p.window_of(m.min_ts), UNSET)?.add(u64::from(m.rows), None);
                self.st.rows += u64::from(m.rows);
                self.st.blocks_skipped += 1;
                return Ok(());
            }
            // Otherwise count runs of timestamps per window.
            let Self { buf, got, block, codecs, .. } = self;
            self.loaded = Some((Columns::TS, false, false));
            f.load_block(b, Columns::TS, false, |_| false, false, buf, got, block, codecs)?;
            self.st.blocks_read += 1;
            let all = self.block.timestamps();
            // Run by run: a series-ordered block is in time order only
            // within each.
            let n = all.len();
            let runs = self.block.runs();
            let mut from = 0usize;
            for end in runs.iter().map(|&e| e as usize).chain((runs.is_empty()).then_some(n)) {
                let ts = all.get(from..end).unwrap_or_default();
                from = end;
                let mut i = ts.partition_point(|&t| t < p.start);
                let hi = ts.partition_point(|&t| t < p.end);
                while i < hi {
                    let w = p.window_of(ts.get(i).copied().unwrap_or(0));
                    let next = if p.window == 0 { u64::MAX } else { w.saturating_add(p.window) };
                    let j = i + ts.get(i..hi).unwrap_or_default().partition_point(|&t| t < next);
                    self.table.acc(w, UNSET)?.add((j - i) as u64, None);
                    self.st.rows += (j - i) as u64;
                    i = j.max(i + 1);
                }
            }
            return Ok(());
        }
        // Whole block in range and in one window, no message filter: the
        // block summary has its rows per source and severity.
        if !p.message
            && whole
            && p.window_of(m.min_ts) == p.window_of(m.max_ts)
            && self.summary_unit(f, source, b, p)?
        {
            self.st.blocks_skipped += 1;
            return Ok(());
        }
        // Bodies only for a message pattern; otherwise just the columns.
        let Self { buf, got, block, codecs, .. } = self;
        self.loaded = Some((Columns::NO_BODY, false, p.message));
        f.load_block(b, Columns::NO_BODY, false, |_| false, p.message, buf, got, block, codecs)?;
        self.st.blocks_read += 1;
        let ts = self.block.timestamps();
        // A series-ordered block is not in time order: every row, each
        // checked against the range in `row`.
        let (lo, hi) = match self.block.is_series() {
            true => (0, ts.len()),
            false => (ts.partition_point(|&t| t < p.start), ts.partition_point(|&t| t < p.end)),
        };
        if !p.message {
            for i in lo..hi {
                self.row(f, p, source, i, None)?;
            }
        } else if self.block.is_templated() {
            // Match templates and read numbers from their columns, without
            // rebuilding lines.
            let Self { block, buf, codecs, pat, pairs, .. } = self;
            pairs.clear();
            block.template_matches(buf, pat, codecs, |i, v| {
                if (lo..hi).contains(&i) {
                    pairs.push((i, v));
                }
            })?;
            let pairs = core::mem::take(&mut self.pairs);
            let res = pairs.iter().try_for_each(|&(i, v)| self.row(f, p, source, i, v));
            self.pairs = pairs;
            res?;
        } else {
            self.block.decode_bodies(&self.buf, lo..hi, source, &mut self.codecs)?;
            // Search the pattern's longest literal across all the bodies at
            // once, and split only the lines it is found in.
            let mut i = lo;
            while i < hi {
                let found = {
                    let Some((body, offs)) = self.block.bodies() else {
                        return Err(Error::Corrupt("bodies"));
                    };
                    let from = offs.get(i).copied().unwrap_or(0) as usize;
                    let to = offs.get(hi).copied().unwrap_or(0) as usize;
                    match body.get(from..to).and_then(|hay| self.pat.find_literal(hay)) {
                        // The row holding byte `from + at`.
                        Some(at) => {
                            let pos = (from + at) as u64;
                            i + offs.get(i + 1..hi).unwrap_or_default().partition_point(|&o| o <= pos)
                        }
                        None => break,
                    }
                };
                i = found + 1;
                let Some(r) = self.block.row(found) else { continue };
                if source.is_some_and(|s| s != r.source) || r.severity < p.min_severity {
                    continue;
                }
                self.st.lines_parsed += 1;
                if let Some(v) = self.pat.match_line(r.body) {
                    self.row(f, p, source, found, v)?;
                }
            }
        }
        Ok(())
    }

    /// Adds block `b` when rows have to be looked at one by one: a filter,
    /// a field group or a measured field. Blocks the filter rules out from
    /// their index entry and summary are skipped; blocks it keeps whole
    /// are counted from the summary when nothing else needs their rows.
    fn rows_unit<E: Env>(
        &mut self,
        f: &DataFile<E>,
        fi: usize,
        source: Option<u32>,
        b: usize,
        ctx: &Ctx<'_, E>,
    ) -> Result<()> {
        let p = &ctx.plan;
        let m = f.block_meta(b).ok_or(Error::Corrupt("block number"))?;
        let whole = m.min_ts >= p.start && m.max_ts < p.end;
        let bound = ctx.bound(fi);
        let mut tri = Tri::All;
        if source.is_some() || ctx.filter.is_some() {
            let Self { summary, index, window, range, .. } = self;
            summary.clear();
            let has_summary = f.block_summary(b, |s, v, n| summary.push((s, v, n)))?;
            if let Some(id) = source
                && has_summary
                && !summary.iter().any(|e| e.0 == id)
            {
                self.st.blocks_skipped += 1;
                return Ok(());
            }
            if let Some(flt) = ctx.filter {
                // Entries that settled nothing for many blocks are looked at
                // only now and then: they can be bigger than the columns.
                let now_and_then = self.useless >= USELESS;
                if now_and_then {
                    *range = b..b + 1;
                }
                let has_index = flt.has_index_terms()
                    && (!now_and_then || b.is_multiple_of(USELESS_STEP))
                    && match f.read_index_in(b, range.clone(), false, window, index) {
                        Ok(has) => has,
                        // The rows may still be fine: read them.
                        Err(e) => {
                            f.damaged(b, e, false, ctx.skip)?;
                            window.reset();
                            false
                        }
                    };
                let facts = BlockFacts {
                    rows: u64::from(m.rows),
                    index: has_index.then_some(&*index),
                    summary: has_summary.then_some(summary.as_slice()),
                };
                tri = Program::prune(flt, bound, &facts);
                match tri {
                    Tri::Some if has_index => self.useless = self.useless.saturating_add(1),
                    Tri::Some => {}
                    _ => self.useless = 0,
                }
                if tri == Tri::None {
                    self.st.blocks_skipped += 1;
                    return Ok(());
                }
            }
        }
        if tri == Tri::All
            && !p.message
            && !p.measure
            && p.group != GKind::Field
            && whole
            && p.window_of(m.min_ts) == p.window_of(m.max_ts)
            && self.summary_unit(f, source, b, p)?
        {
            self.st.blocks_skipped += 1;
            return Ok(());
        }

        // Decode only what is needed: timestamps unless the block lies in
        // one window, sources and severities only when something reads them.
        let one = whole && p.window_of(m.min_ts) == p.window_of(m.max_ts);
        let mut cols = if one { Columns::NONE } else { Columns::TS };
        if source.is_some() || p.filter_meta || p.group == GKind::Source {
            cols = cols.with(COL_SOURCE);
        }
        if p.min_severity > 0 || p.filter_meta || p.group == GKind::Severity {
            cols = cols.with(COL_SEVERITY);
        }
        // The whole block only if log lines will be read; otherwise just
        // the columns used, when the file says where they are.
        // Text conditions of letters only are answered from the block's
        // word index, if it has one, without reading lines.
        let text_needed = tri != Tri::All && ctx.filter.is_some_and(|flt| flt.has_text());
        let by_words = text_needed && !p.message && self.prog.texts_from_words() && f.has_word_index(b);
        let bodies_needed = p.message || (text_needed && !by_words);
        if by_words {
            cols = cols.with(COL_WORDS);
        }
        let Self { buf, got, block, codecs, need, .. } = self;
        let keep = |k: u32| need.binary_search(&k).is_ok();
        self.loaded = Some((cols, !need.is_empty(), bodies_needed));
        f.load_block(b, cols, !need.is_empty(), keep, bodies_needed, buf, got, block, codecs)?;
        self.st.blocks_read += 1;
        let n = self.block.rows();
        let series = self.block.is_series();
        let (lo, hi) = if series {
            // Rows are grouped by source first: one source is one stretch.
            match source.map(u64::from) {
                Some(id) => {
                    let src = self.block.sources();
                    (src.partition_point(|&s| s < id), src.partition_point(|&s| s <= id))
                }
                None => (0, n),
            }
        } else if one {
            (0, n)
        } else {
            let ts = self.block.timestamps();
            (ts.partition_point(|&t| t < p.start), ts.partition_point(|&t| t < p.end))
        };
        range_bits(&mut self.sel, n, lo, hi);
        self.spans.clear();
        if series && !one {
            // Rows grouped by series: keep those in the time range, and go
            // run by run below.
            let ts = self.block.timestamps();
            let edge = if whole { 0 } else { hi.div_ceil(64) };
            for (w, word) in self.sel.iter_mut().enumerate().take(edge).skip(lo / 64) {
                let mut bits = *word;
                while bits != 0 {
                    let j = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    if ts.get(w * 64 + j).is_none_or(|&t| t < p.start || t >= p.end) {
                        *word &= !(1 << j);
                    }
                }
            }
            let mut from = 0usize;
            for &end in self.block.runs() {
                let (a, z) = (from.max(lo), (end as usize).min(hi));
                if a < z {
                    self.spans.push((a, z));
                }
                from = end as usize;
            }
        } else {
            self.spans.push((lo, hi));
        }
        if source.is_some() || p.min_severity > 0 {
            let (src, sev) = (self.block.sources(), self.block.severities());
            let want = source.map(u64::from);
            let min = u64::from(p.min_severity);
            for (w, word) in self.sel.iter_mut().enumerate() {
                let mut bits = *word;
                while bits != 0 {
                    let j = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let i = w * 64 + j;
                    let keep =
                        want.is_none_or(|s| src.get(i) == Some(&s)) && sev.get(i).is_some_and(|&v| v >= min);
                    if !keep {
                        *word &= !(1 << j);
                    }
                }
            }
        }
        let (mut bodies, mut texts) = (false, false);
        if let Some(flt) = ctx.filter
            && tri != Tri::All
        {
            if flt.has_text() {
                // Everything but text first, to read only bodies that matter.
                if flt.has_fields() || p.filter_meta {
                    let rows = BlockRows {
                        n,
                        sources: self.block.sources(),
                        severities: self.block.severities(),
                        fields: self.block.fields(),
                        bodies: None,
                        texts: false,
                    };
                    self.prog.eval_block(flt, bound, &rows, &self.sel, false, &mut self.tmp)?;
                    core::mem::swap(&mut self.sel, &mut self.tmp);
                    if self.sel.iter().all(|&w| w == 0) {
                        return Ok(());
                    }
                }
                if by_words {
                    let Self { prog, buf, got, codecs, .. } = self;
                    let (id, col) = got
                        .iter()
                        .find(|(r, _)| is_word_index(r.col))
                        .and_then(|&(r, at)| Some((r.col, buf.get(at..at + r.len as usize)?)))
                        .ok_or(Error::Corrupt("word index column"))?;
                    prog.texts_indexed(id, col, n, codecs)?;
                    texts = true;
                } else if self.prog.texts_templated(
                    &mut self.block,
                    &self.buf,
                    &self.sel,
                    &mut self.codecs,
                )? {
                    texts = true;
                } else {
                    let sel = &self.sel;
                    self.block.decode_bodies_where(&self.buf, |i| bit(sel, i), &mut self.codecs)?;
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
            self.prog.eval_block(flt, bound, &rows, &self.sel, true, &mut self.tmp)?;
            core::mem::swap(&mut self.sel, &mut self.tmp);
        }
        if self.sel.iter().all(|&w| w == 0) {
            return Ok(());
        }

        // Rows matching the message pattern, with their numbers.
        self.pairs.clear();
        if p.message {
            if self.block.is_templated() {
                let Self { block, buf, codecs, pat, pairs, sel, .. } = self;
                block.template_matches(buf, pat, codecs, |i, v| {
                    if bit(sel, i) {
                        pairs.push((i, v));
                    }
                })?;
            } else {
                if !bodies {
                    let sel = &self.sel;
                    self.block.decode_bodies_where(&self.buf, |i| bit(sel, i), &mut self.codecs)?;
                }
                let Self { block, pat, pairs, sel, st, .. } = self;
                for (w, &word) in sel.iter().enumerate() {
                    let mut bits = word;
                    while bits != 0 {
                        let i = w * 64 + bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        st.lines_parsed += 1;
                        if let Some(v) = block.body(i).and_then(|line| pat.match_line(line)) {
                            pairs.push((i, v));
                        }
                    }
                }
            }
        }

        let [gk, mk] = ctx.fkeys.get(fi).copied().unwrap_or([UNBOUND; 2]);
        let Self { block, table, keys, remap, sel, pairs, st, local, spans, span_pos, .. } = self;
        let fields = block.fields();
        let mut cols = Cols::default();
        if p.group == GKind::Field && gk != UNBOUND {
            for (slot, kind) in cols.group.iter_mut().zip([KIND_INT, KIND_FLOAT, KIND_BOOL, KIND_STR]) {
                *slot = fields.column(gk, kind);
            }
            if let Some(d) = cols.group[3].and_then(|c| c.dict.as_ref()) {
                keys.dict.clear();
                keys.dict.resize(d.len(), UNSET);
            }
        }
        if p.measure && mk != UNBOUND {
            cols.measure = [fields.column(mk, KIND_INT), fields.column(mk, KIND_BOOL)];
        }
        // A measured integer column every row has is read directly.
        let full = match cols.measure {
            [Some(c), None] if c.present == n => Some(c.nums.as_slice()),
            _ => None,
        };
        let measure = |r: usize| match full {
            Some(nums) => nums.get(r).map(|&v| v as i64),
            None if p.measure => cols.measure(r),
            None => None,
        };
        let ts = block.timestamps();
        let const_window = one.then(|| p.window_of(m.min_ts));

        // Rows matching a message pattern are few: add them one by one.
        if p.message {
            for &(i, v) in pairs.iter() {
                let key = match p.group {
                    GKind::Nothing => UNSET,
                    GKind::Severity => u32::from(block.severity(i)),
                    GKind::Source => source_group(table, remap, f, block.source(i))?,
                    GKind::Field => field_group(table, keys, &cols, i)?,
                };
                let v = if p.measure { measure(i) } else { pattern_num(v) };
                let w = match const_window {
                    Some(w) => w,
                    None => p.window_of(ts.get(i).copied().ok_or(Error::Corrupt("block row"))?),
                };
                table.acc(w, key)?.add(1, v);
                st.rows += 1;
            }
            return Ok(());
        }

        // Field groups: the group slot of every row, a column at a time
        // (later kinds first, so the first kind a row has wins).
        // One string dictionary column every row has, every row selected:
        // slots straight from its ids, no per-row slot array.
        let direct = match cols.group {
            [None, None, None, Some(c)]
                if p.group == GKind::Field
                    && c.dict.is_some()
                    && c.present == n
                    && c.nums.len() == n
                    && count_bits(sel, lo, hi) == (hi - lo) as u64 =>
            {
                keys.dict_slots(table, c)?;
                Some(c.nums.as_slice())
            }
            _ => None,
        };
        if p.group == GKind::Field && direct.is_none() {
            keys.rows.clear();
            keys.rows.resize(n, Local::slot(MISSING) as u32);
            // Few rows selected: work out the slots of those rows only.
            let sparse = (count_bits(sel, lo, hi) * 4 < (hi - lo) as u64).then_some(sel.as_slice());
            for c in cols.group.iter().rev().flatten() {
                keys.fill(table, c, sparse)?;
            }
        }

        // Rows window by window, into the per-block array, then into the
        // table once per group and window. A series-ordered block is in
        // time order only within each span, so each window takes its rows
        // from every span before it is flushed.
        // Spans with no selected row (other series) take no part.
        spans.retain(|&(a, z)| count_bits(sel, a, z) > 0);
        span_pos.clear();
        span_pos.extend(spans.iter().map(|s| s.0));
        loop {
            let w = match const_window {
                Some(w) => w,
                None => {
                    let mut first = None;
                    for (&(_, hi), &i) in spans.iter().zip(span_pos.iter()) {
                        if i < hi {
                            let w = p.window_of(ts.get(i).copied().ok_or(Error::Corrupt("block row"))?);
                            first = Some(first.map_or(w, |f: u64| f.min(w)));
                        }
                    }
                    match first {
                        Some(w) => w,
                        None => break,
                    }
                }
            };
            let next =
                if p.window == 0 || const_window.is_some() { u64::MAX } else { w.saturating_add(p.window) };
            let (mut count, mut ms) = (0u64, Measured::NONE);
            for (&(_, hi), pos) in spans.iter().zip(span_pos.iter_mut()) {
                let i = *pos;
                if i >= hi {
                    continue;
                }
                let j = i + ts.get(i..hi).map_or(hi - i, |t| until(t, next));
                *pos = j;
                if j == i {
                    continue;
                }
                if p.group == GKind::Nothing {
                    let c = count_bits(sel, i, j);
                    count += c;
                    if p.measure && c > 0 {
                        for wi in i / 64..j.div_ceil(64) {
                            let mut bits = word_in(sel, wi, i, j);
                            while bits != 0 {
                                let r = wi * 64 + bits.trailing_zeros() as usize;
                                bits &= bits - 1;
                                if let Some(v) = measure(r) {
                                    ms.add(v);
                                }
                            }
                        }
                    }
                } else if let Some(ids) = direct {
                    let ids = ids.get(i..j).unwrap_or_default();
                    match (full, p.measure) {
                        (Some(nums), _) => {
                            local.add_all_mapped(ids, &keys.slots, nums.get(i..j).unwrap_or_default())
                        }
                        (None, false) => local.count_mapped(ids, &keys.slots),
                        (None, true) => {
                            for (r, &id) in (i..j).zip(ids) {
                                local.add(
                                    keys.slots.get(id as usize).copied().unwrap_or(1) as usize,
                                    measure(r),
                                );
                            }
                        }
                    }
                } else if p.group == GKind::Field && count_bits(sel, i, j) == (j - i) as u64 {
                    // Every row of the run selected: a plain pass over slots.
                    let slots = keys.rows.get(i..j).unwrap_or_default();
                    match (full, p.measure) {
                        (Some(nums), _) => local.add_all(slots, nums.get(i..j).unwrap_or_default()),
                        (None, false) => {
                            for &slot in slots {
                                local.add(slot as usize, None);
                            }
                        }
                        (None, true) => {
                            for (r, &slot) in (i..j).zip(slots) {
                                local.add(slot as usize, measure(r));
                            }
                        }
                    }
                } else {
                    for wi in i / 64..j.div_ceil(64) {
                        let mut bits = word_in(sel, wi, i, j);
                        while bits != 0 {
                            let r = wi * 64 + bits.trailing_zeros() as usize;
                            bits &= bits - 1;
                            let slot = match p.group {
                                GKind::Field => keys.rows.get(r).copied().unwrap_or(1) as usize,
                                GKind::Severity => Local::slot(u32::from(block.severity(r))),
                                _ => Local::slot(source_group(table, remap, f, block.source(r))?),
                            };
                            if p.measure {
                                local.add(slot, measure(r));
                            } else {
                                local.add(slot, None);
                            }
                        }
                    }
                }
            }
            if p.group == GKind::Nothing {
                if count > 0 {
                    table.acc(w, UNSET)?.add_many(count, &ms);
                    st.rows += count;
                }
            } else {
                st.rows += local.flush(table, w)?;
            }
            if const_window.is_some() || next == u64::MAX {
                break;
            }
        }
        Ok(())
    }

    /// Adds block `b` from its summary. Returns `false` if it has none.
    fn summary_unit<E: Env>(
        &mut self,
        f: &DataFile<E>,
        source: Option<u32>,
        b: usize,
        p: &Plan,
    ) -> Result<bool> {
        let window = p.window_of(f.block_meta(b).map_or(0, |m| m.min_ts));
        let mut res = Ok(());
        let Self { table, remap, st, .. } = self;
        let found = f.block_summary(b, |src, sev, n| {
            if res.is_err() || source.is_some_and(|s| s != src) || sev < p.min_severity || n == 0 {
                return;
            }
            let key = match p.group {
                GKind::Severity => Ok(u32::from(sev)),
                GKind::Source => source_group(table, remap, f, src),
                _ => Ok(UNSET),
            };
            res = key.and_then(|k| table.acc(window, k).map(|a| a.add(n, None)));
            if res.is_ok() {
                st.rows += n;
            }
        })?;
        res?;
        Ok(found)
    }

    /// Adds row `i` of the decoded block, if it passes the filters.
    #[inline]
    fn row<E: Env>(
        &mut self,
        f: &DataFile<E>,
        p: &Plan,
        source: Option<u32>,
        i: usize,
        v: Option<u64>,
    ) -> Result<()> {
        let src = self.block.source(i);
        let sev = self.block.severity(i);
        if source.is_some_and(|s| s != src) || sev < p.min_severity {
            return Ok(());
        }
        let ts = self.block.timestamps().get(i).copied().ok_or(Error::Corrupt("block row"))?;
        if ts < p.start || ts >= p.end {
            return Ok(());
        }
        let key = match p.group {
            GKind::Severity => u32::from(sev),
            GKind::Source => source_group(&mut self.table, &mut self.remap, f, src)?,
            _ => UNSET,
        };
        self.table.acc(p.window_of(ts), key)?.add(1, pattern_num(v));
        self.st.rows += 1;
        Ok(())
    }

    /// Adds `other`'s buckets to this table.
    fn merge(&mut self, other: &Worker) -> Result<()> {
        for a in &other.table.accs {
            let key = match other.table.name(a.key) {
                Some(name) => self.table.source_key(name)?,
                None => a.key,
            };
            self.table.acc(a.window, key)?.merge(a);
        }
        let (s, o) = (&mut self.st, &other.st);
        s.rows += o.rows;
        s.blocks_skipped += o.blocks_skipped;
        s.damaged_blocks += o.damaged_blocks;
        s.blocks_read += o.blocks_read;
        s.lines_parsed += o.lines_parsed;
        Ok(())
    }
}

/// Order of two group ids of `t`.
fn key_cmp(t: &Table, group: GKind, x: u32, y: u32) -> Ordering {
    match (t.name(x), t.name(y)) {
        (Some(nx), Some(ny)) if group == GKind::Field => match (decode_value(nx), decode_value(ny)) {
            (Some(a), Some(b)) => value_cmp(a, b),
            _ => nx.cmp(ny),
        },
        (Some(nx), Some(ny)) => nx.cmp(ny),
        // Rows without the field come after every value.
        (Some(_), None) if y == MISSING => Ordering::Less,
        (None, Some(_)) if x == MISSING => Ordering::Greater,
        _ => x.cmp(&y),
    }
}

impl<E: Env> Talus<E> {
    /// Creates an aggregator for [`Talus::aggregate`].
    pub fn aggregator(&self) -> Aggregator<E> {
        Aggregator::new()
    }

    /// Runs `agg` over every row written before the call; read the result
    /// with [`Aggregator::buckets`]. Blocks are read in parallel on the
    /// looma pool (see `looma::with_max_threads` to cap the threads).
    ///
    /// ```no_run
    /// # use talus::{Aggregate, Query, Talus, field, text};
    /// # let db = Talus::open("/tmp/x")?;
    /// let minute = 60_000_000_000;
    /// let mut a = db.aggregator();
    /// // Errors per minute and source over the last hour.
    /// # let (start, end) = (0, 1);
    /// db.aggregate(&Aggregate::count(Query::range(start, end)).min_severity(5).window(minute).by_source(), &mut a)?;
    /// for b in a.buckets() {
    ///     println!("{} {:?} {}", b.window, b.key, b.count);
    /// }
    /// // Average request time in ms, per minute.
    /// let q = Aggregate::count(Query::range(start, end)).window(minute).message("GET /api {*} took {}ms");
    /// db.aggregate(&q, &mut a)?;
    /// // The 10 hosts with the most timeouts, with their mean latency.
    /// let f = field("status").ge(500) & text("timeout");
    /// let q = Aggregate::count(Query::all().filter(&f)).by_field("host").measure("latency_ms").top(10);
    /// db.aggregate(&q, &mut a)?;
    /// # Ok::<(), talus::Error>(())
    /// ```
    pub fn aggregate(&self, agg: &Aggregate<'_>, a: &mut Aggregator<E>) -> Result<AggStats> {
        a.run(&*self.inner, agg)
    }
}

impl<E: Env> Aggregator<E> {
    /// Aggregates the rows of `src`: see [`Talus::aggregate`].
    pub(crate) fn run(&mut self, src: &impl Source<E>, agg: &Aggregate<'_>) -> Result<AggStats> {
        let res = self.aggregate_rows(src, agg);
        // An idle aggregator keeps neither deleted files on disk nor memory
        // that writers could reuse.
        self.files.clear();
        self.chunks.clear();
        self.copies.reset();
        res
    }

    fn aggregate_rows(&mut self, src: &impl Source<E>, agg: &Aggregate<'_>) -> Result<AggStats> {
        let a = self;
        a.main.reset();
        a.order.clear();
        a.files.clear();
        a.file_src.clear();
        a.fkeys.clear();
        a.units.clear();
        a.group = agg.group.into();
        let q = agg.query;
        if q.start >= q.end {
            return Ok(AggStats::default());
        }
        if let Some(pattern) = agg.message {
            // Checked here, before anything is read.
            a.main.pat.compile(pattern).map_err(Error::InvalidQuery)?;
            if agg.measure.is_some() && a.main.pat.measures() {
                return Err(Error::InvalidQuery("measure a field or a number of the message, not both"));
            }
        }
        let plan = Plan {
            start: q.start,
            end: q.end,
            window: agg.window,
            group: a.group,
            min_severity: agg.min_severity,
            message: agg.message.is_some(),
            measure: agg.measure.is_some(),
            by_source: q.source.is_some(),
            filter: q.filter.is_some(),
            filter_meta: q.filter.is_some_and(Filter::has_meta),
        };

        src.capture(q.start, q.end, &mut a.files, &mut a.chunks, &mut a.copies);

        let group_name = match agg.group {
            GroupBy::Field(k) => Some(k.as_bytes()),
            _ => None,
        };
        if let Some(flt) = q.filter {
            a.checks.run(&a.files, flt);
        }
        for (fi, f) in a.files.iter().enumerate() {
            let find = |name: Option<&[u8]>| name.and_then(|n| f.fields.find(n)).unwrap_or(UNBOUND);
            a.fkeys.push([find(group_name), find(agg.measure.map(str::as_bytes))]);
            let may_match = q.filter.is_none() || a.checks.may_match(fi);
            // A filter that requires one source narrows like a query source.
            let named = q.source.or_else(|| q.filter.and_then(Filter::required_source));
            let source = match named {
                Some(name) => match f.source_id(name) {
                    Some(id) => Some(id),
                    None => {
                        a.file_src.push(None);
                        continue;
                    }
                },
                None => None,
            };
            a.file_src.push(source);
            if !may_match {
                continue;
            }
            let fi = u32::try_from(fi).map_err(|_| Error::TooLarge("files in one aggregation"))?;
            for b in f.blocks_in_range(q.start, q.end) {
                if f.lanes() > 1 && !f.block_overlaps(b, q.start, q.end) {
                    continue;
                }
                let b = u32::try_from(b).map_err(|_| Error::Corrupt("block number"))?;
                a.units.push((fi, b));
            }
        }

        // A few thousand rows in memory are not worth another thread.
        let tasks = a.units.len().div_ceil(CHUNK).max(a.chunks.len().div_ceil(MEM_CHUNKS));
        let threads = looma::current_num_threads().clamp(1, tasks.max(1));
        if a.workers.len() < threads {
            a.workers.resize_with(threads, Worker::default);
        }
        let workers = a.workers.get_mut(..threads).ok_or(Error::Corrupt("workers"))?;
        for (id, w) in workers.iter_mut().enumerate() {
            w.reset();
            w.id = id;
            if let Some(pattern) = agg.message {
                w.pat.compile(pattern).map_err(Error::InvalidQuery)?;
            }
            if let Some(flt) = q.filter {
                w.prog.prepare(flt)?;
            }
        }
        let ctx = Ctx {
            files: &a.files,
            file_src: &a.file_src,
            units: &a.units,
            plan,
            threads,
            next: AtomicUsize::new(0),
            filter: q.filter,
            checks: &a.checks,
            fkeys: &a.fkeys,
            skip: src.skip_damaged(),
        };
        let chunks = a.chunks.as_slice();
        let run = |w: &mut Worker| {
            w.err = w.memory(chunks, threads, &plan, agg).and_then(|()| w.run(&ctx)).err();
        };
        match workers {
            [w] => run(w),
            _ => looma::for_each_mut(workers, run),
        }
        for w in workers.iter() {
            if let Some(e) = w.err {
                return Err(e);
            }
            a.main.merge(w)?;
        }

        let t = &a.main.table;
        let group = a.group;
        a.order.extend(0..t.accs.len());
        let top = agg.top;
        a.order.sort_unstable_by(|&x, &y| {
            let (Some(ax), Some(ay)) = (t.accs.get(x), t.accs.get(y)) else { return x.cmp(&y) };
            ax.window
                .cmp(&ay.window)
                .then_with(|| if top > 0 { ay.count.cmp(&ax.count) } else { Ordering::Equal })
                .then_with(|| key_cmp(t, group, ax.key, ay.key))
        });
        if top > 0 {
            // Keep the first `top` buckets of each window.
            let (mut window, mut kept) = (None, 0usize);
            a.order.retain(|&i| {
                let w = t.accs.get(i).map(|acc| acc.window);
                if w != window {
                    (window, kept) = (w, 0);
                }
                kept += 1;
                kept <= top
            });
        }
        Ok(a.main.st)
    }
}
