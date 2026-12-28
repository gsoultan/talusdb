//! Dictionary encoding for low-cardinality byte strings (hosts, methods,
//! environments). Used by field columns.
//!
//! Layout: `[entry count varint][entries: byte column][ids: integer column]`.
//!
//! Writers since the column map (DESIGN.md 8.5.1) store entries in byte
//! order, so blocks with the same set of values carry the same entries and
//! readers can reuse what they worked out for the previous block (group
//! ids, filter results). Readers do not rely on the order.

use crate::bytescol::{self, Codec, Codecs};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::intcol;
use crate::varint;

const EMPTY: u32 = u32::MAX;

#[inline]
fn hash(s: &[u8]) -> u64 {
    crate::fuse::hash_bytes(s)
}

/// Builds a dictionary column. Reuse it across blocks: `clear` keeps every
/// buffer's capacity.
#[derive(Debug, Default)]
pub struct DictBuilder {
    table: Vec<u32>,
    /// High half of each entry's hash: a probe compares bytes only when
    /// these agree.
    entry_tags: Vec<u32>,
    entry_off: Vec<u64>,
    entry_lens: Vec<u64>,
    bytes: Vec<u8>,
    ids: Vec<u64>,
    order: Vec<u32>,
    rank: Vec<u64>,
    sorted_lens: Vec<u64>,
    sorted_bytes: Vec<u8>,
    sorted_ids: Vec<u64>,
}

impl DictBuilder {
    /// Creates an empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct values so far.
    pub fn distinct(&self) -> usize {
        self.entry_lens.len()
    }

    /// Number of rows added.
    pub fn rows(&self) -> usize {
        self.ids.len()
    }

    /// Empties the builder, keeping its memory.
    pub fn clear(&mut self) {
        self.table.fill(EMPTY);
        self.entry_tags.clear();
        self.entry_off.clear();
        self.entry_lens.clear();
        self.bytes.clear();
        self.ids.clear();
    }

    fn entry(&self, id: u32) -> &[u8] {
        let i = id as usize;
        let off = self.entry_off.get(i).copied().unwrap_or(0) as usize;
        let len = self.entry_lens.get(i).copied().unwrap_or(0) as usize;
        self.bytes.get(off..off + len).unwrap_or(&[])
    }

    fn grow(&mut self) {
        let size = (self.table.len() * 2).max(64);
        self.table.clear();
        self.table.resize(size, EMPTY);
        for id in 0..self.entry_lens.len() as u32 {
            let h = hash(self.entry(id));
            let mask = size - 1;
            let mut slot = (h as usize) & mask;
            while self.table.get(slot).is_some_and(|&s| s != EMPTY) {
                slot = (slot + 1) & mask;
            }
            if let Some(s) = self.table.get_mut(slot) {
                *s = id;
            }
        }
    }

    /// Adds one row and returns its dictionary id.
    pub fn push(&mut self, value: &[u8]) -> Result<u32> {
        if (self.entry_lens.len() + 1) * 2 > self.table.len() {
            self.grow();
        }
        let mask = self.table.len() - 1;
        let h = hash(value);
        let tag = (h >> 32) as u32;
        let mut slot = (h as usize) & mask;
        let id = loop {
            match self.table.get(slot).copied() {
                Some(EMPTY) | None => {
                    let id =
                        u32::try_from(self.entry_lens.len()).map_err(|_| Error::TooLarge("dictionary"))?;
                    self.entry_tags.push(tag);
                    self.entry_off.push(self.bytes.len() as u64);
                    self.entry_lens.push(value.len() as u64);
                    self.bytes.extend_from_slice(value);
                    if let Some(s) = self.table.get_mut(slot) {
                        *s = id;
                    }
                    break id;
                }
                Some(id)
                    if self.entry_tags.get(id as usize) == Some(&tag)
                        && crate::fuse::bytes_eq(self.entry(id), value) =>
                {
                    break id;
                }
                Some(_) => slot = (slot + 1) & mask,
            }
        };
        self.ids.push(u64::from(id));
        Ok(id)
    }

    /// Appends the encoded column, entries in byte order.
    pub fn encode(&mut self, codec: Codec, codecs: &mut Codecs, out: &mut Vec<u8>) -> Result<()> {
        let n = self.entry_lens.len();
        let Self { entry_off, entry_lens, bytes, order, rank, sorted_lens, sorted_bytes, .. } = self;
        let entry = |i: u32| {
            let off = entry_off.get(i as usize).copied().unwrap_or(0) as usize;
            let len = entry_lens.get(i as usize).copied().unwrap_or(0) as usize;
            bytes.get(off..off + len).unwrap_or(&[])
        };
        order.clear();
        order.extend(0..n as u32);
        order.sort_unstable_by(|&a, &b| entry(a).cmp(entry(b)));
        rank.clear();
        rank.resize(n, 0);
        sorted_lens.clear();
        sorted_bytes.clear();
        for (new, &old) in order.iter().enumerate() {
            if let Some(r) = rank.get_mut(old as usize) {
                *r = new as u64;
            }
            let e = entry(old);
            sorted_lens.push(e.len() as u64);
            sorted_bytes.extend_from_slice(e);
        }
        self.sorted_ids.clear();
        let rank = &self.rank;
        self.sorted_ids.extend(self.ids.iter().map(|&id| rank.get(id as usize).copied().unwrap_or(0)));
        varint::put_u64(out, n as u64);
        bytescol::encode(&self.sorted_lens, &self.sorted_bytes, codec, codecs, out)?;
        intcol::encode(&self.sorted_ids, out);
        Ok(())
    }
}

/// A decoded dictionary column, reusable across blocks.
#[derive(Debug, Default)]
pub struct DictColumn {
    lens: Vec<u64>,
    offs: Vec<u64>,
    bytes: Vec<u8>,
    ids: Vec<u64>,
}

impl DictColumn {
    /// Creates an empty column.
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes `count` rows, their ids into `ids` instead of the column
    /// (whose own [`DictColumn::ids`] are then empty).
    pub fn decode_ids_into(
        &mut self,
        cur: &mut Cursor<'_>,
        count: usize,
        codecs: &mut Codecs,
        ids: &mut Vec<u64>,
    ) -> Result<()> {
        let mut own = core::mem::take(&mut self.ids);
        own.clear();
        let r = self.decode_to(cur, count, codecs, ids);
        self.ids = own;
        r
    }

    /// Decodes `count` rows.
    pub fn decode(&mut self, cur: &mut Cursor<'_>, count: usize, codecs: &mut Codecs) -> Result<()> {
        let mut ids = core::mem::take(&mut self.ids);
        let r = self.decode_to(cur, count, codecs, &mut ids);
        self.ids = ids;
        r
    }

    fn decode_to(
        &mut self,
        cur: &mut Cursor<'_>,
        count: usize,
        codecs: &mut Codecs,
        ids: &mut Vec<u64>,
    ) -> Result<()> {
        let entries = cur.varint_len(count.max(1))?;
        bytescol::decode(cur, entries, codecs, &mut self.lens, &mut self.bytes)?;
        intcol::decode(cur, count, ids)?;
        if ids.iter().any(|&id| id >= entries as u64) {
            return Err(Error::Corrupt("dictionary id out of range"));
        }
        self.offs.clear();
        let mut off = 0u64;
        for &l in &self.lens {
            self.offs.push(off);
            off += l;
        }
        Ok(())
    }

    /// Distinct values in this column, in id order.
    pub fn entries(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.lens.len()).map(|i| self.entry(i))
    }

    fn entry(&self, i: usize) -> &[u8] {
        let off = self.offs.get(i).copied().unwrap_or(0) as usize;
        let len = self.lens.get(i).copied().unwrap_or(0) as usize;
        self.bytes.get(off..off + len).unwrap_or(&[])
    }

    /// The entries as stored: their lengths and their bytes back to back.
    /// Two columns with equal entries have equal ids for equal values.
    pub fn raw_entries(&self) -> (&[u64], &[u8]) {
        (&self.lens, &self.bytes)
    }

    /// Value of dictionary entry `id`.
    pub fn entry_bytes(&self, id: usize) -> Option<&[u8]> {
        let off = *self.offs.get(id)? as usize;
        let len = *self.lens.get(id)? as usize;
        self.bytes.get(off..off + len)
    }

    /// Number of distinct entries.
    pub fn len(&self) -> usize {
        self.lens.len()
    }

    /// True if the dictionary is empty.
    pub fn is_empty(&self) -> bool {
        self.lens.is_empty()
    }

    /// Dictionary id of each row.
    pub fn ids(&self) -> &[u64] {
        &self.ids
    }

    /// Value of row `row`.
    pub fn get(&self, row: usize) -> Option<&[u8]> {
        let id = *self.ids.get(row)? as usize;
        Some(self.entry(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Names that differ only in their last bytes must spread over the
    /// table, which takes the low bits of the hash. The old hash put 200
    /// host names in 2 of 512 slots, so every push compared ~50 entries.
    #[test]
    fn similar_names_spread_over_slots() {
        let slots: std::collections::HashSet<u64> =
            (0..200).map(|i| hash(format!("host-{i:03}").as_bytes()) & 511).collect();
        assert!(slots.len() >= 150, "200 names in {} of 512 slots", slots.len());
    }

    proptest! {
        #[test]
        fn round_trip(rows in proptest::collection::vec(proptest::sample::select(vec!["api-1", "api-2", "db", "", "worker-17"]), 0..500)) {
            let mut b = DictBuilder::new();
            for r in &rows { b.push(r.as_bytes()).unwrap(); }
            prop_assert!(b.distinct() <= 5);
            let mut codecs = Codecs::new();
            let mut out = Vec::new();
            b.encode(Codec::Lz4, &mut codecs, &mut out).unwrap();
            let mut col = DictColumn::new();
            let mut c = Cursor::new(&out);
            col.decode(&mut c, rows.len(), &mut codecs).unwrap();
            prop_assert!(c.is_empty());
            for (i, r) in rows.iter().enumerate() {
                prop_assert_eq!(col.get(i).unwrap(), r.as_bytes());
            }
        }
    }

    #[test]
    fn many_distinct_values() {
        let mut b = DictBuilder::new();
        for i in 0..10_000u32 {
            assert_eq!(b.push(format!("host-{i}").as_bytes()).unwrap(), i);
        }
        for i in 0..10_000u32 {
            assert_eq!(b.push(format!("host-{i}").as_bytes()).unwrap(), i);
        }
        b.clear();
        assert_eq!(b.push(b"x").unwrap(), 0);
    }
}
