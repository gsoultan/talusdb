//! Dictionary encoding for low-cardinality byte strings (hosts, methods,
//! environments). Used by field columns.
//!
//! Layout: `[entry count varint][entries: byte column][ids: integer column]`.

use crate::bytescol::{self, Codec, Codecs};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::intcol;
use crate::varint;

const EMPTY: u32 = u32::MAX;

#[inline]
fn hash(s: &[u8]) -> u64 {
    const K: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut h = (s.len() as u64).wrapping_mul(K);
    let (chunks, rest) = s.as_chunks::<8>();
    for c in chunks {
        h = (h ^ u64::from_le_bytes(*c)).wrapping_mul(K).rotate_left(29);
    }
    for &b in rest {
        h = (h ^ u64::from(b)).wrapping_mul(K);
    }
    h ^ (h >> 32)
}

/// Builds a dictionary column. Reuse it across blocks: `clear` keeps every
/// buffer's capacity.
#[derive(Debug, Default)]
pub struct DictBuilder {
    table: Vec<u32>,
    entry_off: Vec<u64>,
    entry_lens: Vec<u64>,
    bytes: Vec<u8>,
    ids: Vec<u64>,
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
        let mut slot = (hash(value) as usize) & mask;
        let id = loop {
            match self.table.get(slot).copied() {
                Some(EMPTY) | None => {
                    let id =
                        u32::try_from(self.entry_lens.len()).map_err(|_| Error::TooLarge("dictionary"))?;
                    self.entry_off.push(self.bytes.len() as u64);
                    self.entry_lens.push(value.len() as u64);
                    self.bytes.extend_from_slice(value);
                    if let Some(s) = self.table.get_mut(slot) {
                        *s = id;
                    }
                    break id;
                }
                Some(id) if self.entry(id) == value => break id,
                Some(_) => slot = (slot + 1) & mask,
            }
        };
        self.ids.push(u64::from(id));
        Ok(id)
    }

    /// Appends the encoded column.
    pub fn encode(&self, codec: Codec, codecs: &mut Codecs, out: &mut Vec<u8>) -> Result<()> {
        varint::put_u64(out, self.entry_lens.len() as u64);
        bytescol::encode(&self.entry_lens, &self.bytes, codec, codecs, out)?;
        intcol::encode(&self.ids, out);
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

    /// Decodes `count` rows.
    pub fn decode(&mut self, cur: &mut Cursor<'_>, count: usize, codecs: &mut Codecs) -> Result<()> {
        let entries = cur.varint_len(count.max(1))?;
        bytescol::decode(cur, entries, codecs, &mut self.lens, &mut self.bytes)?;
        intcol::decode(cur, count, &mut self.ids)?;
        if self.ids.iter().any(|&id| id >= entries as u64) {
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
