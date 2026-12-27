//! Word indexes of log lines: per block, every word of its lines and the
//! rows each word is in (DESIGN.md 8.2.1). A search for a substring made
//! of letters only reads this column instead of decompressing the lines.
//!
//! A **word** is a maximal run of ASCII letters and non-ASCII bytes (so a
//! UTF-8 letter counts), of at least [`MIN_WORD`] bytes. A needle made of
//! those bytes alone, at least [`MIN_WORD`] long, can only occur inside one
//! word: it cannot cross a digit, space or punctuation mark, and a word
//! holding it is at least as long. So the rows containing the needle are
//! exactly the rows of the words that contain it, and the index answers
//! such searches exactly, without reading a line.
//!
//! Words of the same messages are in the same rows, so the rows of each
//! frequent word are not stored one by one. Instead the rows are split into
//! at most 256 **classes**, such that a frequent word is in all rows of a
//! class or in none, and each row's class is stored once for all words.
//!
//! ```text
//! column (block column 8):
//!   n varint | lens intcol (n) | words byte column (n, no lengths)
//!   form intcol (n): 0 classes, 1 bitmap, k + 1 a list of k rows
//!   classes varint (m, 0 if no word uses them) | byte column without
//!     lengths: class of each row u8 | per word with form 0: bitmap of
//!     classes ((m + 7) / 8 bytes)
//!   gaps intcol: per list, the first row, then the rows skipped up to each
//!     next one
//!   per word with form 1: bitmap of rows ((rows + 7) / 8 bytes)
//!
//! column as written before (block column 7):
//!   n varint | lens intcol (n) | words byte column (n, no lengths) | posting*
//! posting: 0 u8 | bitmap of rows ((rows + 7) / 8 bytes)
//!          1 u8 | count varint | intcol of gaps between rows (first: the row)
//! ```
//!
//! Words are in byte order. Older readers skip block columns they do not
//! know, and search the lines instead.

use crate::block::{COL_WORD_CLASSES, COL_WORDS};
use crate::bytescol::{self, Codec, Codecs};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::intcol;
use crate::runs::for_each_run;
use crate::varint;

/// Words shorter than this are not indexed, and needles shorter than this
/// are not answered from the index.
pub const MIN_WORD: usize = 3;

const POST_BITMAP: u8 = 0;
const POST_LIST: u8 = 1;

const FORM_CLASSES: u64 = 0;
const FORM_BITMAP: u64 = 1;
/// A list of `k` rows has form `k + FORM_LIST`.
const FORM_LIST: u64 = 1;

/// Most words per byte of the column: a reader refuses more, so that a
/// damaged count cannot make it allocate without bound, and blocks that pack
/// better than this (none known) get no index.
const WORDS_PER_BYTE: usize = 64;

/// Most classes of rows.
const MAX_CLASSES: usize = 256;
/// Words whose rows take fewer bytes than this are not worth classes.
const MIN_CLASS_BYTES: usize = 64;
const EMPTY: u32 = u32::MAX;

/// Whether `b` is part of a word.
#[inline]
pub fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b >= 0x80
}

/// Whether the rows containing `needle` can be found from a word index:
/// letters (and non-ASCII bytes) only, at least [`MIN_WORD`] bytes.
pub fn answers(needle: &[u8]) -> bool {
    needle.len() >= MIN_WORD && needle.iter().all(|&b| is_word_byte(b))
}

/// Calls `f` for each word of `line`.
#[inline]
fn for_each_word(line: &[u8], mut f: impl FnMut(&[u8])) {
    for_each_run(line, is_word_byte, |s, e| {
        if e - s >= MIN_WORD {
            f(line.get(s..e).unwrap_or_default());
        }
    });
}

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

/// Builds the word index of one block at a time. Reuse it: `finish`
/// clears it and keeps its memory.
#[derive(Debug, Default)]
pub struct WordIndexBuilder {
    table: Vec<u32>,
    /// Per word: offset and length in `bytes`.
    words: Vec<(u32, u32)>,
    bytes: Vec<u8>,
    /// Per word: its rows, in order, each once.
    rows: Vec<Vec<u32>>,
    order: Vec<u32>,
    lens: Vec<u64>,
    sorted: Vec<u8>,
    gaps: Vec<u64>,
    forms: Vec<u64>,
    frequent: Vec<(usize, u32)>,
    /// Each row's class, then the class sets of the words that use them.
    classes: Vec<u8>,
    packed: Vec<u8>,
    bitmaps: Vec<u8>,
    next_row: u32,
}

/// About how many bytes the rows of a word in `n` of `rows` rows take, and
/// whether they are stored as a bitmap.
fn rows_len(n: usize, rows: usize) -> (usize, bool) {
    let gap_bits = (usize::BITS - (rows / n.max(1)).leading_zeros()) as usize + 1;
    let (list, bitmap) = (n * gap_bits / 8 + 1, rows.div_ceil(8));
    (list.min(bitmap), bitmap <= list)
}

impl WordIndexBuilder {
    /// Creates an empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    fn word(&self, id: u32) -> &[u8] {
        let (off, len) = self.words.get(id as usize).copied().unwrap_or((0, 0));
        self.bytes.get(off as usize..off as usize + len as usize).unwrap_or_default()
    }

    fn grow(&mut self) {
        let size = (self.table.len() * 2).max(256);
        self.table.clear();
        self.table.resize(size, EMPTY);
        let mask = size - 1;
        for id in 0..self.words.len() as u32 {
            let mut slot = hash(self.word(id)) as usize & mask;
            while self.table.get(slot).is_some_and(|&s| s != EMPTY) {
                slot = (slot + 1) & mask;
            }
            if let Some(s) = self.table.get_mut(slot) {
                *s = id;
            }
        }
    }

    /// Adds the next row's line.
    pub fn add(&mut self, line: &[u8]) {
        let row = self.next_row;
        self.next_row += 1;
        for_each_word(line, |w| {
            if (self.words.len() + 1) * 2 > self.table.len() {
                self.grow();
            }
            let mask = self.table.len() - 1;
            let mut slot = hash(w) as usize & mask;
            let id = loop {
                match self.table.get(slot).copied() {
                    Some(EMPTY) | None => {
                        let id = self.words.len() as u32;
                        self.words.push((self.bytes.len() as u32, w.len() as u32));
                        self.bytes.extend_from_slice(w);
                        if self.rows.len() <= id as usize {
                            self.rows.push(Vec::new());
                        }
                        if let Some(r) = self.rows.get_mut(id as usize) {
                            r.clear();
                        }
                        if let Some(s) = self.table.get_mut(slot) {
                            *s = id;
                        }
                        break id;
                    }
                    Some(id) if self.word(id) == w => break id,
                    Some(_) => slot = (slot + 1) & mask,
                }
            };
            if let Some(r) = self.rows.get_mut(id as usize)
                && r.last() != Some(&row)
            {
                r.push(row);
            }
        });
    }

    /// Appends the column ([`COL_WORD_CLASSES`]) for the `rows` rows added
    /// since the last finish to `out` and clears the builder.
    pub fn finish(
        &mut self,
        rows: usize,
        codec: Codec,
        codecs: &mut Codecs,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if rows != self.next_row as usize {
            return Err(Error::Corrupt("word index row count"));
        }
        let start = out.len();
        let n = self.words.len();
        let Self { words, bytes, order, lens, sorted, .. } = self;
        let word = |id: u32| {
            let (off, len) = words.get(id as usize).copied().unwrap_or((0, 0));
            bytes.get(off as usize..off as usize + len as usize).unwrap_or_default()
        };
        order.clear();
        order.extend(0..n as u32);
        order.sort_unstable_by(|&a, &b| word(a).cmp(word(b)));
        lens.clear();
        sorted.clear();
        for &id in order.iter() {
            let w = word(id);
            lens.push(w.len() as u64);
            sorted.extend_from_slice(w);
        }
        varint::put_u64(out, n as u64);
        bytescol::encode(lens, sorted, codec, codecs, out)?;
        self.split(rows, codec, codecs)?;
        let Self { rows: lists, order, gaps, forms, packed, bitmaps, .. } = &mut *self;
        gaps.clear();
        bitmaps.clear();
        for (form, &id) in forms.iter_mut().zip(order.iter()) {
            if *form == FORM_CLASSES {
                continue;
            }
            let list = lists.get(id as usize).map(Vec::as_slice).unwrap_or_default();
            if rows_len(list.len(), rows).1 {
                *form = FORM_BITMAP;
                let at = bitmaps.len();
                bitmaps.resize(at + rows.div_ceil(8), 0);
                for &r in list {
                    if let Some(b) = bitmaps.get_mut(at + r as usize / 8) {
                        *b |= 1 << (r % 8);
                    }
                }
            } else {
                *form = list.len() as u64 + FORM_LIST;
                let mut next = 0u32;
                for &r in list {
                    gaps.push(u64::from(r - next));
                    next = r + 1;
                }
            }
        }
        intcol::encode(forms, out);
        out.extend_from_slice(packed);
        intcol::encode(gaps, out);
        out.extend_from_slice(bitmaps);
        if n > (out.len() - start).saturating_mul(WORDS_PER_BYTE) {
            out.truncate(start);
        }
        self.clear();
        Ok(())
    }

    /// Splits the rows into classes such that each word with form 0 is in
    /// all rows of a class or in none, and packs them into `packed`. Words
    /// that would need more than [`MAX_CLASSES`] keep another form.
    fn split(&mut self, rows: usize, codec: Codec, codecs: &mut Codecs) -> Result<()> {
        let Self { rows: lists, order, forms, frequent, classes, packed, .. } = self;
        let list = |id: u32| lists.get(id as usize).map(Vec::as_slice).unwrap_or_default();
        forms.clear();
        forms.resize(order.len(), FORM_LIST);
        frequent.clear();
        for (i, &id) in order.iter().enumerate() {
            let len = rows_len(list(id).len(), rows).0;
            if len >= MIN_CLASS_BYTES {
                frequent.push((len, i as u32));
            }
        }
        // The words that save most first, in case classes run out.
        frequent.sort_unstable_by_key(|&(len, i)| (core::cmp::Reverse(len), i));
        let mut m = 1usize;
        let mut size = [0u32; MAX_CLASSES];
        size[0] = rows as u32;
        classes.clear();
        classes.resize(rows, 0);
        let mut saved = 0usize;
        let word = |i: u32| list(order.get(i as usize).copied().unwrap_or(EMPTY));
        frequent.retain(|&(len, i)| {
            // Classes this word is in some rows of, but not in all, are cut
            // in two.
            let mut hit = [0u32; MAX_CLASSES];
            for &r in word(i) {
                if let Some(h) = classes.get(r as usize).and_then(|&c| hit.get_mut(usize::from(c))) {
                    *h += 1;
                }
            }
            let cut = |h: u32, s: u32| h > 0 && h < s;
            let cuts = hit.iter().zip(&size).filter(|&(&h, &s)| cut(h, s)).count();
            if m + cuts > MAX_CLASSES {
                return false;
            }
            let mut to = [0u8; MAX_CLASSES];
            let had = m;
            for c in 0..had {
                let (Some(&h), Some(&s), Some(t)) = (hit.get(c), size.get(c), to.get_mut(c)) else {
                    continue;
                };
                *t = c as u8;
                if cut(h, s) {
                    *t = m as u8;
                    if let Some(new) = size.get_mut(m) {
                        *new = h;
                    }
                    if let Some(old) = size.get_mut(c) {
                        *old = s - h;
                    }
                    m += 1;
                }
            }
            if cuts > 0 {
                for &r in word(i) {
                    if let Some(c) = classes.get_mut(r as usize) {
                        *c = to.get(usize::from(*c)).copied().unwrap_or(0);
                    }
                }
            }
            saved += len;
            true
        });
        // The classes in the order of the words that use them.
        frequent.sort_unstable_by_key(|&(_, i)| i);
        let set = m.div_ceil(8);
        for &(_, i) in frequent.iter() {
            let at = classes.len();
            classes.resize(at + set, 0);
            let (of_row, sets) = classes.split_at_mut(rows);
            for &r in word(i) {
                let c = of_row.get(r as usize).copied().unwrap_or(0);
                if let Some(b) = sets.get_mut(at - rows + usize::from(c) / 8) {
                    *b |= 1 << (c % 8);
                }
            }
        }
        packed.clear();
        varint::put_u64(packed, m as u64);
        bytescol::encode_bytes(classes, codec, codecs, packed)?;
        if packed.len() < saved {
            for &(_, i) in frequent.iter() {
                if let Some(f) = forms.get_mut(i as usize) {
                    *f = FORM_CLASSES;
                }
            }
        } else {
            packed.clear();
            varint::put_u64(packed, 0);
        }
        Ok(())
    }

    /// Drops everything added since the last finish.
    pub fn clear(&mut self) {
        self.table.fill(EMPTY);
        self.words.clear();
        self.bytes.clear();
        self.next_row = 0;
    }
}

/// Reads word indexes. Reuse one: buffers keep their memory.
#[derive(Debug, Default)]
pub struct WordIndexReader {
    lens: Vec<u64>,
    words: Vec<u8>,
    gaps: Vec<u64>,
    forms: Vec<u64>,
    classes: Vec<u8>,
    /// Per needle: the classes whose rows contain it.
    sets: Vec<[u64; MAX_CLASSES / 64]>,
}

/// Which needles `word` holds, a bit per needle: at most 64 needles are
/// told apart, for more `holds` is asked again.
struct Hits<'a, F> {
    bits: u64,
    word: &'a [u8],
    holds: &'a F,
}

impl<'a, F: Fn(usize, &[u8]) -> bool> Hits<'a, F> {
    fn new(needles: usize, word: &'a [u8], holds: &'a F) -> Self {
        let bits = (0..needles.min(64)).filter(|&k| holds(k, word)).fold(0, |b, k| b | 1 << k);
        Self { bits, word, holds }
    }

    fn has(&self, k: usize) -> bool {
        if k < 64 { self.bits >> k & 1 == 1 } else { (self.holds)(k, self.word) }
    }

    fn any(&self, needles: usize) -> bool {
        self.bits != 0 || needles > 64
    }
}

/// Sets the bits of `bitmap` in `out`.
fn or_bitmap(out: &mut [u64], bitmap: &[u8]) {
    for (o, chunk) in out.iter_mut().zip(bitmap.chunks(8)) {
        let mut a = [0u8; 8];
        if let Some(dst) = a.get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        *o |= u64::from_le_bytes(a);
    }
}

/// A bitmap's last byte may carry bits past the last row: clears them.
fn trim(outs: &mut [Vec<u64>], rows: usize) {
    for out in outs {
        if let Some(w) = out.get_mut(rows / 64)
            && !rows.is_multiple_of(64)
        {
            *w &= (1u64 << (rows % 64)) - 1;
        }
    }
}

impl WordIndexReader {
    /// Creates a reader.
    pub fn new() -> Self {
        Self::default()
    }

    /// For needle `k` of `outs.len()` needles (each one that [`answers`]
    /// accepts; `holds(k, word)` says whether a word contains it), sets in
    /// `outs[k]` (one bit per row, `rows` rows, cleared first) the rows
    /// whose line contains the needle, from the word index column `col` of a
    /// block, which is block column `id`
    /// ([`COL_WORDS`](crate::block::COL_WORDS) or
    /// [`COL_WORD_CLASSES`](crate::block::COL_WORD_CLASSES)).
    pub fn rows_containing(
        &mut self,
        id: u8,
        col: &[u8],
        rows: usize,
        codecs: &mut Codecs,
        holds: impl Fn(usize, &[u8]) -> bool,
        outs: &mut [Vec<u64>],
    ) -> Result<()> {
        let words = rows.div_ceil(64);
        for out in outs.iter_mut() {
            out.clear();
            out.resize(words, 0);
        }
        let mut c = Cursor::new(col);
        let n = c.varint_len(col.len().saturating_mul(WORDS_PER_BYTE))?;
        bytescol::decode(&mut c, n, codecs, &mut self.lens, &mut self.words)?;
        match id {
            COL_WORDS => self.postings(c, rows, holds, outs)?,
            COL_WORD_CLASSES => self.classes(c, n, rows, codecs, holds, outs)?,
            _ => return Err(Error::Corrupt("not a word index")),
        }
        trim(outs, rows);
        Ok(())
    }

    fn classes(
        &mut self,
        mut c: Cursor<'_>,
        n: usize,
        rows: usize,
        codecs: &mut Codecs,
        holds: impl Fn(usize, &[u8]) -> bool,
        outs: &mut [Vec<u64>],
    ) -> Result<()> {
        let Self { lens, words, gaps, forms, classes, sets } = self;
        intcol::decode(&mut c, n, forms)?;
        // What each form adds up to, so that nothing below is allocated or
        // read beyond what a block can hold.
        let (mut in_classes, mut listed) = (0usize, 0usize);
        for &f in forms.iter() {
            match f {
                FORM_CLASSES => in_classes += 1,
                FORM_BITMAP => {}
                k => {
                    let k = usize::try_from(k - FORM_LIST).ok().filter(|&k| k <= rows);
                    listed += k.ok_or(Error::Corrupt("word index rows"))?;
                }
            }
        }
        if listed > bytescol::MAX_RAW_BYTES {
            return Err(Error::Corrupt("word index rows"));
        }
        let m = c.varint_len(MAX_CLASSES)?;
        classes.clear();
        if m > 0 {
            let len = in_classes.checked_mul(m.div_ceil(8)).and_then(|l| l.checked_add(rows));
            let len = len.filter(|&l| l <= bytescol::MAX_RAW_BYTES).ok_or(Error::Corrupt("word classes"))?;
            bytescol::decode_bytes(&mut c, len, codecs, classes)?;
        } else if in_classes > 0 {
            return Err(Error::Corrupt("word classes"));
        }
        let (of_row, mut class_sets) = classes.split_at_checked(rows).unwrap_or_default();
        intcol::decode(&mut c, listed, gaps)?;
        let mut gaps = gaps.as_slice();
        sets.clear();
        sets.resize(outs.len(), [0; MAX_CLASSES / 64]);
        let mut off = 0usize;
        for (&len, &form) in lens.iter().zip(forms.iter()) {
            let len = usize::try_from(len).map_err(|_| Error::Corrupt("word length"))?;
            let w = words.get(off..off + len).ok_or(Error::Corrupt("word index words"))?;
            off += len;
            let hits = Hits::new(outs.len(), w, &holds);
            match form {
                FORM_CLASSES => {
                    let (set, rest) =
                        class_sets.split_at_checked(m.div_ceil(8)).ok_or(Error::Corrupt("word classes"))?;
                    class_sets = rest;
                    if hits.any(outs.len()) {
                        for (_, s) in sets.iter_mut().enumerate().filter(|(k, _)| hits.has(*k)) {
                            or_bitmap(s, set);
                        }
                    }
                }
                FORM_BITMAP => {
                    let bitmap = c.bytes(rows.div_ceil(8))?;
                    for (_, out) in outs.iter_mut().enumerate().filter(|(k, _)| hits.has(*k)) {
                        or_bitmap(out, bitmap);
                    }
                }
                k => {
                    let (list, rest) = gaps
                        .split_at_checked((k - FORM_LIST) as usize)
                        .ok_or(Error::Corrupt("word index rows"))?;
                    gaps = rest;
                    if !hits.any(outs.len()) {
                        continue;
                    }
                    let mut next = 0u64;
                    for &g in list {
                        let r = next.checked_add(g).filter(|&r| r < rows as u64);
                        let r = r.ok_or(Error::Corrupt("posting row out of range"))?;
                        next = r + 1;
                        for (_, out) in outs.iter_mut().enumerate().filter(|(k, _)| hits.has(*k)) {
                            if let Some(o) = out.get_mut(r as usize / 64) {
                                *o |= 1 << (r % 64);
                            }
                        }
                    }
                }
            }
        }
        if off != words.len() || !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in word index"));
        }
        for (set, out) in sets.iter().zip(outs.iter_mut()) {
            if set.iter().all(|&s| s == 0) {
                continue;
            }
            let mut wanted = [0u8; MAX_CLASSES];
            for (c, d) in wanted.iter_mut().enumerate() {
                *d = set.get(c / 64).map_or(0, |s| (s >> (c % 64) & 1) as u8);
            }
            for (o, chunk) in out.iter_mut().zip(of_row.chunks(64)) {
                let mut bits = 0u64;
                for (i, &c) in chunk.iter().enumerate() {
                    bits |= u64::from(wanted.get(usize::from(c)).copied().unwrap_or(0)) << i;
                }
                *o |= bits;
            }
        }
        Ok(())
    }

    /// Reads the postings of a column as written before classes.
    fn postings(
        &mut self,
        mut c: Cursor<'_>,
        rows: usize,
        holds: impl Fn(usize, &[u8]) -> bool,
        outs: &mut [Vec<u64>],
    ) -> Result<()> {
        let mut off = 0usize;
        for &len in &self.lens {
            let len = usize::try_from(len).map_err(|_| Error::Corrupt("word length"))?;
            let w = self.words.get(off..off + len).ok_or(Error::Corrupt("word index words"))?;
            off += len;
            let hits = Hits::new(outs.len(), w, &holds);
            match c.u8()? {
                POST_BITMAP => {
                    let bm = c.bytes(rows.div_ceil(8))?;
                    for (k, out) in outs.iter_mut().enumerate() {
                        if !hits.has(k) {
                            continue;
                        }
                        or_bitmap(out, bm);
                    }
                }
                POST_LIST => {
                    let count = c.varint_len(rows)?;
                    intcol::decode(&mut c, count, &mut self.gaps)?;
                    let mut first = true;
                    for (k, out) in outs.iter_mut().enumerate() {
                        if !hits.has(k) {
                            continue;
                        }
                        if first {
                            // Gaps to rows, checked, once.
                            let mut r = 0u64;
                            for (i, g) in self.gaps.iter_mut().enumerate() {
                                r = if i == 0 {
                                    *g
                                } else {
                                    r.checked_add(*g)
                                        .and_then(|v| v.checked_add(1))
                                        .ok_or(Error::Corrupt("posting"))?
                                };
                                if r >= rows as u64 {
                                    return Err(Error::Corrupt("posting row out of range"));
                                }
                                *g = r;
                            }
                            first = false;
                        }
                        for &r in &self.gaps {
                            if let Some(o) = out.get_mut(r as usize / 64) {
                                *o |= 1 << (r % 64);
                            }
                        }
                    }
                }
                _ => return Err(Error::Corrupt("unknown posting encoding")),
            }
        }
        if off != self.words.len() || !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in word index"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytehunt::Finder;
    use proptest::prelude::*;

    fn index(lines: &[&[u8]]) -> Vec<u8> {
        index_with(lines, Codec::Lz4)
    }

    fn index_with(lines: &[&[u8]], codec: Codec) -> Vec<u8> {
        let mut b = WordIndexBuilder::new();
        for l in lines {
            b.add(l);
        }
        let mut out = Vec::new();
        b.finish(lines.len(), codec, &mut Codecs::new(), &mut out).unwrap();
        out
    }

    /// The column as written before classes.
    fn index_before(lines: &[&[u8]]) -> Vec<u8> {
        let mut words = std::collections::BTreeMap::<Vec<u8>, Vec<u32>>::new();
        for (r, l) in lines.iter().enumerate() {
            for_each_word(l, |w| {
                let rows = words.entry(w.to_vec()).or_default();
                if rows.last() != Some(&(r as u32)) {
                    rows.push(r as u32);
                }
            });
        }
        let mut out = Vec::new();
        varint::put_u64(&mut out, words.len() as u64);
        let lens: Vec<u64> = words.keys().map(|w| w.len() as u64).collect();
        let bytes: Vec<u8> = words.keys().flatten().copied().collect();
        bytescol::encode(&lens, &bytes, Codec::Lz4, &mut Codecs::new(), &mut out).unwrap();
        for (i, rows) in words.values().enumerate() {
            if i % 2 == 0 {
                out.push(POST_BITMAP);
                let at = out.len();
                out.resize(at + lines.len().div_ceil(8), 0);
                rows.iter().for_each(|&r| out[at + r as usize / 8] |= 1 << (r % 8));
            } else {
                out.push(POST_LIST);
                varint::put_u64(&mut out, rows.len() as u64);
                let gap = |(i, &r): (usize, &u32)| u64::from(if i == 0 { r } else { r - rows[i - 1] - 1 });
                intcol::encode(&rows.iter().enumerate().map(gap).collect::<Vec<_>>(), &mut out);
            }
        }
        out
    }

    fn search(col: &[u8], rows: usize, needle: &[u8]) -> Vec<usize> {
        search_in(COL_WORD_CLASSES, col, rows, needle)
    }

    fn search_in(id: u8, col: &[u8], rows: usize, needle: &[u8]) -> Vec<usize> {
        let fd = Finder::new(needle);
        let mut out = [Vec::new()];
        WordIndexReader::new()
            .rows_containing(id, col, rows, &mut Codecs::new(), |_, w| fd.find(w).is_some(), &mut out)
            .unwrap();
        (0..rows).filter(|&r| out[0][r / 64] >> (r % 64) & 1 == 1).collect()
    }

    fn scan(lines: &[&[u8]], needle: &[u8]) -> Vec<usize> {
        let fd = Finder::new(needle);
        (0..lines.len()).filter(|&r| fd.find(lines[r]).is_some()).collect()
    }

    /// How many words of a column take each form: classes, bitmap, list.
    fn forms(col: &[u8]) -> [usize; 3] {
        let mut c = Cursor::new(col);
        let n = c.varint_len(usize::MAX).unwrap();
        let (mut lens, mut words, mut forms) = (Vec::new(), Vec::new(), Vec::new());
        bytescol::decode(&mut c, n, &mut Codecs::new(), &mut lens, &mut words).unwrap();
        intcol::decode(&mut c, n, &mut forms).unwrap();
        forms.iter().fold([0; 3], |mut a, &f| {
            a[f.min(2) as usize] += 1;
            a
        })
    }

    /// Every way of storing rows, with more kinds of rows than classes.
    #[test]
    fn frequent_words_share_row_classes() {
        const NAMES: [&str; 14] = [
            "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory",
            "niaj", "olivia", "peggy",
        ];
        let mut x = 7u64;
        let mut next = |n: u64| {
            x = x.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F);
            (x >> 33) % n
        };
        let lines: Vec<String> = (0..9000)
            .map(|i| {
                let mut l = ["GET users from", "POST orders for", "ERROR timeout calling"][next(3) as usize]
                    .to_owned();
                for n in NAMES {
                    if next(2) == 0 {
                        l = l + " " + n;
                    }
                }
                if i % 700 == 3 { l + " rare" } else { l }
            })
            .collect();
        let refs: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
        let col = index(&refs);
        let [classes, bitmaps, lists] = forms(&col);
        assert!(classes >= 8 && bitmaps > 0 && lists > 0, "{classes} {bitmaps} {lists}");
        for w in NAMES.iter().chain(&["GET", "timeout", "ERR", "rare", "ice", "ran", "missing"]) {
            assert_eq!(search(&col, refs.len(), w.as_bytes()), scan(&refs, w.as_bytes()), "{w}");
        }
        // Lines of a few messages: classes only, and far smaller.
        let lines: Vec<String> = (0..9000)
            .map(|_| {
                ["GET users from ten", "POST orders for you", "ERROR timeout calling them"][next(3) as usize]
                    .into()
            })
            .collect();
        let refs: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
        let (col, before) = (index_with(&refs, Codec::Zstd(3)), index_before(&refs));
        assert_eq!(forms(&col)[1..], [0, 0]);
        assert!(col.len() * 3 < before.len(), "{} {}", col.len(), before.len());
        assert_eq!(search(&col, refs.len(), b"timeout"), scan(&refs, b"timeout"));
    }

    #[test]
    fn reads_columns_written_before_classes() {
        let lines: [&[u8]; 4] =
            [b"ERROR timeout after 30000ms", b"GET /api/v1/users 200", b"read timeouts: 3", b"ok"];
        let col = index_before(&lines);
        for w in [&b"timeout"[..], b"users", b"api", b"after", b"ERR", b"nothing"] {
            assert_eq!(search_in(COL_WORDS, &col, 4, w), scan(&lines, w));
        }
        let mut out = [Vec::new()];
        let bad =
            WordIndexReader::new().rows_containing(3, &col, 4, &mut Codecs::new(), |_, _| true, &mut out);
        assert!(bad.is_err());
    }

    #[test]
    fn finds_words_and_parts_of_words() {
        let lines: [&[u8]; 4] =
            [b"ERROR timeout after 30000ms", b"GET /api/v1/users 200", b"read timeouts: 3", b"ok"];
        let col = index(&lines);
        assert_eq!(search(&col, 4, b"timeout"), [0, 2]);
        assert_eq!(search(&col, 4, b"meou"), [0, 2]);
        assert_eq!(search(&col, 4, b"users"), [1]);
        assert_eq!(search(&col, 4, b"nothing"), Vec::<usize>::new());
        assert!(!answers(b"ms3") && !answers(b"ok") && answers(b"tim\xc3\xa9"));
    }

    proptest! {
        /// Whatever the lines, the index finds exactly the rows a scan finds.
        #[test]
        fn same_rows_as_a_scan(
            lines in proptest::collection::vec(proptest::collection::vec(prop::sample::select(b"abAB c1-\xc3".to_vec()), 0..30), 1..300),
            needle in proptest::collection::vec(prop::sample::select(b"abAB\xc3".to_vec()), 3..5),
        ) {
            let refs: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            let col = index(&refs);
            let want: Vec<usize> = (0..lines.len())
                .filter(|&r| lines[r].windows(needle.len()).any(|w| w == needle.as_slice()))
                .collect();
            prop_assert_eq!(&search(&col, lines.len(), &needle), &want);
            let before = index_before(&refs);
            prop_assert_eq!(&search_in(COL_WORDS, &before, lines.len(), &needle), &want);
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200), rows in 0usize..300) {
            let mut out = [Vec::new()];
            for id in [COL_WORDS, COL_WORD_CLASSES] {
                let _ = WordIndexReader::new()
                    .rows_containing(id, &bytes, rows, &mut Codecs::new(), |_, w| w.contains(&b'a'), &mut out);
            }
        }

        /// Damage to a good column is an error or a wrong answer, no more.
        #[test]
        fn damage_never_panics(at in any::<prop::sample::Index>(), with in any::<u8>(), cut in any::<prop::sample::Index>()) {
            let lines: Vec<String> = (0..900).map(|i| format!("{} word{}", ["GET users", "POST orders"][i % 2], i % 5)).collect();
            let refs: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
            let mut col = index(&refs);
            let i = at.index(col.len());
            col[i] = with;
            let mut out = [Vec::new(), Vec::new()];
            let mut r = WordIndexReader::new();
            let _ = r.rows_containing(COL_WORD_CLASSES, &col, 900, &mut Codecs::new(), |_, w| w.contains(&b'a'), &mut out);
            let cut = cut.index(col.len());
            let _ = r.rows_containing(COL_WORD_CLASSES, &col[..cut], 900, &mut Codecs::new(), |_, w| w.contains(&b'a'), &mut out);
        }
    }
}
