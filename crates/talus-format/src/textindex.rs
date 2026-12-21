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
//! ```text
//! column:  n varint | lens intcol (n) | words byte column (n, no lengths) | posting*
//! posting: 0 u8 | bitmap of rows ((rows + 7) / 8 bytes)
//!          1 u8 | count varint | intcol of gaps between rows (first: the row)
//! ```
//!
//! Words are in byte order. The column is a block column
//! ([`crate::block::COL_WORDS`]) that older readers skip.

use crate::bytescol::{self, Codec, Codecs};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::intcol;
use crate::varint;

/// Words shorter than this are not indexed, and needles shorter than this
/// are not answered from the index.
pub const MIN_WORD: usize = 3;

const POST_BITMAP: u8 = 0;
const POST_LIST: u8 = 1;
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
    let mut start = None;
    for (i, &b) in line.iter().enumerate() {
        match (is_word_byte(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= MIN_WORD {
                    f(line.get(s..i).unwrap_or_default());
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start
        && line.len() - s >= MIN_WORD
    {
        f(line.get(s..).unwrap_or_default());
    }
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
    next_row: u32,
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

    /// Appends the column for the `rows` rows added since the last finish
    /// to `out` and clears the builder.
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
        let bitmap = rows.div_ceil(8);
        for &id in order.iter() {
            let list = self.rows.get(id as usize).map(Vec::as_slice).unwrap_or_default();
            self.gaps.clear();
            let mut prev = 0u32;
            for (i, &r) in list.iter().enumerate() {
                self.gaps.push(u64::from(if i == 0 { r } else { r - prev - 1 }));
                prev = r;
            }
            let as_list = varint::len_u64(list.len() as u64) + intcol::encoded_len(&self.gaps);
            if bitmap <= as_list {
                out.push(POST_BITMAP);
                let at = out.len();
                out.resize(at + bitmap, 0);
                for &r in list {
                    if let Some(b) = out.get_mut(at + r as usize / 8) {
                        *b |= 1 << (r % 8);
                    }
                }
            } else {
                out.push(POST_LIST);
                varint::put_u64(out, list.len() as u64);
                intcol::encode(&self.gaps, out);
            }
        }
        self.clear();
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
}

impl WordIndexReader {
    /// Creates a reader.
    pub fn new() -> Self {
        Self::default()
    }

    /// For needle `k` of `outs.len()` needles (each one that [`answers`]
    /// accepts; `holds(k, word)` says whether a word contains it), sets in
    /// `outs[k]` (one bit per row, `rows` rows, cleared first) the rows
    /// whose line contains the needle, from a block's word index column.
    pub fn rows_containing(
        &mut self,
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
        let n = c.varint_len(col.len())?;
        bytescol::decode(&mut c, n, codecs, &mut self.lens, &mut self.words)?;
        let mut off = 0usize;
        for &len in &self.lens {
            let len = usize::try_from(len).map_err(|_| Error::Corrupt("word length"))?;
            let w = self.words.get(off..off + len).ok_or(Error::Corrupt("word index words"))?;
            off += len;
            // Which needles this word holds (a bit per needle; at most 64
            // needles are told apart, more fall back to `holds` again).
            let mut hit = 0u64;
            for k in 0..outs.len().min(64) {
                if holds(k, w) {
                    hit |= 1 << k;
                }
            }
            let has = |k: usize| if k < 64 { hit >> k & 1 == 1 } else { holds(k, w) };
            match c.u8()? {
                POST_BITMAP => {
                    let bm = c.bytes(rows.div_ceil(8))?;
                    for (k, out) in outs.iter_mut().enumerate() {
                        if !has(k) {
                            continue;
                        }
                        for (o, chunk) in out.iter_mut().zip(bm.chunks(8)) {
                            let mut a = [0u8; 8];
                            if let Some(dst) = a.get_mut(..chunk.len()) {
                                dst.copy_from_slice(chunk);
                            }
                            *o |= u64::from_le_bytes(a);
                        }
                    }
                }
                POST_LIST => {
                    let count = c.varint_len(rows)?;
                    intcol::decode(&mut c, count, &mut self.gaps)?;
                    let mut first = true;
                    for (k, out) in outs.iter_mut().enumerate() {
                        if !has(k) {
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
        // A bitmap's last byte may carry bits past the last row.
        for out in outs.iter_mut() {
            if let Some(w) = out.get_mut(rows / 64)
                && !rows.is_multiple_of(64)
            {
                *w &= (1u64 << (rows % 64)) - 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memchr::memmem::Finder;
    use proptest::prelude::*;

    fn index(lines: &[&[u8]]) -> Vec<u8> {
        let mut b = WordIndexBuilder::new();
        for l in lines {
            b.add(l);
        }
        let mut out = Vec::new();
        b.finish(lines.len(), Codec::Lz4, &mut Codecs::new(), &mut out).unwrap();
        out
    }

    fn search(col: &[u8], rows: usize, needle: &[u8]) -> Vec<usize> {
        let fd = Finder::new(needle);
        let mut out = [Vec::new()];
        WordIndexReader::new()
            .rows_containing(col, rows, &mut Codecs::new(), |_, w| fd.find(w).is_some(), &mut out)
            .unwrap();
        (0..rows).filter(|&r| out[0][r / 64] >> (r % 64) & 1 == 1).collect()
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
            prop_assert_eq!(search(&col, lines.len(), &needle), want);
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200), rows in 0usize..300) {
            let mut out = [Vec::new()];
            let _ = WordIndexReader::new().rows_containing(&bytes, rows, &mut Codecs::new(), |_, w| w.contains(&b'a'), &mut out);
        }
    }
}
