//! Lookup sections: per data file, the set of every value of each id field
//! and of every word of its log lines, cut into pages so that a lookup reads
//! one page of the file and nothing has to stay in memory but where the
//! pages are.
//!
//! A filter of a file's values costs about 10 bits per distinct value. Kept
//! in memory for every file, as files did before this section, that is
//! hundreds of megabytes per billion rows. Here a value's hash says which
//! page would hold it; each page is a small filter of its own with its own
//! checksum, so asking whether a file may hold a value takes one short read.
//!
//! ```text
//! section:   page* | directory | len u32 | crc32c u32    (of the directory)
//! page:      hash set (crate::fuse) | crc32c u32
//! directory: sets varint | (set id varint | pages varint | page length varint*)*
//! ```
//!
//! Set id 0 holds the token hashes of log lines ([`crate::fields::token_hash`]),
//! id `k + 1` the value hashes of field key `k`. Pages of a set follow each
//! other, sets in the order of the directory. Of a set with `n` pages, hash
//! `h` belongs to page `h * n / 2^64`.
//!
//! The section lies between the last block and the column map
//! ([`crate::file`]), flagged in the footer. Readers that do not know it
//! never look at those bytes: they check blocks one by one instead.

use core::ops::Range;

use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::fuse::{FuseBuilder, HashSet};
use crate::varint;

/// Set id of the words of log lines.
pub const TOKENS: u64 = 0;

/// Set id of field key `key`.
pub fn field_set(key: u32) -> u64 {
    u64::from(key) + 1
}

/// Hashes per page: about 5 KiB, so a lookup costs about one disk page.
const PAGE_KEYS: usize = 4096;
/// Length of the section's trailer.
pub const TRAILER_LEN: usize = 8;

#[inline]
fn page_of(h: u64, pages: usize) -> usize {
    ((u128::from(h) * pages as u128) >> 64) as usize
}

/// Hashes collected for one file, by set.
#[derive(Debug, Default)]
pub struct LookupBuilder {
    sets: Vec<(u64, Vec<u64>)>,
}

impl LookupBuilder {
    /// The hashes of set `id`, to add to. Duplicates are fine.
    pub fn set(&mut self, id: u64) -> &mut Vec<u64> {
        let at = match self.sets.iter().position(|(k, _)| *k == id) {
            Some(at) => at,
            None => {
                self.sets.push((id, Vec::new()));
                self.sets.len() - 1
            }
        };
        // `at` was just found or pushed.
        #[allow(clippy::indexing_slicing)]
        &mut self.sets[at].1
    }

    /// Whether no hash was added.
    pub fn is_empty(&self) -> bool {
        self.sets.iter().all(|(_, h)| h.is_empty())
    }

    /// Encodes the section into `out` (appended).
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        self.sets.retain(|(_, h)| !h.is_empty());
        self.sets.sort_unstable_by_key(|(id, _)| *id);
        let mut dir = Vec::new();
        varint::put_u64(&mut dir, self.sets.len() as u64);
        let mut fuse = FuseBuilder::new();
        let (mut ends, mut sorted) = (Vec::new(), Vec::new());
        for (id, hashes) in &self.sets {
            let pages = hashes.len().div_ceil(PAGE_KEYS);
            varint::put_u64(&mut dir, *id);
            varint::put_u64(&mut dir, pages as u64);
            // Distribute the hashes to their pages (a counting sort).
            ends.clear();
            ends.resize(pages, 0usize);
            for &h in hashes {
                if let Some(n) = ends.get_mut(page_of(h, pages)) {
                    *n += 1;
                }
            }
            let mut sum = 0;
            for n in &mut ends {
                (sum, *n) = (sum + *n, sum);
            }
            sorted.clear();
            sorted.resize(hashes.len(), 0u64);
            for &h in hashes {
                if let Some(at) = ends.get_mut(page_of(h, pages)) {
                    if let Some(s) = sorted.get_mut(*at) {
                        *s = h;
                    }
                    *at += 1;
                }
            }
            let mut from = 0;
            for &end in &ends {
                for &h in sorted.get(from..end).unwrap_or_default() {
                    fuse.add(h);
                }
                from = end;
                let at = out.len();
                fuse.finish(out)?;
                let crc = bytesum::crc32c(out.get(at..).unwrap_or_default());
                out.extend_from_slice(&crc.to_le_bytes());
                varint::put_u64(&mut dir, (out.len() - at) as u64);
            }
        }
        let len = u32::try_from(dir.len()).map_err(|_| Error::TooLarge("lookup directory"))?;
        let crc = bytesum::crc32c(&dir);
        out.extend_from_slice(&dir);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(())
    }
}

/// Length of the directory and trailer, from the section's last
/// [`TRAILER_LEN`] bytes.
pub fn directory_len(trailer: [u8; TRAILER_LEN]) -> u64 {
    let mut len = [0u8; 4];
    len.copy_from_slice(trailer.get(..4).unwrap_or(&[0; 4]));
    u64::from(u32::from_le_bytes(len)) + TRAILER_LEN as u64
}

/// Where the pages of a file's sets are.
#[derive(Debug, Clone, Default)]
pub struct Lookup {
    /// Set id, and its pages as a range of `starts`.
    sets: Vec<(u64, Range<usize>)>,
    /// Page starts from the start of the section, and the end of the last.
    starts: Vec<u32>,
    /// File offset of the section.
    base: u64,
}

impl Lookup {
    /// Verifies a directory with its trailer (see [`directory_len`]) that
    /// ends at file offset `end`.
    pub fn parse(section: &[u8], end: u64) -> Result<Self> {
        let n = section.len().checked_sub(TRAILER_LEN).ok_or(Error::Corrupt("lookup directory"))?;
        let (dir, trailer) = section.split_at(n);
        let mut c = Cursor::new(trailer);
        if c.u32()? as usize != n || c.u32()? != bytesum::crc32c(dir) {
            return Err(Error::Checksum);
        }
        let mut c = Cursor::new(dir);
        let mut out = Lookup { starts: vec![0], ..Lookup::default() };
        let mut at = 0u32;
        for _ in 0..c.varint_len(n)? {
            let id = c.varint()?;
            let from = out.starts.len() - 1;
            for _ in 0..c.varint_len(n)? {
                let len = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("lookup page"))?;
                at = at.checked_add(len).ok_or(Error::Corrupt("lookup page"))?;
                out.starts.push(at);
            }
            out.sets.push((id, from..out.starts.len() - 1));
        }
        if !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in lookup directory"));
        }
        out.starts.shrink_to_fit();
        out.base = end
            .checked_sub(section.len() as u64 + u64::from(at))
            .ok_or(Error::Corrupt("lookup section outside file"))?;
        Ok(out)
    }

    /// File offset and length of the page that holds hash `h` of set `id`
    /// if the file does; `None` if the file has no such set. Ask the page
    /// with [`page_has`].
    pub fn page(&self, id: u64, h: u64) -> Option<(u64, usize)> {
        let (_, pages) = self.sets.iter().find(|(k, _)| *k == id)?;
        let i = pages.start + page_of(h, pages.len());
        let (a, b) = (*self.starts.get(i)?, *self.starts.get(i + 1)?);
        Some((self.base + u64::from(a), (b - a) as usize))
    }

    /// File offset where the section starts.
    pub fn start(&self) -> u64 {
        self.base
    }
}

/// Whether the set in `page` (read from where [`Lookup::page`] says) may
/// hold `h`; never false for a member.
pub fn page_has(page: &[u8], h: u64) -> Result<bool> {
    let body = crate::file::check_entry(page)?;
    let mut c = Cursor::new(body);
    let set = HashSet::read(&mut c)?;
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in lookup page"));
    }
    Ok(set.contains(h))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuse::hash_bytes;
    use proptest::prelude::*;

    fn build(sets: &[(u64, Vec<u64>)]) -> Vec<u8> {
        let mut b = LookupBuilder::default();
        for (id, hs) in sets {
            b.set(*id).extend_from_slice(hs);
        }
        let mut out = Vec::new();
        b.finish(&mut out).unwrap();
        out
    }

    /// Opens the section as if it began at file offset 100.
    fn open(sec: &[u8]) -> Lookup {
        let t = *sec.last_chunk::<TRAILER_LEN>().unwrap();
        let n = directory_len(t) as usize;
        Lookup::parse(&sec[sec.len() - n..], 100 + sec.len() as u64).unwrap()
    }

    fn has(l: &Lookup, sec: &[u8], id: u64, h: u64) -> Option<bool> {
        let (at, len) = l.page(id, h)?;
        let at = at as usize - 100;
        Some(page_has(&sec[at..at + len], h).unwrap())
    }

    #[test]
    fn members_are_found_and_few_others() {
        for n in [1usize, 16, 17, PAGE_KEYS, PAGE_KEYS + 1, 100_000] {
            let hs: Vec<u64> = (0..n as u64).map(|i| hash_bytes(&i.to_le_bytes())).collect();
            let sec = build(&[(TOKENS, hs.clone()), (field_set(3), vec![7, 7, 9])]);
            let l = open(&sec);
            assert_eq!(l.start(), 100);
            assert!(hs.iter().all(|&h| has(&l, &sec, TOKENS, h) == Some(true)), "n {n}");
            let wrong = (0..100_000u64)
                .filter(|i| has(&l, &sec, TOKENS, hash_bytes(&(i + (1 << 40)).to_le_bytes())) == Some(true))
                .count();
            assert!(wrong < 700, "n {n}: {wrong} false positives in 100k");
            assert_eq!(has(&l, &sec, field_set(3), 9), Some(true));
            assert_eq!(has(&l, &sec, field_set(3), 8), Some(false));
            assert_eq!(has(&l, &sec, field_set(4), 9), None);
        }
    }

    #[test]
    fn damage_is_noticed() {
        let hs: Vec<u64> = (0..10_000u64).map(|i| hash_bytes(&i.to_le_bytes())).collect();
        let sec = build(&[(TOKENS, hs.clone())]);
        let l = open(&sec);
        let (at, len) = l.page(TOKENS, hs[0]).unwrap();
        let mut page = sec[at as usize - 100..at as usize - 100 + len].to_vec();
        page[len / 2] ^= 1;
        assert_eq!(page_has(&page, hs[0]), Err(Error::Checksum));
        let n = directory_len(*sec.last_chunk().unwrap()) as usize;
        let mut dir = sec[sec.len() - n..].to_vec();
        dir[0] ^= 1;
        assert!(Lookup::parse(&dir, 1 << 30).is_err());
    }

    proptest! {
        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200), end: u64, h: u64) {
            let _ = Lookup::parse(&bytes, end);
            let _ = page_has(&bytes, h);
            // Past the checksum too.
            let mut sec = bytes.clone();
            sec.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            sec.extend_from_slice(&bytesum::crc32c(&bytes).to_le_bytes());
            if let Ok(l) = Lookup::parse(&sec, end) {
                let _ = l.page(TOKENS, h);
            }
        }
    }
}
