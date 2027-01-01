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

/// A set drops its duplicates once it holds this many hashes (512 KiB), and
/// again each time it has doubled since.
const FIRST_DEDUP: usize = 64 << 10;

/// Hashes collected for one file, by set.
///
/// Each block brings the hashes of its own words, so a word of every block
/// comes once per block. Kept like that, the sets of a merged file took more
/// memory than all else of the merge; without duplicates they take 8 bytes,
/// at most 16, per distinct value.
#[derive(Debug, Default)]
pub struct LookupBuilder {
    sets: Vec<(u64, Set)>,
}

#[derive(Debug, Default)]
struct Set {
    hashes: Vec<u64>,
    /// How many were left when duplicates were last dropped.
    distinct: usize,
}

impl Set {
    fn dedup(&mut self) {
        self.hashes.sort_unstable();
        self.hashes.dedup();
        self.distinct = self.hashes.len();
    }
}

impl LookupBuilder {
    /// Adds `hashes` to set `id`. Duplicates are fine.
    pub fn add(&mut self, id: u64, hashes: &[u64]) {
        let at = match self.sets.iter().position(|(k, _)| *k == id) {
            Some(at) => at,
            None => {
                self.sets.push((id, Set::default()));
                self.sets.len() - 1
            }
        };
        if let Some((_, set)) = self.sets.get_mut(at) {
            set.hashes.extend_from_slice(hashes);
            if set.hashes.len() >= (2 * set.distinct).max(FIRST_DEDUP) {
                set.dedup();
            }
        }
    }

    /// Whether no hash was added.
    pub fn is_empty(&self) -> bool {
        self.sets.iter().all(|(_, s)| s.hashes.is_empty())
    }

    /// Encodes the section into `out` (appended).
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        self.sets.retain(|(_, s)| !s.hashes.is_empty());
        self.sets.sort_unstable_by_key(|(id, _)| *id);
        let mut dir = Vec::new();
        varint::put_u64(&mut dir, self.sets.len() as u64);
        let mut fuse = FuseBuilder::new();
        for (id, set) in &mut self.sets {
            set.dedup();
            let pages = set.hashes.len().div_ceil(PAGE_KEYS);
            varint::put_u64(&mut dir, *id);
            varint::put_u64(&mut dir, pages as u64);
            // A larger hash never belongs to an earlier page, so those of a
            // page follow each other.
            let mut rest = set.hashes.as_slice();
            for page in 0..pages {
                let n = rest.partition_point(|&h| page_of(h, pages) <= page);
                let (its, after) = rest.split_at_checked(n).unwrap_or((rest, &[]));
                rest = after;
                its.iter().for_each(|&h| fuse.add(h));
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
            b.add(*id, hs);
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

    /// The words of every block are added, and most blocks have the same.
    #[test]
    fn a_hash_added_often_is_kept_once() {
        let hash = |i: u64| hash_bytes(&i.to_le_bytes());
        let (mut often, mut once) = (LookupBuilder::default(), LookupBuilder::default());
        for block in 0..2000u64 {
            // 5000 that all share, and 40 of its own.
            let mut words: Vec<u64> = (0..5000).map(hash).collect();
            words.extend((0..40).map(|i| hash(5000 + block * 40 + i)));
            often.add(TOKENS, &words);
            let new = if block == 0 { 0 } else { 5000 };
            once.add(TOKENS, &words[new..]);
        }
        let held: usize = often.sets.iter().map(|(_, s)| s.hashes.capacity()).sum();
        assert!(held < 400_000, "{held} held of 85,000");
        let (mut a, mut b) = (Vec::new(), Vec::new());
        often.finish(&mut a).unwrap();
        once.finish(&mut b).unwrap();
        assert!(a == b, "the section is another one");
        let l = open(&a);
        assert!((0..85_000).all(|i| has(&l, &a, TOKENS, hash(i)) == Some(true)));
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
