//! Binary fuse filters (Graf and Lemire, 2022): a static set of 64-bit
//! hashes in about 9 bits each, with a 1/256 false positive rate and no
//! false negatives. Used for the token filters of log lines and the value
//! filters of string fields (DESIGN.md 7.4, 8.2).
//!
//! ```text
//! filter: seed u64 | segment_length u32 | segment_count_length u32 | fingerprints u8*
//! ```
//!
//! Sets of at most [`EXACT_MAX`] hashes are stored as a sorted list
//! instead (see [`HashSet`]), which is exact up to hash collisions and
//! smaller for tiny sets.
//!
//! Building allocates into a reusable [`FuseBuilder`]; querying reads the
//! encoded bytes in place and never allocates.

use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::varint;

const ARITY: u32 = 3;
const HEADER: usize = 8 + 4 + 4;
/// Sets up to this many hashes are stored as a sorted list.
pub const EXACT_MAX: usize = 16;
/// Most hashes one filter may hold.
pub const MAX_KEYS: usize = 1 << 26;
const TRIES: u32 = 64;
const GROW_EVERY: u32 = 4;
const RECENT: usize = 1 << 10;

#[inline]
fn murmur(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

#[inline]
fn mulhi(a: u64, b: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) >> 64) as u64
}

#[inline]
fn fingerprint(h: u64) -> u8 {
    (h ^ (h >> 32)) as u8
}

/// A 64-bit hash of a byte string, used for tokens and field values.
#[inline]
pub fn hash_bytes(b: &[u8]) -> u64 {
    const K: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut h = (b.len() as u64).wrapping_mul(K) ^ 0x2545_F491_4F6C_DD1D;
    let (chunks, rest) = b.as_chunks::<8>();
    for c in chunks {
        h = (h ^ u64::from_le_bytes(*c)).wrapping_mul(K).rotate_left(31);
    }
    h = (h ^ tail(rest)).wrapping_mul(K);
    murmur(h)
}

/// Byte equality that compares short strings (source names, hosts, ids)
/// with two overlapping word loads instead of a call to `memcmp`, which
/// cost more than the hash table lookups around it.
#[inline]
pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.len() >= 8 && a.len() <= 16 {
        return match (a.first_chunk::<8>(), b.first_chunk::<8>(), a.last_chunk::<8>(), b.last_chunk::<8>()) {
            (Some(a0), Some(b0), Some(a1), Some(b1)) => a0 == b0 && a1 == b1,
            _ => a == b,
        };
    }
    if a.len() >= 4 && a.len() < 8 {
        return match (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) {
            (Some(a0), Some(b0), Some(a1), Some(b1)) => a0 == b0 && a1 == b1,
            _ => a == b,
        };
    }
    a == b
}

/// Up to 7 bytes as a little-endian number, without a byte loop.
#[inline]
fn tail(b: &[u8]) -> u64 {
    if let (Some(lo), Some(hi)) = (b.first_chunk::<4>(), b.last_chunk::<4>()) {
        let hi = u64::from(u32::from_le_bytes(*hi));
        return u64::from(u32::from_le_bytes(*lo)) | hi << (8 * (b.len() - 4));
    }
    let at = |i: usize| b.get(i).map_or(0, |&x| u64::from(x) << (8 * i));
    at(0) | at(1) | at(2)
}

#[derive(Debug, Clone, Copy)]
struct Shape {
    segment_length: u32,
    segment_count_length: u32,
    array_length: u32,
}

impl Shape {
    fn of(size: usize) -> Shape {
        let n = size as f64;
        let segment_length: u32 = if size <= 1 {
            4
        } else {
            let exp = (n.ln() / 3.33f64.ln() + 2.25).floor().clamp(0.0, 18.0) as u32;
            1 << exp
        };
        let capacity = if size <= 1 {
            0
        } else {
            let factor = (0.875 + 0.25 * 1e6f64.ln() / n.ln()).max(1.125);
            (n * factor).round() as u64
        };
        let seg = u64::from(segment_length);
        let init = capacity.div_ceil(seg);
        let segment_count = if init <= u64::from(ARITY - 1) { 1 } else { init - u64::from(ARITY - 1) };
        let array_length = (segment_count + u64::from(ARITY - 1)) * seg;
        Shape {
            segment_length,
            segment_count_length: (segment_count * seg) as u32,
            array_length: array_length as u32,
        }
    }

    /// The same shape with one more segment.
    fn grown(self) -> Shape {
        Shape {
            segment_length: self.segment_length,
            segment_count_length: self.segment_count_length + self.segment_length,
            array_length: self.array_length + self.segment_length,
        }
    }

    #[inline]
    fn slots(&self, h: u64) -> [u32; 3] {
        let mask = u64::from(self.segment_length - 1);
        let h0 = mulhi(h, u64::from(self.segment_count_length));
        let h1 = h0 + u64::from(self.segment_length);
        let h2 = h1 + u64::from(self.segment_length);
        [h0 as u32, (h1 ^ ((h >> 18) & mask)) as u32, (h2 ^ (h & mask)) as u32]
    }
}

/// Builds filters. Reuse one: its buffers are kept between builds.
#[derive(Debug, Default)]
pub struct FuseBuilder {
    keys: Vec<u64>,
    /// Hashes added lately, by their low bits: log lines repeat the same
    /// tokens, and leaving those out here saves sorting them later.
    recent: Vec<u64>,
    order: Vec<u64>,
    count: Vec<u8>,
    xors: Vec<u64>,
    alone: Vec<u32>,
    found: Vec<u8>,
    starts: Vec<u32>,
    fps: Vec<u8>,
}

impl FuseBuilder {
    /// Creates an empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a hash. Duplicates are fine.
    #[inline]
    pub fn add(&mut self, h: u64) {
        if self.recent.is_empty() {
            self.recent.resize(RECENT, 0);
        }
        if let Some(r) = self.recent.get_mut(h as usize % RECENT) {
            // 0 marks an empty place, so that hash is always kept.
            if *r == h && h != 0 {
                return;
            }
            *r = h;
        }
        self.keys.push(h);
    }

    /// Hashes added since the last build (with some duplicates).
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True if nothing was added.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Drops the added hashes.
    pub fn clear(&mut self) {
        self.keys.clear();
        self.recent.fill(0);
    }

    /// Distinct hashes added so far, sorted (dedups in place).
    pub fn distinct(&mut self) -> &[u64] {
        self.keys.sort_unstable();
        self.keys.dedup();
        &self.keys
    }

    /// Appends the encoded set of the added hashes to `out` (see
    /// [`HashSet`]) and clears them. Never fails: a set that cannot be
    /// built is stored as [`HashSet::Any`].
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        self.keys.sort_unstable();
        self.keys.dedup();
        let r = if self.keys.len() <= EXACT_MAX {
            out.push(SET_EXACT);
            varint::put_u64(out, self.keys.len() as u64);
            for k in &self.keys {
                out.extend_from_slice(&k.to_le_bytes());
            }
            Ok(())
        } else {
            let tag = out.len();
            out.push(SET_FUSE);
            out.extend_from_slice(&[0; 4]);
            if self.build(out).is_ok() {
                let len = (out.len() - tag - 5) as u32;
                if let Some(d) = out.get_mut(tag + 1..tag + 5) {
                    d.copy_from_slice(&len.to_le_bytes());
                }
            } else {
                // Too many keys, or no filter after every try: store a set
                // that matches everything. Lookups lose pruning, never rows.
                out.truncate(tag);
                out.push(SET_ANY);
            }
            Ok(())
        };
        self.clear();
        r
    }

    /// Appends a fuse filter of the (sorted, distinct) keys.
    fn build(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let size = self.keys.len();
        if size > MAX_KEYS {
            return Err(Error::TooLarge("filter keys"));
        }
        let mut shape = Shape::of(size);
        let Self { keys, order, count, xors, alone, found, starts, fps, .. } = self;
        order.clear();
        order.resize(size + 1, 0);
        found.clear();
        found.resize(size, 0);
        let mut seed = 0x726b_2b9d_438b_9d4du64;
        for t in 0..TRIES {
            // A few sizes peel poorly with the standard shape (few long
            // segments): every GROW_EVERY failed tries, add a segment.
            if t > 0 && t % GROW_EVERY == 0 {
                shape = shape.grown();
            }
            let alen = shape.array_length as usize;
            let segment_count = shape.segment_count_length / shape.segment_length.max(1);
            let mut block_bits = 1u32;
            while (1u32 << block_bits) < segment_count {
                block_bits += 1;
            }
            let blocks = 1usize << block_bits;
            alone.clear();
            alone.resize(alen, 0);
            seed = murmur(seed.wrapping_add(0x9E37_79B9_7F4A_7C15));
            count.clear();
            count.resize(alen, 0);
            xors.clear();
            xors.resize(alen, 0);
            order.fill(0);
            if let Some(last) = order.get_mut(size) {
                *last = 1;
            }
            starts.clear();
            starts.extend((0..blocks).map(|i| ((i as u64 * size as u64) >> block_bits) as u32));
            for &k in keys.iter() {
                let h = murmur(k.wrapping_add(seed));
                let mut seg = (h >> (64 - block_bits)) as usize;
                loop {
                    let at = *starts.get(seg).ok_or(Error::Corrupt("fuse block"))? as usize;
                    if order.get(at).copied().ok_or(Error::Corrupt("fuse order"))? == 0 {
                        break;
                    }
                    seg = (seg + 1) & (blocks - 1);
                }
                let at = starts.get_mut(seg).ok_or(Error::Corrupt("fuse block"))?;
                if let Some(o) = order.get_mut(*at as usize) {
                    *o = h;
                }
                *at += 1;
            }
            let mut overflow = false;
            for &h in order.iter().take(size) {
                for (j, s) in shape.slots(h).into_iter().enumerate() {
                    let (Some(c), Some(x)) = (count.get_mut(s as usize), xors.get_mut(s as usize)) else {
                        return Err(Error::Corrupt("fuse slot"));
                    };
                    *c = c.wrapping_add(4);
                    *c ^= j as u8;
                    *x ^= h;
                    overflow |= *c < 4;
                }
            }
            if overflow {
                continue;
            }
            let mut q = 0usize;
            for i in 0..alen {
                if let Some(a) = alone.get_mut(q) {
                    *a = i as u32;
                }
                if count.get(i).is_some_and(|c| c >> 2 == 1) {
                    q += 1;
                }
            }
            let mut stack = 0usize;
            while q > 0 {
                q -= 1;
                let idx = *alone.get(q).ok_or(Error::Corrupt("fuse queue"))? as usize;
                let c = *count.get(idx).ok_or(Error::Corrupt("fuse slot"))?;
                if c >> 2 != 1 {
                    continue;
                }
                let h = *xors.get(idx).ok_or(Error::Corrupt("fuse slot"))?;
                let f = c & 3;
                if let (Some(fo), Some(o)) = (found.get_mut(stack), order.get_mut(stack)) {
                    *fo = f;
                    *o = h;
                }
                stack += 1;
                let s = shape.slots(h);
                let ring = [s[0], s[1], s[2], s[0], s[1]];
                for step in 1..3u8 {
                    let other = *ring.get(usize::from(f + step)).ok_or(Error::Corrupt("fuse ring"))? as usize;
                    if let Some(a) = alone.get_mut(q) {
                        *a = other as u32;
                    }
                    let (Some(oc), Some(ox)) = (count.get_mut(other), xors.get_mut(other)) else {
                        return Err(Error::Corrupt("fuse slot"));
                    };
                    if *oc >> 2 == 2 {
                        q += 1;
                    }
                    *oc = oc.wrapping_sub(4);
                    *oc ^= (f + step) % 3;
                    *ox ^= h;
                }
            }
            if stack != size {
                continue;
            }
            fps.clear();
            fps.resize(alen, 0);
            for i in (0..size).rev() {
                let (Some(&h), Some(&f)) = (order.get(i), found.get(i)) else {
                    return Err(Error::Corrupt("fuse stack"));
                };
                let s = shape.slots(h);
                let ring = [s[0], s[1], s[2], s[0], s[1]];
                let at = |k: u8| ring.get(usize::from(f + k)).copied().unwrap_or(0) as usize;
                let v = fingerprint(h)
                    ^ fps.get(at(1)).copied().unwrap_or(0)
                    ^ fps.get(at(2)).copied().unwrap_or(0);
                if let Some(d) = fps.get_mut(at(0)) {
                    *d = v;
                }
            }
            out.extend_from_slice(&seed.to_le_bytes());
            out.extend_from_slice(&shape.segment_length.to_le_bytes());
            out.extend_from_slice(&shape.segment_count_length.to_le_bytes());
            out.extend_from_slice(fps);
            return Ok(());
        }
        Err(Error::Corrupt("fuse filter construction failed"))
    }
}

const SET_EXACT: u8 = 0;
const SET_FUSE: u8 = 1;
const SET_ANY: u8 = 2;

/// An encoded set of hashes, read in place.
///
/// ```text
/// exact: 0 u8 | count varint | hash u64*  (sorted)
/// fuse:  1 u8 | len u32 | filter
/// any:   2 u8                      (matches every hash)
/// ```
#[derive(Debug, Clone, Copy)]
pub enum HashSet<'a> {
    /// Sorted distinct hashes.
    Exact(&'a [u8]),
    /// A binary fuse filter.
    Fuse {
        /// Hash seed.
        seed: u64,
        /// Segment length (a power of two).
        segment_length: u32,
        /// Segment count times segment length.
        segment_count_length: u32,
        /// One byte per slot.
        fps: &'a [u8],
    },
    /// Matches every hash (stored when no filter could be built).
    Any,
}

impl<'a> HashSet<'a> {
    /// Reads a set from `c`, checking its shape.
    pub fn read(c: &mut Cursor<'a>) -> Result<Self> {
        match c.u8()? {
            SET_EXACT => {
                let n = c.varint_len(EXACT_MAX)?;
                Ok(HashSet::Exact(c.bytes(n * 8)?))
            }
            SET_FUSE => {
                let len = c.u32()? as usize;
                let b = c.bytes(len)?;
                let mut f = Cursor::new(b);
                let seed = f.u64()?;
                let segment_length = f.u32()?;
                let segment_count_length = f.u32()?;
                let fps = f.remaining();
                let ok = segment_length.is_power_of_two()
                    && segment_count_length > 0
                    && segment_count_length % segment_length == 0
                    && u64::from(segment_count_length) + 2 * u64::from(segment_length) == fps.len() as u64;
                if !ok || len < HEADER {
                    return Err(Error::Corrupt("fuse filter shape"));
                }
                Ok(HashSet::Fuse { seed, segment_length, segment_count_length, fps })
            }
            SET_ANY => Ok(HashSet::Any),
            _ => Err(Error::Corrupt("unknown hash set kind")),
        }
    }

    /// Whether `h` may be in the set (never false for a member).
    #[inline]
    pub fn contains(&self, h: u64) -> bool {
        match *self {
            HashSet::Exact(b) => {
                let (chunks, _) = b.as_chunks::<8>();
                chunks.binary_search_by(|c| u64::from_le_bytes(*c).cmp(&h)).is_ok()
            }
            HashSet::Fuse { seed, segment_length, segment_count_length, fps } => {
                let x = murmur(h.wrapping_add(seed));
                let shape = Shape { segment_length, segment_count_length, array_length: 0 };
                let [a, b, c] = shape.slots(x);
                let get = |i: u32| fps.get(i as usize).copied().unwrap_or(0);
                fingerprint(x) ^ get(a) ^ get(b) ^ get(c) == 0
            }
            HashSet::Any => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn build(keys: &[u64]) -> Vec<u8> {
        let mut b = FuseBuilder::new();
        for &k in keys {
            b.add(k);
        }
        let mut out = Vec::new();
        b.finish(&mut out).unwrap();
        out
    }

    #[test]
    fn no_false_negatives_and_few_false_positives() {
        for n in [0usize, 1, 2, 3, 16, 17, 100, 1000, 10_000, 200_000] {
            let keys: Vec<u64> = (0..n as u64).map(|i| murmur(i * 7 + 1)).collect();
            let enc = build(&keys);
            let set = HashSet::read(&mut Cursor::new(&enc)).unwrap();
            for &k in &keys {
                assert!(set.contains(k), "n {n}");
            }
            let fp = (0..100_000u64).filter(|i| set.contains(murmur(i ^ 0xdead_beef_0000) | 1)).count();
            if n > EXACT_MAX {
                assert!(fp < 700, "n {n}: {fp} false positives in 100k");
                let bits = (enc.len() * 8) as f64 / n as f64;
                assert!(
                    n < 1000 || bits < if n >= 100_000 { 10.0 } else { 12.5 },
                    "n {n}: {bits} bits per key"
                );
            } else {
                assert!(fp < 2, "n {n}");
            }
        }
    }

    /// Sizes just past a segment length doubling (11.5k keys: 12 segments
    /// of 1024) failed to peel for some key sets with the standard shape,
    /// which broke compaction. Every set must build.
    #[test]
    fn hard_sizes_always_build() {
        let mut b = FuseBuilder::new();
        let mut x = 1u64;
        let mut out = Vec::new();
        let sizes = (11_400..11_620).step_by(20).chain((17..40_000).step_by(997));
        for n in sizes {
            for _ in 0..8 {
                let start = x;
                for _ in 0..n {
                    x = x.wrapping_add(1);
                    b.add(murmur(x));
                }
                out.clear();
                b.finish(&mut out).unwrap();
                let set = HashSet::read(&mut Cursor::new(&out)).unwrap();
                assert!((start + 1..=x).all(|k| set.contains(murmur(k))), "size {n}");
            }
        }
    }

    #[test]
    fn any_set_matches_everything() {
        let set = HashSet::read(&mut Cursor::new(&[2])).unwrap();
        assert!(set.contains(0) && set.contains(u64::MAX));
    }

    #[test]
    fn duplicates_are_fine() {
        let keys: Vec<u64> = (0..5000u64).map(|i| murmur(i % 700)).collect();
        let enc = build(&keys);
        let set = HashSet::read(&mut Cursor::new(&enc)).unwrap();
        assert!(keys.iter().all(|&k| set.contains(k)));
    }

    proptest! {
        #[test]
        fn members_always_found(keys in proptest::collection::vec(any::<u64>(), 0..3000)) {
            let enc = build(&keys);
            let set = HashSet::read(&mut Cursor::new(&enc)).unwrap();
            for &k in &keys {
                prop_assert!(set.contains(k));
            }
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200), probe: u64) {
            if let Ok(set) = HashSet::read(&mut Cursor::new(&bytes)) {
                let _ = set.contains(probe);
            }
        }
    }
}
