//! Byte-string column (log bodies): lengths + concatenated bytes, compressed.
//!
//! Layout: `[codec u8][lengths: integer column][raw_len varint]
//! [compressed_len varint][compressed bytes]`.

use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::intcol;
use crate::varint;

/// Upper bound on the uncompressed bytes in one column (guards decoders
/// against huge allocations from corrupt lengths).
pub const MAX_RAW_BYTES: usize = 256 << 20;

/// Compression codec for a byte column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// Stored as is.
    None,
    /// LZ4 block format: fastest, used for the hot tier.
    Lz4,
    /// zstd at the given level: smaller, used for the cold tier.
    Zstd(i32),
}

impl Codec {
    fn tag(self) -> u8 {
        match self {
            Codec::None => 0,
            Codec::Lz4 => 1,
            Codec::Zstd(_) => 2,
        }
    }
}

/// Reusable compression state: zstd contexts and an output buffer. Keep one
/// per thread so compression does not allocate after warm-up.
#[derive(Default)]
pub struct Codecs {
    zc: Option<(i32, zstd::bulk::Compressor<'static>)>,
    zd: Option<zstd::bulk::Decompressor<'static>>,
    buf: Vec<u8>,
}

impl core::fmt::Debug for Codecs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Codecs").finish_non_exhaustive()
    }
}

impl Codecs {
    /// Creates empty state; contexts are created on first use.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn compress<'a>(&'a mut self, codec: Codec, data: &'a [u8]) -> Result<&'a [u8]> {
        match codec {
            Codec::None => Ok(data),
            Codec::Lz4 => {
                // The C library keeps its hash table on the stack, so this
                // does not allocate.
                let max = lz4::block::compress_bound(data.len()).map_err(|_| Error::Compression)?;
                self.buf.resize(max, 0);
                let n = lz4::block::compress_to_buffer(data, None, false, &mut self.buf)
                    .map_err(|_| Error::Compression)?;
                self.buf.get(..n).ok_or(Error::Compression)
            }
            Codec::Zstd(level) => {
                let c = match &mut self.zc {
                    Some((l, c)) if *l == level => c,
                    slot => {
                        let c = zstd::bulk::Compressor::new(level).map_err(|_| Error::Compression)?;
                        &mut slot.insert((level, c)).1
                    }
                };
                self.buf.clear();
                self.buf.reserve(zstd::zstd_safe::compress_bound(data.len()));
                let n = c.compress_to_buffer(data, &mut self.buf).map_err(|_| Error::Compression)?;
                self.buf.get(..n).ok_or(Error::Compression)
            }
        }
    }

    pub(crate) fn decompress(
        &mut self,
        tag: u8,
        src: &[u8],
        raw_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        out.clear();
        match tag {
            0 => {
                if src.len() != raw_len {
                    return Err(Error::Corrupt("stored length mismatch"));
                }
                out.extend_from_slice(src);
            }
            1 => {
                out.resize(raw_len, 0);
                let size = i32::try_from(raw_len).map_err(|_| Error::Corrupt("lz4 length"))?;
                let n = lz4::block::decompress_to_buffer(src, Some(size), out)
                    .map_err(|_| Error::Corrupt("lz4 data"))?;
                if n != raw_len {
                    return Err(Error::Corrupt("lz4 length mismatch"));
                }
            }
            2 => {
                let d = match &mut self.zd {
                    Some(d) => d,
                    slot => slot.insert(zstd::bulk::Decompressor::new().map_err(|_| Error::Compression)?),
                };
                out.reserve(raw_len);
                let n = d.decompress_to_buffer(src, out).map_err(|_| Error::Corrupt("zstd data"))?;
                if n != raw_len {
                    return Err(Error::Corrupt("zstd length mismatch"));
                }
            }
            _ => return Err(Error::Corrupt("unknown codec")),
        }
        Ok(())
    }
}

/// Appends a byte column made of `lens` (one length per row) and `data` (all
/// rows concatenated).
pub fn encode(lens: &[u64], data: &[u8], codec: Codec, codecs: &mut Codecs, out: &mut Vec<u8>) -> Result<()> {
    if data.len() > MAX_RAW_BYTES {
        return Err(Error::TooLarge("byte column"));
    }
    out.push(codec.tag());
    intcol::encode(lens, out);
    varint::put_u64(out, data.len() as u64);
    let comp = codecs.compress(codec, data)?;
    varint::put_u64(out, comp.len() as u64);
    out.extend_from_slice(comp);
    Ok(())
}

/// Appends `data` alone, whose length the reader knows
/// (see [`decode_bytes`]): `codec u8 | compressed_len varint | bytes`.
pub(crate) fn encode_bytes(data: &[u8], codec: Codec, codecs: &mut Codecs, out: &mut Vec<u8>) -> Result<()> {
    if data.len() > MAX_RAW_BYTES {
        return Err(Error::TooLarge("byte column"));
    }
    out.push(codec.tag());
    let comp = codecs.compress(codec, data)?;
    varint::put_u64(out, comp.len() as u64);
    out.extend_from_slice(comp);
    Ok(())
}

/// Reads `len` bytes written by [`encode_bytes`] into `data`.
pub(crate) fn decode_bytes(
    cur: &mut Cursor<'_>,
    len: usize,
    codecs: &mut Codecs,
    data: &mut Vec<u8>,
) -> Result<()> {
    let tag = cur.u8()?;
    let comp_len = cur.varint_len(cur.remaining().len())?;
    codecs.decompress(tag, cur.bytes(comp_len)?, len, data)
}

/// Decodes a byte column of `count` rows into `lens` and `data`.
pub fn decode(
    cur: &mut Cursor<'_>,
    count: usize,
    codecs: &mut Codecs,
    lens: &mut Vec<u64>,
    data: &mut Vec<u8>,
) -> Result<()> {
    let tag = cur.u8()?;
    intcol::decode(cur, count, lens)?;
    let raw = cur.varint_len(MAX_RAW_BYTES)?;
    let total =
        lens.iter().try_fold(0u64, |acc, &l| acc.checked_add(l)).ok_or(Error::Corrupt("length overflow"))?;
    if total != raw as u64 {
        return Err(Error::Corrupt("row lengths do not match column size"));
    }
    let comp_len = cur.varint_len(cur.remaining().len())?;
    let comp = cur.bytes(comp_len)?;
    codecs.decompress(tag, comp, raw, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn check(rows: &[Vec<u8>], codec: Codec) {
        let lens: Vec<u64> = rows.iter().map(|r| r.len() as u64).collect();
        let data: Vec<u8> = rows.concat();
        let mut codecs = Codecs::new();
        let mut out = Vec::new();
        encode(&lens, &data, codec, &mut codecs, &mut out).unwrap();
        let (mut l2, mut d2) = (Vec::new(), Vec::new());
        let mut c = Cursor::new(&out);
        decode(&mut c, rows.len(), &mut codecs, &mut l2, &mut d2).unwrap();
        assert!(c.is_empty());
        assert_eq!(l2, lens);
        assert_eq!(d2, data);
    }

    proptest! {
        #[test]
        fn round_trip(rows in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..200)) {
            for codec in [Codec::None, Codec::Lz4, Codec::Zstd(1), Codec::Zstd(9)] {
                check(&rows, codec);
            }
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400), n in 0usize..300) {
            let mut codecs = Codecs::new();
            let (mut l, mut d) = (Vec::new(), Vec::new());
            let _ = decode(&mut Cursor::new(&bytes), n, &mut codecs, &mut l, &mut d);
        }
    }
}
