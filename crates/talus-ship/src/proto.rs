//! Messages and framing.
//!
//! Every message travels as `[body length u32][crc32c of body u32][body]`,
//! little-endian, and the body starts with a type byte:
//!
//! | Type | Direction | Body after the type byte |
//! |---|---|---|
//! | 1 `Hello` | node → hub | version u16, token (u16 length + bytes), node id (u16 length + bytes), incarnation u64, shards u32 |
//! | 2 `Welcome` | hub → node | shards u32, then per shard the position the hub has everything before: segment u64, offset u64 |
//! | 3 `Frames` | node → hub | shard u32, end segment u64, end offset u64, skipped u8, codec u8, raw length u32, data |
//! | 4 `Ack` | hub → node | shard u32, segment u64, offset u64 |
//! | 5 `Error` | hub → node | code u8, message (u16 length + bytes) |
//!
//! `Frames` data, after decompression (codec 0 none, 1 LZ4 block), is a
//! run of log records exactly as the node's write-ahead log holds them:
//! `[segment u64][offset u64][length u32][payload]`. The hub appends the
//! payloads without parsing them twice.

use std::io::{self, Read, Write};

use talus_wal::Lsn;

/// Protocol version this crate speaks.
pub const VERSION: u16 = 1;
/// Largest message body, in bytes.
pub const MAX_MESSAGE: usize = 64 << 20;
/// Longest node id, in bytes.
pub const MAX_NODE: usize = 255;
/// Longest token, in bytes.
pub const MAX_TOKEN: usize = 4096;
/// Bytes of a record header inside `Frames` data.
pub const FRAME_HEADER: usize = 8 + 8 + 4;

const T_HELLO: u8 = 1;
const T_WELCOME: u8 = 2;
const T_FRAMES: u8 = 3;
const T_ACK: u8 = 4;
const T_ERROR: u8 = 5;

/// Codec of `Frames` data.
const CODEC_NONE: u8 = 0;
const CODEC_LZ4: u8 = 1;
/// Data smaller than this is sent uncompressed.
const COMPRESS_MIN: usize = 4 << 10;

/// Error codes a hub sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// The token is wrong.
    Unauthorized = 1,
    /// The message was malformed or out of order.
    BadRequest = 2,
    /// The hub could not store the data; retry later.
    Unavailable = 3,
    /// The protocol version is not supported.
    Version = 4,
}

impl ErrorCode {
    fn from_u8(b: u8) -> Self {
        match b {
            1 => ErrorCode::Unauthorized,
            2 => ErrorCode::BadRequest,
            4 => ErrorCode::Version,
            _ => ErrorCode::Unavailable,
        }
    }

    /// The `io::ErrorKind` a node sees for this code.
    pub fn kind(self) -> io::ErrorKind {
        match self {
            ErrorCode::Unauthorized => io::ErrorKind::PermissionDenied,
            ErrorCode::BadRequest | ErrorCode::Version => io::ErrorKind::InvalidData,
            ErrorCode::Unavailable => io::ErrorKind::Other,
        }
    }
}

/// A decoded message. Byte slices borrow the receive buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// A node introduces itself.
    Hello {
        /// Protocol version.
        version: u16,
        /// Shared secret.
        token: &'a [u8],
        /// Node id.
        node: &'a [u8],
        /// Random number fixed when the node's database was created. A new
        /// one means the node's log started over, so the hub forgets its
        /// old checkpoints for the node.
        incarnation: u64,
        /// Shards (write-ahead logs) the node has.
        shards: u32,
    },
    /// The hub's checkpoints for the node, one per shard.
    Welcome {
        /// Per shard: the hub has every record before this position.
        checkpoints: Vec<Lsn>,
    },
    /// Records of one shard.
    Frames {
        /// Shard.
        shard: u32,
        /// Position just after the last record.
        end: Lsn,
        /// Records before the first one were lost on the node.
        skipped: bool,
        /// Codec byte.
        codec: u8,
        /// Length of the data after decompression.
        raw_len: u32,
        /// Data as sent.
        data: &'a [u8],
    },
    /// The hub has stored every record of `shard` before `end`.
    Ack {
        /// Shard.
        shard: u32,
        /// Position.
        end: Lsn,
    },
    /// The hub refused the last message.
    Error {
        /// What went wrong.
        code: ErrorCode,
        /// Detail for logs.
        message: &'a [u8],
    },
}

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(bad("message too short"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn arr<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> io::Result<u8> {
        let [b] = self.arr::<1>()?;
        Ok(b)
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn lsn(&mut self) -> io::Result<Lsn> {
        Ok(Lsn { segment: self.u64()?, offset: self.u64()? })
    }
    fn short_bytes(&mut self, max: usize) -> io::Result<&'a [u8]> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(bad("field too long"));
        }
        self.take(n)
    }
}

fn put_lsn(out: &mut Vec<u8>, l: Lsn) {
    out.extend_from_slice(&l.segment.to_le_bytes());
    out.extend_from_slice(&l.offset.to_le_bytes());
}

fn put_short(out: &mut Vec<u8>, b: &[u8], max: usize) -> io::Result<()> {
    if b.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "field too long"));
    }
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

impl<'a> Message<'a> {
    /// Encodes the message body (without the length and checksum).
    pub fn encode(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Message::Hello { version, token, node, incarnation, shards } => {
                out.push(T_HELLO);
                out.extend_from_slice(&version.to_le_bytes());
                put_short(out, token, MAX_TOKEN)?;
                put_short(out, node, MAX_NODE)?;
                out.extend_from_slice(&incarnation.to_le_bytes());
                out.extend_from_slice(&shards.to_le_bytes());
            }
            Message::Welcome { checkpoints } => {
                out.push(T_WELCOME);
                let n = u32::try_from(checkpoints.len())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many shards"))?;
                out.extend_from_slice(&n.to_le_bytes());
                for &c in checkpoints {
                    put_lsn(out, c);
                }
            }
            Message::Frames { shard, end, skipped, codec, raw_len, data } => {
                out.push(T_FRAMES);
                out.extend_from_slice(&shard.to_le_bytes());
                put_lsn(out, *end);
                out.push(u8::from(*skipped));
                out.push(*codec);
                out.extend_from_slice(&raw_len.to_le_bytes());
                out.extend_from_slice(data);
            }
            Message::Ack { shard, end } => {
                out.push(T_ACK);
                out.extend_from_slice(&shard.to_le_bytes());
                put_lsn(out, *end);
            }
            Message::Error { code, message } => {
                out.push(T_ERROR);
                out.push(*code as u8);
                let m = message.get(..message.len().min(1024)).unwrap_or_default();
                put_short(out, m, 1024)?;
            }
        }
        Ok(())
    }

    /// Decodes a message body.
    pub fn decode(body: &'a [u8]) -> io::Result<Self> {
        let mut r = Reader(body);
        let m = match r.u8()? {
            T_HELLO => Message::Hello {
                version: r.u16()?,
                token: r.short_bytes(MAX_TOKEN)?,
                node: r.short_bytes(MAX_NODE)?,
                incarnation: r.u64()?,
                shards: r.u32()?,
            },
            T_WELCOME => {
                let n = r.u32()? as usize;
                if n > 4096 {
                    return Err(bad("too many shards"));
                }
                let mut checkpoints = Vec::with_capacity(n);
                for _ in 0..n {
                    checkpoints.push(r.lsn()?);
                }
                Message::Welcome { checkpoints }
            }
            T_FRAMES => {
                let shard = r.u32()?;
                let end = r.lsn()?;
                let skipped = r.u8()? != 0;
                let codec = r.u8()?;
                let raw_len = r.u32()?;
                let data = r.take(r.0.len())?;
                Message::Frames { shard, end, skipped, codec, raw_len, data }
            }
            T_ACK => Message::Ack { shard: r.u32()?, end: r.lsn()? },
            T_ERROR => Message::Error { code: ErrorCode::from_u8(r.u8()?), message: r.short_bytes(1024)? },
            _ => return Err(bad("unknown message type")),
        };
        if !r.0.is_empty() {
            return Err(bad("trailing bytes in message"));
        }
        Ok(m)
    }
}

/// Writes one framed message. `scratch` is reused between calls.
pub fn write_message(w: &mut impl Write, m: &Message<'_>, scratch: &mut Vec<u8>) -> io::Result<()> {
    scratch.clear();
    scratch.extend_from_slice(&[0u8; 8]);
    m.encode(scratch)?;
    let body = scratch.get(8..).unwrap_or_default();
    if body.len() > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "message too large"));
    }
    let len = (body.len() as u32).to_le_bytes();
    let crc = bytesum::crc32c(body).to_le_bytes();
    if let Some(h) = scratch.get_mut(..4) {
        h.copy_from_slice(&len);
    }
    if let Some(h) = scratch.get_mut(4..8) {
        h.copy_from_slice(&crc);
    }
    w.write_all(scratch)?;
    w.flush()
}

/// Reads one framed message into `buf` and decodes it.
pub fn read_message<'b>(r: &mut impl Read, buf: &'b mut Vec<u8>) -> io::Result<Message<'b>> {
    let mut h = [0u8; 8];
    r.read_exact(&mut h)?;
    let [l0, l1, l2, l3, c0, c1, c2, c3] = h;
    let len = [l0, l1, l2, l3];
    let crc = [c0, c1, c2, c3];
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(bad("message length"));
    }
    buf.clear();
    buf.resize(len, 0);
    r.read_exact(buf)?;
    if bytesum::crc32c(buf) != u32::from_le_bytes(crc) {
        return Err(bad("message checksum"));
    }
    Message::decode(buf)
}

/// Records of one shard to send in one `Frames` message. Reuse it: `clear`
/// keeps its memory.
#[derive(Debug, Default, Clone)]
pub struct Frames {
    shard: u32,
    data: Vec<u8>,
    end: Lsn,
    records: u64,
    skipped: bool,
}

impl Frames {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Empties the set and sets its shard.
    pub fn reset(&mut self, shard: u32) {
        self.shard = shard;
        self.data.clear();
        self.end = Lsn::default();
        self.records = 0;
        self.skipped = false;
    }

    /// Adds the log record at `at`.
    pub fn push(&mut self, at: Lsn, payload: &[u8]) {
        self.data.extend_from_slice(&at.segment.to_le_bytes());
        self.data.extend_from_slice(&at.offset.to_le_bytes());
        self.data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        self.data.extend_from_slice(payload);
        self.end = Lsn {
            segment: at.segment,
            offset: at.offset + (talus_wal::RECORD_HEADER_LEN + payload.len()) as u64,
        };
        self.records += 1;
    }

    /// Marks that records before these were lost on the node.
    pub fn set_skipped(&mut self) {
        self.skipped = true;
    }

    /// Sets the position the hub may acknowledge, when it is past the last
    /// record (the reader moved on to a later segment).
    pub fn set_end(&mut self, end: Lsn) {
        self.end = self.end.max(end);
    }

    /// Shard.
    pub fn shard(&self) -> u32 {
        self.shard
    }

    /// Position after the last record.
    pub fn end(&self) -> Lsn {
        self.end
    }

    /// Number of records.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Bytes of record data (headers included).
    pub fn bytes(&self) -> usize {
        self.data.len()
    }

    /// True if there are no records.
    pub fn is_empty(&self) -> bool {
        self.records == 0
    }

    /// True if records before these were lost.
    pub fn skipped(&self) -> bool {
        self.skipped
    }

    /// Encodes as a message, compressing into `scratch` when worth it.
    pub fn message<'a>(&'a self, scratch: &'a mut Vec<u8>) -> io::Result<Message<'a>> {
        let raw_len = u32::try_from(self.data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frames too large"))?;
        let (codec, data): (u8, &[u8]) = if self.data.len() >= COMPRESS_MIN {
            let bound = lz4::block::compress_bound(self.data.len())?;
            scratch.clear();
            scratch.resize(bound, 0);
            let n = lz4::block::compress_to_buffer(&self.data, None, false, scratch)?;
            scratch.truncate(n);
            if n < self.data.len() {
                (CODEC_LZ4, scratch.as_slice())
            } else {
                (CODEC_NONE, self.data.as_slice())
            }
        } else {
            (CODEC_NONE, self.data.as_slice())
        };
        Ok(Message::Frames { shard: self.shard, end: self.end, skipped: self.skipped, codec, raw_len, data })
    }
}

/// Decompresses `Frames` data (into `scratch` if needed) and calls `f` for
/// each record: its position on the node and its payload.
pub fn for_each_frame(
    codec: u8,
    raw_len: u32,
    data: &[u8],
    scratch: &mut Vec<u8>,
    mut f: impl FnMut(Lsn, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let raw: &[u8] = match codec {
        CODEC_NONE => {
            if data.len() != raw_len as usize {
                return Err(bad("frames length"));
            }
            data
        }
        CODEC_LZ4 => {
            if raw_len as usize > MAX_MESSAGE {
                return Err(bad("frames length"));
            }
            scratch.clear();
            scratch.resize(raw_len as usize, 0);
            let size = i32::try_from(raw_len).map_err(|_| bad("frames length"))?;
            let n = lz4::block::decompress_to_buffer(data, Some(size), scratch)
                .map_err(|_| bad("frames data"))?;
            if n != raw_len as usize {
                return Err(bad("frames length"));
            }
            scratch.as_slice()
        }
        _ => return Err(bad("unknown codec")),
    };
    let mut r = Reader(raw);
    while !r.0.is_empty() {
        let at = r.lsn()?;
        let n = r.u32()? as usize;
        let payload = r.take(n)?;
        if payload.is_empty() {
            return Err(bad("empty record"));
        }
        f(at, payload)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(m: &Message<'_>) {
        let mut wire = Vec::new();
        let mut scratch = Vec::new();
        write_message(&mut wire, m, &mut scratch).unwrap();
        let mut buf = Vec::new();
        let got = read_message(&mut &wire[..], &mut buf).unwrap();
        assert_eq!(&got, m);
        // Any truncation or bit flip is an error, never a panic.
        for cut in 0..wire.len() {
            assert!(read_message(&mut &wire[..cut], &mut Vec::new()).is_err());
        }
        for i in 0..wire.len() {
            let mut w = wire.clone();
            w[i] ^= 0x40;
            let _ = read_message(&mut &w[..], &mut Vec::new());
        }
    }

    #[test]
    fn messages_round_trip() {
        round_trip(&Message::Hello {
            version: VERSION,
            token: b"secret",
            node: b"edge-7",
            incarnation: 99,
            shards: 4,
        });
        round_trip(&Message::Welcome { checkpoints: vec![Lsn::default(), Lsn { segment: 3, offset: 4096 }] });
        round_trip(&Message::Ack { shard: 2, end: Lsn { segment: 9, offset: 77 } });
        round_trip(&Message::Error { code: ErrorCode::Unauthorized, message: b"bad token" });
        round_trip(&Message::Frames {
            shard: 1,
            end: Lsn { segment: 1, offset: 100 },
            skipped: true,
            codec: CODEC_NONE,
            raw_len: 3,
            data: b"abc",
        });
    }

    #[test]
    fn frames_compress_and_decode() {
        for size in [10usize, 100_000] {
            let mut f = Frames::new();
            f.reset(3);
            let mut want = Vec::new();
            let mut at = Lsn { segment: 2, offset: 32 };
            for i in 0..50u32 {
                let p = format!("row {i} {}", "z".repeat(size / 50)).into_bytes();
                f.push(at, &p);
                want.push((at, p.clone()));
                at.offset += (8 + p.len()) as u64;
            }
            assert_eq!(f.end(), at);
            let mut scratch = Vec::new();
            let m = f.message(&mut scratch).unwrap();
            let Message::Frames { shard, end, codec, raw_len, data, .. } = m else { panic!() };
            assert_eq!((shard, end), (3, at));
            assert_eq!(codec == CODEC_LZ4, size > 10);
            let mut got = Vec::new();
            for_each_frame(codec, raw_len, data, &mut Vec::new(), |a, p| {
                got.push((a, p.to_vec()));
                Ok(())
            })
            .unwrap();
            assert_eq!(got, want);
            assert!(for_each_frame(codec, raw_len + 1, data, &mut Vec::new(), |_, _| Ok(())).is_err());
        }
    }
}
