//! Following a live log: reading records as writers add them, for shipping
//! them to another node (DESIGN.md 13.5).

use std::path::{Path, PathBuf};

use talus_env::{Env, File, OpenMode};

use crate::error::{Error, Result};
use crate::format::{self, HEADER_LEN, RECORD_HEADER_LEN};
use crate::writer::{Lsn, scan_dir};

/// Bytes read from a segment at a time.
const CHUNK: usize = 1 << 20;

/// What one [`Tail::read`] call found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TailRead {
    /// Records passed to the callback.
    pub records: u64,
    /// Payload bytes passed to the callback.
    pub bytes: u64,
    /// True if the position had to skip records that are gone (their
    /// segments were released before they were read).
    pub skipped: bool,
}

/// A reader that follows a log while it is written.
///
/// It reads only records that writers have written to the segment file
/// (not ones still in the writer's buffer), checks each one's checksum, and
/// moves to the next segment once the current one is finished. A record
/// that is half written looks invalid and is read on a later call. Reading
/// never blocks writers: it uses its own file handles and positioned reads.
///
/// The caller must not release segments at or after [`Tail::position`]
/// while it is reading them; a released segment is reported through
/// [`TailRead::skipped`].
pub struct Tail<E: Env> {
    env: E,
    dir: PathBuf,
    pos: Lsn,
    open: Option<(u64, E::File)>,
    buf: Vec<u8>,
}

impl<E: Env> core::fmt::Debug for Tail<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tail").field("dir", &self.dir).field("pos", &self.pos).finish_non_exhaustive()
    }
}

impl<E: Env> Tail<E> {
    /// A reader of the log in `dir` that starts at `from`. A position before
    /// the oldest segment starts at the oldest record still present.
    pub fn new(env: E, dir: &Path, from: Lsn) -> Self {
        Self { env, dir: dir.to_path_buf(), pos: from, open: None, buf: Vec::new() }
    }

    /// Position of the next record to read.
    pub fn position(&self) -> Lsn {
        self.pos
    }

    /// Moves the reader to `to`.
    pub fn seek(&mut self, to: Lsn) {
        if to != self.pos {
            self.pos = to;
            if self.open.as_ref().is_some_and(|(s, _)| *s != to.segment) {
                self.open = None;
            }
        }
    }

    /// Calls `f` for records at the position, in order, until about
    /// `max_bytes` of payload have been passed or no more records are
    /// written yet. Each call gets the record's position and payload; the
    /// position after it is `at.offset + RECORD_HEADER_LEN + payload.len()`.
    pub fn read(&mut self, max_bytes: usize, mut f: impl FnMut(Lsn, &[u8])) -> Result<TailRead> {
        let mut out = TailRead::default();
        let mut rechecked = false;
        loop {
            if !self.ensure_open(&mut out)? {
                return Ok(out);
            }
            let before = out.records;
            self.read_segment(max_bytes, &mut out, &mut f)?;
            if out.bytes as usize >= max_bytes {
                return Ok(out);
            }
            if out.records != before {
                rechecked = false;
                continue;
            }
            // Nothing valid at the position. If a newer segment exists, this
            // one is finished: the writer writes and syncs every record of a
            // segment before it creates the next. Read once more first, since
            // a record may have been completed after the read above.
            let Some(next) = self.next_segment()? else { return Ok(out) };
            if !rechecked {
                rechecked = true;
                continue;
            }
            rechecked = false;
            self.pos = Lsn { segment: next, offset: HEADER_LEN as u64 };
            self.open = None;
        }
    }

    /// Opens the segment at the position, moving to the oldest one present
    /// if it is gone. Returns false if there is no segment to read.
    fn ensure_open(&mut self, out: &mut TailRead) -> Result<bool> {
        if self.open.as_ref().is_some_and(|(s, _)| *s == self.pos.segment) {
            return Ok(true);
        }
        self.open = None;
        let segs = match scan_dir(&self.env, &self.dir) {
            Ok((segs, _)) => segs,
            Err(Error::Io(std::io::ErrorKind::NotFound)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let Some(&seg) = segs.iter().find(|&&s| s >= self.pos.segment) else { return Ok(false) };
        if seg != self.pos.segment {
            // The position's segment is gone, so records may have been lost
            // (except when starting from the beginning of the log).
            if self.pos != Lsn::default() {
                out.skipped = true;
            }
            self.pos = Lsn { segment: seg, offset: HEADER_LEN as u64 };
        }
        self.pos.offset = self.pos.offset.max(HEADER_LEN as u64);
        let file = match self.env.open(&self.dir.join(format::segment_name(seg)), OpenMode::Read) {
            Ok(f) => f,
            // Released between the listing and the open.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let mut h = [0u8; HEADER_LEN];
        if file.read_exact_at(&mut h, 0).is_err() || format::check_header(&h, seg).is_err() {
            // Being created; try again later.
            return Ok(false);
        }
        self.open = Some((seg, file));
        Ok(true)
    }

    fn read_segment(
        &mut self,
        max_bytes: usize,
        out: &mut TailRead,
        f: &mut impl FnMut(Lsn, &[u8]),
    ) -> Result<()> {
        let Some((seg, file)) = &self.open else { return Ok(()) };
        let seg = *seg;
        let len = file.len()?;
        while (out.bytes as usize) < max_bytes && self.pos.offset < len {
            let want = usize::try_from(len - self.pos.offset).unwrap_or(usize::MAX).min(CHUNK);
            self.buf.clear();
            self.buf.resize(want, 0);
            file.read_exact_at(&mut self.buf, self.pos.offset)?;
            let mut off = 0usize;
            let mut whole = 0u64;
            while (out.bytes as usize) < max_bytes {
                let Some(rest) = self.buf.get(off..) else { break };
                match format::get_record(rest, seg) {
                    Some(payload) => {
                        let at = Lsn { segment: seg, offset: self.pos.offset + off as u64 };
                        f(at, payload);
                        out.records += 1;
                        out.bytes += payload.len() as u64;
                        off += RECORD_HEADER_LEN + payload.len();
                        whole += 1;
                    }
                    None => break,
                }
            }
            if whole == 0 {
                // The record at the position is invalid, or longer than one
                // chunk: read exactly its length and check again.
                let mut hdr = [0u8; 4];
                hdr.copy_from_slice(self.buf.get(..4).unwrap_or(&[0; 4]));
                let rec = RECORD_HEADER_LEN as u64 + u64::from(u32::from_le_bytes(hdr));
                if rec as usize <= want || self.pos.offset + rec > len || u32::from_le_bytes(hdr) == 0 {
                    return Ok(());
                }
                let rec = usize::try_from(rec).map_err(|_| Error::Corrupt("record length"))?;
                self.buf.clear();
                self.buf.resize(rec, 0);
                file.read_exact_at(&mut self.buf, self.pos.offset)?;
                let Some(payload) = format::get_record(&self.buf, seg) else { return Ok(()) };
                f(self.pos, payload);
                out.records += 1;
                out.bytes += payload.len() as u64;
                off = rec;
            }
            // Stopping inside the chunk means a record that is invalid or
            // cut by the chunk's end: the next pass starts a chunk at it.
            self.pos.offset += off as u64;
        }
        Ok(())
    }

    fn next_segment(&self) -> Result<Option<u64>> {
        let (segs, _) = scan_dir(&self.env, &self.dir)?;
        Ok(segs.into_iter().find(|&s| s > self.pos.segment))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Durability, Options, Wal};
    use talus_env::SimEnv;

    fn opts() -> Options {
        Options { segment_size: 4096, recycle: 1, buffer_capacity: 1024 }
    }

    fn drain<E: Env>(t: &mut Tail<E>, max: usize) -> (Vec<(Lsn, Vec<u8>)>, TailRead) {
        let mut got = Vec::new();
        let r = t.read(max, |at, p| got.push((at, p.to_vec()))).unwrap();
        (got, r)
    }

    #[test]
    fn follows_writes_across_segments() {
        let env = SimEnv::new(1);
        let dir = Path::new("/w");
        let wal = Wal::open(env.clone(), dir, opts()).unwrap();
        let mut t = Tail::new(env.clone(), dir, Lsn::default());
        assert!(drain(&mut t, 1 << 20).0.is_empty());

        let mut want = Vec::new();
        for i in 0..200u32 {
            let p = format!("record-{i}-{}", "x".repeat(60 + (i % 50) as usize)).into_bytes();
            let at = wal.append(&p, Durability::Written).unwrap();
            want.push((at, p));
            if i % 37 == 0 {
                // Buffered records are not visible until written.
                let (got, _) = drain(&mut t, 1 << 20);
                assert_eq!(got, want[want.len() - got.len()..].to_vec());
            }
        }
        let mut all = Vec::new();
        let mut t2 = Tail::new(env.clone(), dir, Lsn::default());
        loop {
            let (got, r) = drain(&mut t2, 300);
            assert!(!r.skipped);
            if got.is_empty() {
                break;
            }
            all.extend(got);
        }
        assert_eq!(all, want);
        assert!(wal.current_segment() > 3, "test should span segments");

        // Resuming from a position reads exactly what follows it.
        let (at, _) = want[120].clone();
        let mut t3 = Tail::new(env, dir, at);
        let mut rest = Vec::new();
        loop {
            let (got, _) = drain(&mut t3, 1 << 20);
            if got.is_empty() {
                break;
            }
            rest.extend(got);
        }
        assert_eq!(rest, want[120..].to_vec());
    }

    #[test]
    fn released_segments_are_reported_as_skipped() {
        let env = SimEnv::new(2);
        let dir = Path::new("/w");
        let wal = Wal::open(env.clone(), dir, opts()).unwrap();
        for i in 0..100u32 {
            wal.append(format!("r{i}-{}", "y".repeat(40)).as_bytes(), Durability::Written).unwrap();
        }
        let first = Lsn { segment: 1, offset: HEADER_LEN as u64 };
        let cur = wal.current_segment();
        wal.release_before(cur).unwrap();
        let mut t = Tail::new(env, dir, first);
        let (got, r) = drain(&mut t, 1 << 20);
        assert!(r.skipped);
        assert!(!got.is_empty());
        assert!(got.iter().all(|(at, _)| at.segment == cur));
    }

    #[test]
    fn large_record_bigger_than_a_chunk() {
        let env = SimEnv::new(3);
        let dir = Path::new("/w");
        let wal = Wal::open(
            env.clone(),
            dir,
            Options { segment_size: 8 << 20, recycle: 0, buffer_capacity: 1 << 20 },
        )
        .unwrap();
        let big = vec![7u8; CHUNK + 1000];
        wal.append(b"a", Durability::Written).unwrap();
        wal.append(&big, Durability::Written).unwrap();
        wal.append(b"b", Durability::Written).unwrap();
        let mut t = Tail::new(env, dir, Lsn::default());
        let mut got = Vec::new();
        for _ in 0..4 {
            got.extend(drain(&mut t, 1 << 30).0);
        }
        let lens: Vec<usize> = got.iter().map(|(_, p)| p.len()).collect();
        assert_eq!(lens, vec![1, CHUNK + 1000, 1]);
    }
}
