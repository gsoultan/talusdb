//! The manifest: which data files are live, and where each shard's log replay
//! starts (DESIGN.md 14). It is itself a write-ahead log of small records.
//! On open it is replayed, then rewritten as a snapshot into a fresh segment
//! so it never grows without bound.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use talus_env::Env;
use talus_format::cursor::Cursor;
use talus_wal::{Durability, Lsn, Tail, Wal};

use crate::error::{Error, Result};

const TAG_CONFIG: u8 = 1;
const TAG_ADD_FILE: u8 = 2;
const TAG_REMOVE_FILE: u8 = 3;
const TAG_REPLAY: u8 = 4;
const TAG_NEXT_FILE: u8 = 5;

/// One manifest record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Record {
    /// Fixed settings of the database.
    Config { shards: u32 },
    /// A data file became live. Rows of `shard` up to log position
    /// `replay_from` are in data files.
    AddFile { no: u64, shard: u32, replay_from: Lsn },
    /// A data file was deleted (retention or manual drop).
    RemoveFile { no: u64 },
    /// Rows of `shard` before log position `from` are in data files (or
    /// were deleted). Kept apart from files so that deleting every file of
    /// a shard never makes recovery replay old log records.
    Replay { shard: u32, from: Lsn },
    /// File numbers below `next` have been used.
    NextFile { next: u64 },
}

impl Record {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Record::Config { shards } => {
                out.push(TAG_CONFIG);
                out.extend_from_slice(&shards.to_le_bytes());
            }
            Record::AddFile { no, shard, replay_from } => {
                out.push(TAG_ADD_FILE);
                out.extend_from_slice(&no.to_le_bytes());
                out.extend_from_slice(&shard.to_le_bytes());
                out.extend_from_slice(&replay_from.segment.to_le_bytes());
                out.extend_from_slice(&replay_from.offset.to_le_bytes());
            }
            Record::RemoveFile { no } => {
                out.push(TAG_REMOVE_FILE);
                out.extend_from_slice(&no.to_le_bytes());
            }
            Record::Replay { shard, from } => {
                out.push(TAG_REPLAY);
                out.extend_from_slice(&shard.to_le_bytes());
                out.extend_from_slice(&from.segment.to_le_bytes());
                out.extend_from_slice(&from.offset.to_le_bytes());
            }
            Record::NextFile { next } => {
                out.push(TAG_NEXT_FILE);
                out.extend_from_slice(&next.to_le_bytes());
            }
        }
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        let r = Self::decode_from(&mut c)?;
        if !c.is_empty() {
            return Err(Error::Corrupt("manifest record length"));
        }
        Ok(r)
    }

    fn decode_from(c: &mut Cursor<'_>) -> Result<Self> {
        let bad = |_| Error::Corrupt("manifest record");
        let r = match c.u8().map_err(bad)? {
            TAG_CONFIG => Record::Config { shards: c.u32().map_err(bad)? },
            TAG_ADD_FILE => Record::AddFile {
                no: c.u64().map_err(bad)?,
                shard: c.u32().map_err(bad)?,
                replay_from: Lsn { segment: c.u64().map_err(bad)?, offset: c.u64().map_err(bad)? },
            },
            TAG_REMOVE_FILE => Record::RemoveFile { no: c.u64().map_err(bad)? },
            TAG_REPLAY => Record::Replay {
                shard: c.u32().map_err(bad)?,
                from: Lsn { segment: c.u64().map_err(bad)?, offset: c.u64().map_err(bad)? },
            },
            TAG_NEXT_FILE => Record::NextFile { next: c.u64().map_err(bad)? },
            _ => return Err(Error::Corrupt("unknown manifest record")),
        };
        Ok(r)
    }

    /// Decodes a log payload holding one or more records.
    pub fn decode_all(bytes: &[u8], mut f: impl FnMut(Record)) -> Result<()> {
        let mut c = Cursor::new(bytes);
        if c.is_empty() {
            return Err(Error::Corrupt("empty manifest record"));
        }
        while !c.is_empty() {
            f(Self::decode_from(&mut c)?);
        }
        Ok(())
    }
}

/// What the manifest says.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub shards: Option<u32>,
    /// Live files: number -> shard.
    pub files: BTreeMap<u64, u32>,
    /// Per shard: log position replay starts from.
    pub replay_from: BTreeMap<u32, Lsn>,
    /// Lowest file number never used.
    pub next_file: u64,
}

impl State {
    pub fn apply(&mut self, r: Record) {
        match r {
            Record::Config { shards } => self.shards = Some(shards),
            Record::AddFile { no, shard, replay_from } => {
                self.files.insert(no, shard);
                self.advance(shard, replay_from);
                self.next_file = self.next_file.max(no.saturating_add(1));
            }
            Record::RemoveFile { no } => {
                self.files.remove(&no);
            }
            Record::Replay { shard, from } => self.advance(shard, from),
            Record::NextFile { next } => self.next_file = self.next_file.max(next),
        }
    }

    fn advance(&mut self, shard: u32, to: Lsn) {
        let e = self.replay_from.entry(shard).or_default();
        *e = (*e).max(to);
    }

    /// Records that recreate this state.
    pub fn snapshot(&self) -> Vec<Record> {
        let mut out = Vec::with_capacity(self.files.len() + self.replay_from.len() + 2);
        if let Some(shards) = self.shards {
            out.push(Record::Config { shards });
        }
        out.push(Record::NextFile { next: self.next_file });
        for (&shard, &from) in &self.replay_from {
            out.push(Record::Replay { shard, from });
        }
        for (&no, &shard) in &self.files {
            let replay_from = self.replay_from.get(&shard).copied().unwrap_or_default();
            out.push(Record::AddFile { no, shard, replay_from });
        }
        out
    }
}

/// Reads the manifest in `dir`.
pub(crate) fn load<E: Env>(env: &E, dir: &Path) -> Result<State> {
    let mut state = State::default();
    let mut err = None;
    talus_wal::replay(env, dir, Lsn::default(), &mut Vec::new(), |_, payload| {
        match Record::decode_all(payload, |r| state.apply(r)) {
            Ok(()) => Ok(()),
            Err(e) => {
                err = Some(e);
                Err(talus_wal::Error::Corrupt("manifest record"))
            }
        }
    })
    .map_err(|e| err.unwrap_or(Error::Wal(e)))?;
    Ok(state)
}

/// Reads the manifest while another program writes it.
pub(crate) struct Follower<E: Env> {
    tail: Tail<E>,
    /// Segment of the last record read.
    segment: u64,
    pub state: State,
}

impl<E: Env> Follower<E> {
    /// Nothing is read yet.
    pub fn new(env: E, dir: &Path) -> Self {
        Self { tail: Tail::new(env, dir, Lsn::default()), segment: 0, state: State::default() }
    }

    /// Brings `state` up to date. Returns whether there was anything new.
    /// After an error, start over with a new follower.
    pub fn update(&mut self) -> Result<bool> {
        let Self { tail, segment, state } = self;
        let mut err = None;
        let read = tail.read(usize::MAX, |at, payload| {
            // Where numbers are missing a writer opened the database, and
            // began with a record of everything. What the segments between
            // said is in it, but not that it said so.
            if at.segment > *segment + 1 {
                *state = State::default();
            }
            *segment = at.segment;
            if let Err(e) = Record::decode_all(payload, |r| state.apply(r)) {
                err.get_or_insert(e);
            }
        })?;
        match err {
            Some(e) => Err(e),
            None => Ok(read.records > 0),
        }
    }
}

/// The open manifest log. Appends are serialized, so one that finds the disk
/// full can be taken back.
pub(crate) struct Manifest<E: Env> {
    wal: Wal<E>,
    order: Mutex<()>,
}

impl<E: Env> Manifest<E> {
    pub fn new(wal: Wal<E>) -> Self {
        Self { wal, order: Mutex::new(()) }
    }

    /// See [`append_all`]. If this fails because the disk is full
    /// ([`Error::is_disk_full`]), the records were not and will not be
    /// logged; after any other error they may or may not have been.
    pub fn append(&self, rs: &[Record]) -> Result<()> {
        let _g = self.order.lock().unwrap_or_else(PoisonError::into_inner);
        append_all(&self.wal, rs)
    }
}

/// Appends records as one log record (all or nothing after a crash) and
/// waits until it is on stable storage.
pub(crate) fn append_all<E: Env>(wal: &Wal<E>, rs: &[Record]) -> Result<()> {
    let mut buf = Vec::with_capacity(32 * rs.len());
    for r in rs {
        r.encode(&mut buf);
    }
    let at = wal.append(&buf, Durability::Buffered)?;
    if let Err(e) = wal.flush(true) {
        let e = Error::from(e);
        if e.is_disk_full() && !wal.undo(at, buf.len()) {
            return Err(Error::Corrupt("manifest record could not be taken back"));
        }
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip() {
        for r in [
            Record::Config { shards: 7 },
            Record::AddFile { no: 42, shard: 3, replay_from: Lsn { segment: 9, offset: 1234 } },
            Record::RemoveFile { no: 42 },
            Record::Replay { shard: 1, from: Lsn { segment: 3, offset: 77 } },
            Record::NextFile { next: 43 },
        ] {
            let mut b = Vec::new();
            r.encode(&mut b);
            assert_eq!(Record::decode(&b).unwrap(), r);
            for cut in 0..b.len() {
                assert!(Record::decode(&b[..cut]).is_err());
            }
            b.push(0);
            assert!(Record::decode(&b).is_err());
        }
    }

    #[test]
    fn several_records_per_payload() {
        let rs = [Record::RemoveFile { no: 1 }, Record::RemoveFile { no: 2 }, Record::NextFile { next: 9 }];
        let mut b = Vec::new();
        for r in &rs {
            r.encode(&mut b);
        }
        let mut got = Vec::new();
        Record::decode_all(&b, |r| got.push(r)).unwrap();
        assert_eq!(got, rs);
        assert!(Record::decode_all(&b[..b.len() - 1], |_| ()).is_err());
        assert!(Record::decode_all(&[], |_| ()).is_err());
    }

    #[test]
    fn state_snapshot_round_trips() {
        let mut s = State::default();
        s.apply(Record::Config { shards: 2 });
        s.apply(Record::AddFile { no: 1, shard: 0, replay_from: Lsn { segment: 1, offset: 100 } });
        s.apply(Record::AddFile { no: 2, shard: 1, replay_from: Lsn { segment: 1, offset: 50 } });
        s.apply(Record::AddFile { no: 3, shard: 0, replay_from: Lsn { segment: 2, offset: 40 } });
        let mut t = State::default();
        for r in s.snapshot() {
            t.apply(r);
        }
        assert_eq!(s, t);
        assert_eq!(t.replay_from.get(&0), Some(&Lsn { segment: 2, offset: 40 }));
        assert_eq!(t.next_file, 4);
    }

    #[test]
    fn removing_every_file_keeps_replay_point_and_file_numbers() {
        let mut s = State::default();
        s.apply(Record::AddFile { no: 7, shard: 0, replay_from: Lsn { segment: 5, offset: 100 } });
        s.apply(Record::RemoveFile { no: 7 });
        let mut t = State::default();
        for r in s.snapshot() {
            t.apply(r);
        }
        assert!(t.files.is_empty());
        assert_eq!(t.replay_from.get(&0), Some(&Lsn { segment: 5, offset: 100 }));
        assert_eq!(t.next_file, 8);
    }
}
