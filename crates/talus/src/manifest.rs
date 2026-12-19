//! The manifest: which data files are live, and where each shard's log replay
//! starts (DESIGN.md 14). It is itself a write-ahead log of small records.
//! On open it is replayed, then rewritten as a snapshot into a fresh segment
//! so it never grows without bound.

use std::collections::BTreeMap;
use std::path::Path;

use talus_env::Env;
use talus_format::cursor::Cursor;
use talus_wal::{Durability, Lsn, Wal};

use crate::error::{Error, Result};

const TAG_CONFIG: u8 = 1;
const TAG_ADD_FILE: u8 = 2;

/// One manifest record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Record {
    /// Fixed settings of the database.
    Config { shards: u32 },
    /// A data file became live. Rows of `shard` up to log position
    /// `replay_from` are in data files.
    AddFile { no: u64, shard: u32, replay_from: Lsn },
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
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = |_| Error::Corrupt("manifest record");
        let mut c = Cursor::new(bytes);
        let r = match c.u8().map_err(bad)? {
            TAG_CONFIG => Record::Config { shards: c.u32().map_err(bad)? },
            TAG_ADD_FILE => Record::AddFile {
                no: c.u64().map_err(bad)?,
                shard: c.u32().map_err(bad)?,
                replay_from: Lsn { segment: c.u64().map_err(bad)?, offset: c.u64().map_err(bad)? },
            },
            _ => return Err(Error::Corrupt("unknown manifest record")),
        };
        if !c.is_empty() {
            return Err(Error::Corrupt("manifest record length"));
        }
        Ok(r)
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
}

impl State {
    pub fn apply(&mut self, r: Record) {
        match r {
            Record::Config { shards } => self.shards = Some(shards),
            Record::AddFile { no, shard, replay_from } => {
                self.files.insert(no, shard);
                let e = self.replay_from.entry(shard).or_default();
                *e = (*e).max(replay_from);
            }
        }
    }

    /// Records that recreate this state.
    pub fn snapshot(&self) -> Vec<Record> {
        let mut out = Vec::with_capacity(self.files.len() + 1);
        if let Some(shards) = self.shards {
            out.push(Record::Config { shards });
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
        match Record::decode(payload) {
            Ok(r) => {
                state.apply(r);
                Ok(())
            }
            Err(e) => {
                err = Some(e);
                Err(talus_wal::Error::Corrupt("manifest record"))
            }
        }
    })
    .map_err(|e| err.unwrap_or(Error::Wal(e)))?;
    Ok(state)
}

/// Appends a record and waits until it is on stable storage.
pub(crate) fn append<E: Env>(wal: &Wal<E>, r: Record) -> Result<()> {
    let mut buf = Vec::with_capacity(32);
    r.encode(&mut buf);
    wal.append(&buf, Durability::Synced)?;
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
    }
}
