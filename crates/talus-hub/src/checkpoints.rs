//! Per node and shard: the position before which the hub has every record.
//!
//! Stored as a small write-ahead log in the hub's folder. Each record holds
//! the full state of one or more nodes, so the last record of a node wins;
//! on open, and whenever the log moves to a new segment, a record with
//! every node is written and older segments are deleted.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use talus::Env;
use talus_wal::{Durability, Lsn, Wal};

/// What the hub knows of one node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeState {
    /// Node id.
    pub node: String,
    /// The node database's incarnation (changes if it was recreated).
    pub incarnation: u64,
    /// Per shard: the hub has every record before this position.
    pub shards: Vec<Lsn>,
    /// Times the node reported records it lost before shipping them.
    pub lost: u64,
}

#[derive(Debug, Clone, Default)]
struct Entry {
    incarnation: u64,
    shards: Vec<Lsn>,
    lost: u64,
}

pub(crate) struct Checkpoints<E: Env> {
    map: Mutex<BTreeMap<Vec<u8>, Entry>>,
    /// Serializes appends, so a full snapshot never misses a newer record.
    wal: Mutex<Wal<E>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn encode(entries: &[(&[u8], &Entry)], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (node, e) in entries {
        out.extend_from_slice(&(node.len() as u16).to_le_bytes());
        out.extend_from_slice(node);
        out.extend_from_slice(&e.incarnation.to_le_bytes());
        out.extend_from_slice(&e.lost.to_le_bytes());
        out.extend_from_slice(&(e.shards.len() as u32).to_le_bytes());
        for l in &e.shards {
            out.extend_from_slice(&l.segment.to_le_bytes());
            out.extend_from_slice(&l.offset.to_le_bytes());
        }
    }
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u64(&mut self) -> Option<u64> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Some(u64::from_le_bytes(a))
    }
    fn u32(&mut self) -> Option<u32> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        Some(u32::from_le_bytes(a))
    }
    fn u16(&mut self) -> Option<u16> {
        let mut a = [0u8; 2];
        a.copy_from_slice(self.take(2)?);
        Some(u16::from_le_bytes(a))
    }
}

fn decode(b: &[u8], mut f: impl FnMut(Vec<u8>, Entry)) -> Option<()> {
    let mut r = Rd(b);
    let n = r.u32()?;
    for _ in 0..n {
        let len = r.u16()? as usize;
        let node = r.take(len)?.to_vec();
        let incarnation = r.u64()?;
        let lost = r.u64()?;
        let shards = r.u32()? as usize;
        if shards > 4096 {
            return None;
        }
        let mut s = Vec::with_capacity(shards);
        for _ in 0..shards {
            s.push(Lsn { segment: r.u64()?, offset: r.u64()? });
        }
        f(node, Entry { incarnation, shards: s, lost });
    }
    r.0.is_empty().then_some(())
}

impl<E: Env + Clone> Checkpoints<E> {
    pub fn open(env: E, dir: &Path) -> talus::Result<Self> {
        env.create_dir_all(dir)?;
        let mut map = BTreeMap::new();
        let mut bad = false;
        talus_wal::replay(&env, dir, Lsn::default(), &mut Vec::new(), |_, p| {
            if decode(p, |n, e| {
                map.insert(n, e);
            })
            .is_none()
            {
                bad = true;
                return Err(talus_wal::Error::Corrupt("hub checkpoint record"));
            }
            Ok(())
        })
        .map_err(talus::Error::Wal)?;
        if bad {
            return Err(talus::Error::Corrupt("hub checkpoint record"));
        }
        let wal = Wal::open(
            env,
            dir,
            talus_wal::Options { segment_size: 16 << 20, recycle: 1, buffer_capacity: 64 << 10 },
        )?;
        let me = Self { map: Mutex::new(map), wal: Mutex::new(wal) };
        me.snapshot(&lock(&me.wal))?;
        Ok(me)
    }

    /// Writes every node as one record and drops older segments.
    fn snapshot(&self, wal: &Wal<E>) -> talus::Result<()> {
        let mut buf = Vec::new();
        {
            let map = lock(&self.map);
            let all: Vec<(&[u8], &Entry)> = map.iter().map(|(k, v)| (k.as_slice(), v)).collect();
            encode(&all, &mut buf);
        }
        wal.append(&buf, Durability::Synced)?;
        wal.release_before(wal.current_segment())?;
        Ok(())
    }

    /// Writes the current state of `node`.
    fn persist(&self, node: &[u8]) -> talus::Result<()> {
        let wal = lock(&self.wal);
        let mut buf = Vec::new();
        {
            let map = lock(&self.map);
            let Some(e) = map.get(node) else { return Ok(()) };
            encode(&[(node, e)], &mut buf);
        }
        let seg = wal.current_segment();
        wal.append(&buf, Durability::Synced)?;
        if wal.current_segment() != seg {
            self.snapshot(&wal)?;
        }
        Ok(())
    }

    /// A node connected: returns its checkpoints, starting over if its
    /// database was recreated.
    pub fn hello(&self, node: &[u8], incarnation: u64, shards: u32) -> talus::Result<Vec<Lsn>> {
        let (out, changed) = {
            let mut map = lock(&self.map);
            let e = map.entry(node.to_vec()).or_default();
            let mut changed = false;
            if e.incarnation != incarnation || e.shards.is_empty() {
                *e = Entry { incarnation, shards: vec![Lsn::default(); shards as usize], lost: e.lost };
                changed = true;
            } else if e.shards.len() != shards as usize {
                e.shards.resize(shards as usize, Lsn::default());
                changed = true;
            }
            (e.shards.clone(), changed)
        };
        if changed {
            self.persist(node)?;
        }
        Ok(out)
    }

    /// The checkpoint of a shard, or `None` if the node's incarnation
    /// changed since (another connection replaced it).
    pub fn get(&self, node: &[u8], incarnation: u64, shard: u32) -> Option<Lsn> {
        let map = lock(&self.map);
        let e = map.get(node)?;
        if e.incarnation != incarnation {
            return None;
        }
        e.shards.get(shard as usize).copied()
    }

    /// Moves a shard's checkpoint forward and makes it durable.
    pub fn advance(
        &self,
        node: &[u8],
        incarnation: u64,
        shard: u32,
        to: Lsn,
        lost: bool,
    ) -> talus::Result<()> {
        {
            let mut map = lock(&self.map);
            let Some(e) = map.get_mut(node) else { return Ok(()) };
            if e.incarnation != incarnation {
                return Ok(());
            }
            if let Some(s) = e.shards.get_mut(shard as usize) {
                *s = (*s).max(to);
            }
            if lost {
                e.lost += 1;
            }
        }
        self.persist(node)
    }

    pub fn all(&self) -> Vec<NodeState> {
        lock(&self.map)
            .iter()
            .map(|(k, e)| NodeState {
                node: String::from_utf8_lossy(k).into_owned(),
                incarnation: e.incarnation,
                shards: e.shards.clone(),
                lost: e.lost,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use talus::SimEnv;

    #[test]
    fn survive_reopen_and_reset_on_new_incarnation() {
        let env = SimEnv::new(5);
        let dir = Path::new("/hub");
        {
            let c = Checkpoints::open(env.clone(), dir).unwrap();
            assert_eq!(c.hello(b"a", 1, 2).unwrap(), vec![Lsn::default(); 2]);
            c.advance(b"a", 1, 1, Lsn { segment: 3, offset: 40 }, false).unwrap();
            c.advance(b"a", 1, 1, Lsn { segment: 2, offset: 0 }, true).unwrap();
            assert_eq!(c.get(b"a", 1, 1), Some(Lsn { segment: 3, offset: 40 }));
            assert_eq!(c.get(b"a", 2, 1), None);
            c.hello(b"b", 9, 1).unwrap();
        }
        let c = Checkpoints::open(env.clone(), dir).unwrap();
        assert_eq!(c.hello(b"a", 1, 2).unwrap(), vec![Lsn::default(), Lsn { segment: 3, offset: 40 }]);
        let all = c.all();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].lost, 1);
        // The node's database was recreated: start over.
        assert_eq!(c.hello(b"a", 7, 2).unwrap(), vec![Lsn::default(); 2]);
        drop(c);
        let c = Checkpoints::open(env, dir).unwrap();
        assert_eq!(c.get(b"a", 7, 1), Some(Lsn::default()));
    }

    #[test]
    fn records_round_trip_and_reject_damage() {
        let e = Entry { incarnation: 3, shards: vec![Lsn { segment: 1, offset: 2 }], lost: 4 };
        let mut b = Vec::new();
        encode(&[(b"node", &e)], &mut b);
        let mut got = Vec::new();
        decode(&b, |n, e| got.push((n, e.incarnation, e.shards, e.lost))).unwrap();
        assert_eq!(got, vec![(b"node".to_vec(), 3, vec![Lsn { segment: 1, offset: 2 }], 4)]);
        for cut in 0..b.len() {
            assert!(decode(&b[..cut], |_, _| ()).is_none());
        }
    }
}
