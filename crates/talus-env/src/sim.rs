//! Deterministic simulated environment with fault injection.
//!
//! Model:
//!
//! * Each file has its current contents and its *durable* contents (as of the
//!   last `sync_data`). Writes since the last sync are kept in order.
//! * Directory entries (create, rename, remove) become durable only when the
//!   parent directory is synced with `sync_dir`.
//! * [`SimEnv::crash`] simulates power loss: names revert to their durable
//!   state, and each file keeps its durable contents plus a random prefix of
//!   its unsynced writes, the last of which may be torn part-way.
//! * [`Faults`] makes reads, writes and syncs fail at random, and can cap the
//!   disk size to produce "disk full" errors.
//!
//! All randomness comes from one seed, so a failing run replays exactly.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::{Env, File, OpenMode};

/// Fault probabilities (0.0–1.0) and limits for a [`SimEnv`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Faults {
    /// Chance that a read fails.
    pub read_error: f64,
    /// Chance that a write fails (nothing is written).
    pub write_error: f64,
    /// Chance that a sync fails. After a failed sync, unsynced data may or
    /// may not be durable, as on real systems.
    pub sync_error: f64,
    /// Total bytes the disk holds; writes past it fail with "storage full".
    pub capacity: Option<u64>,
    /// The disk is full: every write fails with "storage full", after
    /// writing a random part of the data, as real file systems do.
    pub full: bool,
}

type NodeId = u64;

#[derive(Debug, Default, Clone)]
struct Node {
    data: Vec<u8>,
    durable: Vec<u8>,
    pending: Vec<(u64, Vec<u8>, u64)>, // (offset, bytes, set_len or u64::MAX)
}

#[derive(Debug)]
struct State {
    rng: u64,
    faults: Faults,
    now: u64,
    next_id: NodeId,
    nodes: BTreeMap<NodeId, Node>,
    names: BTreeMap<PathBuf, NodeId>,
    durable_names: BTreeMap<PathBuf, NodeId>,
    dirs: BTreeSet<PathBuf>,
    crashes: u64,
    /// Held locks: path and the id of the holder.
    locks: BTreeMap<PathBuf, u64>,
    next_lock: u64,
}

impl State {
    fn next_u64(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn chance(&mut self, p: f64) -> bool {
        p > 0.0 && ((self.next_u64() >> 11) as f64 / (1u64 << 53) as f64) < p
    }

    fn used(&self) -> u64 {
        self.nodes.values().map(|n| n.data.len() as u64).sum()
    }

    fn node(&mut self, id: NodeId) -> io::Result<&mut Node> {
        self.nodes.get_mut(&id).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file was removed"))
    }

    fn injected(what: &str) -> io::Error {
        io::Error::other(format!("simulated {what} error"))
    }
}

/// A simulated environment. Cloning gives another handle to the same disk.
#[derive(Debug, Clone)]
pub struct SimEnv {
    state: Arc<Mutex<State>>,
}

fn apply(data: &mut Vec<u8>, offset: u64, bytes: &[u8], set_len: u64) {
    if set_len != u64::MAX {
        data.resize(set_len as usize, 0);
        return;
    }
    let off = offset as usize;
    let end = off + bytes.len();
    if data.len() < end {
        data.resize(end, 0);
    }
    if let Some(dst) = data.get_mut(off..end) {
        dst.copy_from_slice(bytes);
    }
}

impl SimEnv {
    /// Creates an empty disk. `seed` drives every random decision.
    pub fn new(seed: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                rng: seed,
                faults: Faults::default(),
                now: 1_766_000_000_000_000_000,
                next_id: 0,
                nodes: BTreeMap::new(),
                names: BTreeMap::new(),
                durable_names: BTreeMap::new(),
                dirs: BTreeSet::new(),
                crashes: 0,
                locks: BTreeMap::new(),
                next_lock: 0,
            })),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the fault configuration.
    pub fn set_faults(&self, faults: Faults) {
        self.state().faults = faults;
    }

    /// Advances the simulated clock.
    pub fn advance(&self, nanos: u64) {
        let mut s = self.state();
        s.now = s.now.saturating_add(nanos);
    }

    /// Number of crashes simulated so far.
    pub fn crashes(&self) -> u64 {
        self.state().crashes
    }

    /// Simulates power loss. Open file handles keep working but see the
    /// post-crash contents; callers should drop them and reopen. Files
    /// created, renamed or removed since the last [`Env::sync_dir`] are as
    /// they were then.
    pub fn crash(&self) {
        self.power_loss(false);
    }

    /// [`SimEnv::crash`], but every file created, renamed or removed stays
    /// so, although nobody asked for it: file systems write names out on
    /// their own too, and often before the data.
    pub fn crash_keeping_names(&self) {
        self.power_loss(true);
    }

    fn power_loss(&self, keep_names: bool) {
        let mut s = self.state();
        if keep_names {
            s.durable_names = s.names.clone();
        }
        s.crashes += 1;
        // The processes holding them are gone.
        s.locks.clear();
        let ids: Vec<NodeId> = s.nodes.keys().copied().collect();
        for id in ids {
            let mut node = s.nodes.remove(&id).unwrap_or_default();
            let keep =
                if node.pending.is_empty() { 0 } else { s.next_u64() as usize % (node.pending.len() + 1) };
            let mut data = node.durable.clone();
            for (i, (off, bytes, set_len)) in node.pending.iter().enumerate().take(keep) {
                let torn = i + 1 == keep && !bytes.is_empty() && s.chance(0.5);
                let take = if torn { s.next_u64() as usize % bytes.len() } else { bytes.len() };
                apply(&mut data, *off, bytes.get(..take).unwrap_or_default(), *set_len);
            }
            node.durable = data.clone();
            node.data = data;
            node.pending.clear();
            s.nodes.insert(id, node);
        }
        s.names = s.durable_names.clone();
        let live: BTreeSet<NodeId> = s.names.values().copied().collect();
        s.nodes.retain(|id, _| live.contains(id));
    }

    /// Full contents of a file, for assertions in tests.
    pub fn read_file(&self, path: &Path) -> Option<Vec<u8>> {
        let s = self.state();
        let id = s.names.get(path)?;
        s.nodes.get(id).map(|n| n.data.clone())
    }
}

/// A file in a [`SimEnv`].
#[derive(Debug)]
pub struct SimFile {
    env: SimEnv,
    id: NodeId,
    writable: bool,
}

/// A lock taken by [`SimEnv`], released when dropped.
#[derive(Debug)]
pub struct SimLock {
    env: SimEnv,
    path: PathBuf,
    id: u64,
}

impl Drop for SimLock {
    fn drop(&mut self) {
        let mut s = self.env.state();
        // After a crash someone else may hold the lock.
        if s.locks.get(&self.path) == Some(&self.id) {
            s.locks.remove(&self.path);
        }
    }
}

impl File for SimFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let mut s = self.env.state();
        let p = s.faults.read_error;
        if s.chance(p) {
            return Err(State::injected("read"));
        }
        let node = s.node(self.id)?;
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        let src = node.data.get(off..).unwrap_or_default();
        let n = src.len().min(buf.len());
        if let (Some(d), Some(sr)) = (buf.get_mut(..n), src.get(..n)) {
            d.copy_from_slice(sr);
        }
        Ok(n)
    }

    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        if !self.writable {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "file opened read-only"));
        }
        let mut s = self.env.state();
        let p = s.faults.write_error;
        if s.chance(p) {
            return Err(State::injected("write"));
        }
        let len = s.node(self.id)?.data.len() as u64;
        let growth = (offset + buf.len() as u64).saturating_sub(len);
        if let Some(cap) = s.faults.capacity
            && s.used() + growth > cap
        {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "simulated disk full"));
        }
        if s.faults.full {
            let n = s.next_u64() as usize % buf.len().max(1);
            let part = buf.get(..n).unwrap_or_default();
            let node = s.node(self.id)?;
            apply(&mut node.data, offset, part, u64::MAX);
            node.pending.push((offset, part.to_vec(), u64::MAX));
            return Err(io::Error::new(io::ErrorKind::StorageFull, "simulated disk full"));
        }
        let node = s.node(self.id)?;
        apply(&mut node.data, offset, buf, u64::MAX);
        node.pending.push((offset, buf.to_vec(), u64::MAX));
        Ok(())
    }

    fn sync_data(&self) -> io::Result<()> {
        let mut s = self.env.state();
        let p = s.faults.sync_error;
        if s.chance(p) {
            // Like Linux after a failed fsync: some of the data may have
            // reached the disk, and the error is reported once.
            let partial = s.chance(0.5);
            let node = s.node(self.id)?;
            if partial {
                node.durable = node.data.clone();
            }
            node.pending.clear();
            return Err(State::injected("sync"));
        }
        let node = s.node(self.id)?;
        node.durable = node.data.clone();
        node.pending.clear();
        Ok(())
    }

    fn len(&self) -> io::Result<u64> {
        let mut s = self.env.state();
        Ok(s.node(self.id)?.data.len() as u64)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        if !self.writable {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "file opened read-only"));
        }
        let mut s = self.env.state();
        let node = s.node(self.id)?;
        apply(&mut node.data, 0, &[], len);
        node.pending.push((0, Vec::new(), len));
        Ok(())
    }
}

impl Env for SimEnv {
    type File = SimFile;
    type Lock = SimLock;

    fn lock(&self, path: &Path) -> io::Result<SimLock> {
        let mut s = self.state();
        if s.locks.contains_key(path) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let id = s.next_lock;
        s.next_lock += 1;
        s.locks.insert(path.to_path_buf(), id);
        Ok(SimLock { env: self.clone(), path: path.to_path_buf(), id })
    }

    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<SimFile> {
        let mut s = self.state();
        let existing = s.names.get(path).copied();
        let id = match (mode, existing) {
            (OpenMode::CreateNew, Some(_)) => {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "file exists"));
            }
            (OpenMode::CreateNew, None) => {
                let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
                if !parent.as_os_str().is_empty() && !s.dirs.contains(&parent) {
                    return Err(io::Error::new(io::ErrorKind::NotFound, "parent directory missing"));
                }
                let id = s.next_id;
                s.next_id += 1;
                s.nodes.insert(id, Node::default());
                s.names.insert(path.to_path_buf(), id);
                id
            }
            (_, Some(id)) => id,
            (_, None) => return Err(io::Error::new(io::ErrorKind::NotFound, "no such file")),
        };
        Ok(SimFile { env: self.clone(), id, writable: mode != OpenMode::Read })
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        let mut s = self.state();
        let id =
            s.names.remove(path).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))?;
        if !s.durable_names.values().any(|&d| d == id) {
            s.nodes.remove(&id);
        }
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut s = self.state();
        let id =
            s.names.remove(from).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))?;
        s.names.insert(to.to_path_buf(), id);
        Ok(())
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        let mut s = self.state();
        for a in path.ancestors() {
            if !a.as_os_str().is_empty() {
                s.dirs.insert(a.to_path_buf());
            }
        }
        Ok(())
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        let mut s = self.state();
        let p = s.faults.sync_error;
        if s.chance(p) {
            return Err(State::injected("directory sync"));
        }
        let in_dir = |p: &Path| p.parent() == Some(dir);
        s.durable_names.retain(|p, _| !in_dir(p));
        let current: Vec<(PathBuf, NodeId)> =
            s.names.iter().filter(|(p, _)| in_dir(p)).map(|(p, &id)| (p.clone(), id)).collect();
        s.durable_names.extend(current);
        Ok(())
    }

    fn list(&self, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
        let s = self.state();
        if !s.dirs.contains(dir) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no such directory"));
        }
        out.extend(s.names.keys().filter(|p| p.parent() == Some(dir)).cloned());
        Ok(())
    }

    fn exists(&self, path: &Path) -> bool {
        self.state().names.contains_key(path)
    }

    fn now_nanos(&self) -> u64 {
        self.state().now
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn setup(seed: u64) -> (SimEnv, PathBuf) {
        let env = SimEnv::new(seed);
        let dir = PathBuf::from("/db");
        env.create_dir_all(&dir).unwrap();
        (env, dir)
    }

    #[test]
    fn synced_data_survives_crash() {
        let (env, dir) = setup(1);
        let p = dir.join("a");
        let f = env.open(&p, OpenMode::CreateNew).unwrap();
        f.write_all_at(b"hello", 0).unwrap();
        f.sync_data().unwrap();
        env.sync_dir(&dir).unwrap();
        f.write_all_at(b" world", 5).unwrap();
        env.crash();
        let data = env.read_file(&p).unwrap();
        assert!(data.starts_with(b"hello"));
        assert!(b"hello world".starts_with(&data));
    }

    #[test]
    fn unsynced_create_is_lost() {
        let (env, dir) = setup(2);
        let f = env.open(&dir.join("x"), OpenMode::CreateNew).unwrap();
        f.write_all_at(b"data", 0).unwrap();
        f.sync_data().unwrap();
        env.crash();
        assert!(!env.exists(&dir.join("x")));
    }

    #[test]
    fn names_can_outrun_data() {
        let (env, dir) = setup(2);
        let f = env.open(&dir.join("x"), OpenMode::CreateNew).unwrap();
        f.write_all_at(b"data", 0).unwrap();
        env.rename(&dir.join("x"), &dir.join("y")).unwrap();
        env.crash_keeping_names();
        assert!(!env.exists(&dir.join("x")));
        assert!(b"data".starts_with(&env.read_file(&dir.join("y")).unwrap()));
    }

    #[test]
    fn locks_exclude_and_release() {
        let (env, dir) = setup(4);
        let p = dir.join("LOCK");
        let a = env.lock(&p).unwrap();
        assert_eq!(env.lock(&p).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        env.crash();
        let b = env.lock(&p).unwrap();
        // Dropping the lock of before the crash does not release the new one.
        drop(a);
        assert_eq!(env.lock(&p).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(b);
        env.lock(&p).unwrap();
    }

    #[test]
    fn disk_full() {
        let (env, dir) = setup(3);
        env.set_faults(Faults { capacity: Some(10), ..Faults::default() });
        let f = env.open(&dir.join("x"), OpenMode::CreateNew).unwrap();
        f.write_all_at(&[0; 10], 0).unwrap();
        let e = f.write_all_at(&[0; 1], 10).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
    }

    proptest! {
        /// After a crash every file holds its durable bytes followed by a
        /// prefix of what was written later, and the same seed always gives
        /// the same result.
        #[test]
        fn crash_keeps_a_prefix(seed: u64, writes in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..20), 1..20), sync_at in 0usize..20) {
            let run = || {
                let (env, dir) = setup(seed);
                let p = dir.join("log");
                let f = env.open(&p, OpenMode::CreateNew).unwrap();
                env.sync_dir(&dir).unwrap();
                let mut off = 0u64;
                let mut all = Vec::new();
                let mut durable = 0usize;
                for (i, w) in writes.iter().enumerate() {
                    f.write_all_at(w, off).unwrap();
                    off += w.len() as u64;
                    all.extend_from_slice(w);
                    if i == sync_at { f.sync_data().unwrap(); durable = all.len(); }
                }
                env.crash();
                (env.read_file(&p).unwrap(), all, durable)
            };
            let (a, all, durable) = run();
            prop_assert!(a.len() >= durable);
            prop_assert!(all.starts_with(&a));
            prop_assert_eq!(run().0, a);
        }

        #[test]
        fn faults_are_deterministic(seed: u64) {
            let run = || {
                let (env, dir) = setup(seed);
                env.set_faults(Faults { write_error: 0.3, sync_error: 0.3, read_error: 0.3, ..Faults::default() });
                let f = env.open(&dir.join("f"), OpenMode::CreateNew).unwrap();
                let mut results = Vec::new();
                for i in 0..50u64 {
                    results.push(f.write_all_at(&[1, 2, 3], i * 3).is_ok());
                    results.push(f.sync_data().is_ok());
                    results.push(f.read_at(&mut [0; 3], 0).is_ok());
                }
                results
            };
            prop_assert_eq!(run(), run());
        }
    }
}
