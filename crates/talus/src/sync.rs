//! Optional streaming of a database to a hub (DESIGN.md 13.5).
//!
//! Applications do not call anything here. Sync is switched on outside the
//! application, by a `SYNC` file in the database folder (written by
//! [`enable`], or `talus-hub enable`) or by the environment variables
//! `TALUS_HUB` and `TALUS_HUB_TOKEN`. When [`crate::Talus::open`] finds
//! either, it starts one background thread that tails each shard's
//! write-ahead log and ships the records, unchanged, to the hub.
//!
//! # Guarantees
//!
//! - Shipping never blocks or slows writes: it reads log segments with its
//!   own file handles.
//! - The hub acknowledges a log position per shard. A log segment is
//!   released only when it is both flushed to a data file and acknowledged,
//!   so a restart or a lost connection resumes exactly where it stopped.
//! - While the hub is unreachable, unacknowledged segments pile up to
//!   [`SyncConfig::max_backlog`] bytes. Past that the oldest are released
//!   anyway and counted in [`SyncStats::lost_segments`]; writes never stop.
//! - The hub skips records it already has, so a resend after a lost
//!   acknowledgment stores nothing twice.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use talus_env::{Env, File, OpenMode};
use talus_format::cursor::Cursor;
use talus_ship::{Frames, Shipper};
use talus_wal::{Durability, Lsn, Tail, Wal};

use crate::db::{Inner, lock, shard_dir};
use crate::error::{Error, Result};

/// Name of the file that switches sync on.
pub const SYNC_FILE: &str = "SYNC";

/// Bytes of log records sent in one message.
const MAX_SEND: usize = 4 << 20;

/// Where and how to ship a database.
#[derive(Clone, PartialEq, Eq)]
pub struct SyncConfig {
    /// Hub address: `tls://host:port`, or `tcp://host:port` to send the
    /// token and the data unencrypted.
    pub hub: String,
    /// For a `tls://` hub: absolute path of a PEM file with the only
    /// certificates to trust. `None` trusts what the operating system does.
    pub ca: Option<PathBuf>,
    /// Shared secret the hub checks.
    pub token: String,
    /// This node's name at the hub. `None` uses a random id generated once
    /// per database.
    pub node: Option<String>,
    /// Bytes of shipped-but-unacknowledged log the node keeps while the hub
    /// is unreachable, over all shards. Default 1 GiB.
    pub max_backlog: u64,
    /// How often to look for new records when idle. Default 200 ms.
    pub poll: Duration,
}

impl core::fmt::Debug for SyncConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncConfig")
            .field("hub", &self.hub)
            .field("ca", &self.ca)
            .field("token", &"…")
            .field("node", &self.node)
            .field("max_backlog", &self.max_backlog)
            .field("poll", &self.poll)
            .finish()
    }
}

impl SyncConfig {
    /// A config for `hub` with `token` and default settings.
    pub fn new(hub: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            hub: hub.into(),
            ca: None,
            token: token.into(),
            node: None,
            max_backlog: 1 << 30,
            poll: Duration::from_millis(200),
        }
    }

    fn validate(&self) -> Result<()> {
        let hub = talus_ship::parse_hub_addr(&self.hub).map_err(|e| {
            Error::InvalidOptions(match e.kind() {
                io::ErrorKind::Unsupported => "sync hub is tls:// but this program was built without TLS",
                _ => "sync hub address",
            })
        })?;
        if let Some(ca) = &self.ca {
            // Someone who names a certificate expects encryption.
            if !hub.tls {
                return Err(Error::InvalidOptions("sync ca needs a tls:// hub"));
            }
            if !ca.is_absolute() || ca.to_str().is_none_or(|p| p.chars().any(char::is_control)) {
                return Err(Error::InvalidOptions("sync ca must be an absolute path"));
            }
        }
        if self.token.is_empty() || self.token.len() > talus_ship::proto::MAX_TOKEN {
            return Err(Error::InvalidOptions("sync token must be 1..=4096 bytes"));
        }
        if let Some(n) = &self.node
            && (n.is_empty() || n.len() > talus_ship::proto::MAX_NODE || n.chars().any(char::is_control))
        {
            return Err(Error::InvalidOptions("sync node id must be 1..=255 printable bytes"));
        }
        if self.poll.is_zero() {
            return Err(Error::InvalidOptions("sync poll interval must be above zero"));
        }
        Ok(())
    }

    /// Text of a `SYNC` file.
    pub fn to_file(&self) -> String {
        let mut s = String::from("# TalusDB hub sync. Delete this file to stop syncing.\n");
        s.push_str(&format!("hub = {}\ntoken = {}\n", self.hub, self.token));
        if let Some(ca) = &self.ca {
            s.push_str(&format!("ca = {}\n", ca.display()));
        }
        if let Some(n) = &self.node {
            s.push_str(&format!("node = {n}\n"));
        }
        s.push_str(&format!("max_backlog = {}\npoll_ms = {}\n", self.max_backlog, self.poll.as_millis()));
        s
    }

    /// Parses a `SYNC` file.
    pub fn parse(text: &str) -> Result<Self> {
        let bad = Error::InvalidOptions("SYNC file line");
        let mut c = Self::new("", "");
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(bad)?;
            let v = v.trim();
            match k.trim() {
                "hub" => c.hub = v.to_owned(),
                "ca" => c.ca = Some(v.into()),
                "token" => c.token = v.to_owned(),
                "node" => c.node = Some(v.to_owned()),
                "max_backlog" => c.max_backlog = v.parse().map_err(|_| bad)?,
                "poll_ms" => c.poll = Duration::from_millis(v.parse().map_err(|_| bad)?),
                _ => return Err(Error::InvalidOptions("SYNC file has an unknown key")),
            }
        }
        c.validate()?;
        Ok(c)
    }

    /// The config that switches sync on for the database in `dir`: its
    /// `SYNC` file, else the `TALUS_HUB` and `TALUS_HUB_TOKEN` environment
    /// variables (with optional `TALUS_HUB_CA` and `TALUS_NODE`). `None` if
    /// neither is set.
    pub fn detect<E: Env>(env: &E, dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(SYNC_FILE);
        if env.exists(&path) {
            let f = env.open(&path, OpenMode::Read)?;
            let len = usize::try_from(f.len()?).map_err(|_| Error::TooLarge("SYNC file"))?;
            if len > 64 << 10 {
                return Err(Error::TooLarge("SYNC file"));
            }
            let mut buf = vec![0u8; len];
            f.read_exact_at(&mut buf, 0)?;
            let text =
                core::str::from_utf8(&buf).map_err(|_| Error::InvalidOptions("SYNC file is not UTF-8"))?;
            return Self::parse(text).map(Some);
        }
        let (Ok(hub), Ok(token)) = (std::env::var("TALUS_HUB"), std::env::var("TALUS_HUB_TOKEN")) else {
            return Ok(None);
        };
        if hub.is_empty() {
            return Ok(None);
        }
        let mut c = Self::new(hub, token);
        c.ca = std::env::var_os("TALUS_HUB_CA").filter(|p| !p.is_empty()).map(PathBuf::from);
        c.node = std::env::var("TALUS_NODE").ok().filter(|n| !n.is_empty());
        c.validate()?;
        Ok(Some(c))
    }
}

/// Writes a `SYNC` file into the database folder `dir` (readable by the
/// owner only, since it holds the token). The database starts syncing the
/// next time it is opened.
pub fn enable(dir: &Path, config: &SyncConfig) -> Result<()> {
    config.validate()?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(SYNC_FILE);
    let tmp = dir.join("SYNC.tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(config.to_file().as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Removes the `SYNC` file. Returns whether there was one.
pub fn disable(dir: &Path) -> Result<bool> {
    match std::fs::remove_file(dir.join(SYNC_FILE)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// What the shipper has done since the database was opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncStats {
    /// This node's id at the hub.
    pub node: String,
    /// True while connected to the hub.
    pub connected: bool,
    /// Successful connections.
    pub connects: u64,
    /// Log records the hub acknowledged.
    pub records: u64,
    /// Payload bytes the hub acknowledged.
    pub bytes: u64,
    /// Log segments released before the hub had them because the backlog
    /// passed [`SyncConfig::max_backlog`]. (The hub also counts gaps,
    /// including data a database released before sync was switched on.)
    pub lost_segments: u64,
    /// Per shard: the hub has every record before this position.
    pub acked: Vec<Lsn>,
    /// The last connection or send error.
    pub last_error: Option<io::ErrorKind>,
    /// The same error in words, such as why a certificate was refused.
    pub last_error_message: Option<String>,
}

/// Shared between the shipper thread and the rest of the engine.
pub(crate) struct SyncState {
    /// Per shard: log segment the hub's acknowledged position is in. The
    /// flusher releases only segments before it.
    acked_seg: Vec<AtomicU64>,
    /// Per shard: log segment flushed data files reach.
    flushed_seg: Vec<AtomicU64>,
    stop: (Mutex<bool>, Condvar),
    stats: Mutex<SyncStats>,
}

impl SyncState {
    /// Highest segment of shard `k` that may be released before: flushed
    /// and acknowledged.
    pub(crate) fn release_limit(&self, k: usize, flushed: u64) -> u64 {
        if let Some(f) = self.flushed_seg.get(k) {
            f.fetch_max(flushed, Ordering::Relaxed);
        }
        let acked = self.acked_seg.get(k).map_or(0, |a| a.load(Ordering::Acquire));
        flushed.min(acked)
    }

    pub(crate) fn stats(&self) -> SyncStats {
        lock(&self.stats).clone()
    }

    /// Notes a failed connection or send.
    fn failed(&self, e: &io::Error) {
        let mut st = lock(&self.stats);
        st.connected = false;
        st.last_error = Some(e.kind());
        st.last_error_message = Some(e.to_string());
    }

    pub(crate) fn request_stop(&self) {
        *lock(&self.stop.0) = true;
        self.stop.1.notify_all();
    }

    fn stopped(&self) -> bool {
        *lock(&self.stop.0)
    }

    /// Waits up to `d`; returns true if asked to stop.
    fn pause(&self, d: Duration) -> bool {
        let g = lock(&self.stop.0);
        if *g {
            return true;
        }
        let (g, _) = self.stop.1.wait_timeout(g, d).unwrap_or_else(PoisonError::into_inner);
        *g
    }
}

/// Everything the shipper thread needs, prepared during open.
pub(crate) struct Setup<E: Env> {
    pub state: Arc<SyncState>,
    config: SyncConfig,
    shipper: Box<dyn Shipper>,
    node: String,
    incarnation: u64,
    acks: Vec<Lsn>,
    ack_wal: Wal<E>,
}

fn random_u64() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.write_u128(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()),
    );
    h.write_u32(std::process::id());
    h.finish()
}

/// Encodes the acknowledged positions of every shard as one record.
fn encode_acks(acks: &[Lsn], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&(acks.len() as u32).to_le_bytes());
    for a in acks {
        out.extend_from_slice(&a.segment.to_le_bytes());
        out.extend_from_slice(&a.offset.to_le_bytes());
    }
}

fn decode_acks(b: &[u8]) -> Result<Vec<Lsn>> {
    let bad = |_| Error::Corrupt("sync checkpoint");
    let mut c = Cursor::new(b);
    let n = c.u32().map_err(bad)? as usize;
    if n > 4096 {
        return Err(Error::Corrupt("sync checkpoint"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(Lsn { segment: c.u64().map_err(bad)?, offset: c.u64().map_err(bad)? });
    }
    if !c.is_empty() {
        return Err(Error::Corrupt("sync checkpoint"));
    }
    Ok(out)
}

/// Reads or creates the node's identity: `node`, then `incarnation`.
fn identity<E: Env>(env: &E, sync_dir: &Path, configured: Option<&str>) -> Result<(String, u64)> {
    let path = sync_dir.join("ID");
    let (mut node, mut inc) = (None, None);
    if env.exists(&path) {
        let f = env.open(&path, OpenMode::Read)?;
        let len = usize::try_from(f.len()?).map_err(|_| Error::Corrupt("sync id"))?;
        let mut buf = vec![0u8; len.min(4096)];
        f.read_exact_at(&mut buf, 0)?;
        let text = String::from_utf8_lossy(&buf);
        for line in text.lines() {
            match line.split_once('=') {
                Some(("node", v)) => node = Some(v.trim().to_owned()),
                Some(("incarnation", v)) => inc = v.trim().parse::<u64>().ok(),
                _ => {}
            }
        }
    }
    let have = (node.clone(), inc);
    let node = node.filter(|n| !n.is_empty()).unwrap_or_else(|| format!("node-{:016x}", random_u64()));
    let inc = inc.unwrap_or_else(random_u64);
    if have != (Some(node.clone()), Some(inc)) {
        let tmp = sync_dir.join("ID.tmp");
        let _ = env.remove(&tmp);
        let f = env.open(&tmp, OpenMode::CreateNew)?;
        f.write_all_at(format!("node={node}\nincarnation={inc}\n").as_bytes(), 0)?;
        f.sync_data()?;
        drop(f);
        env.rename(&tmp, &path)?;
        env.sync_dir(sync_dir)?;
    }
    Ok((configured.map_or(node, str::to_owned), inc))
}

impl<E: Env + Clone> Setup<E> {
    /// Loads the sync state of the database in `dir`.
    pub(crate) fn open(
        env: &E,
        dir: &Path,
        shards: usize,
        config: SyncConfig,
        shipper: Box<dyn Shipper>,
    ) -> Result<Self> {
        config.validate()?;
        // Not "sync": on case-insensitive file systems (macOS) that is the SYNC file.
        let sync_dir = dir.join("ship");
        env.create_dir_all(&sync_dir)?;
        let (node, incarnation) = identity(env, &sync_dir, config.node.as_deref())?;
        let ack_dir = sync_dir.join("acks");
        let mut acks = vec![Lsn::default(); shards];
        let mut last = None;
        talus_wal::replay(env, &ack_dir, Lsn::default(), &mut Vec::new(), |_, p| {
            last = Some(p.to_vec());
            Ok(())
        })?;
        if let Some(p) = last {
            let got = decode_acks(&p)?;
            for (a, g) in acks.iter_mut().zip(got) {
                *a = g;
            }
        }
        let ack_wal = Wal::open(
            env.clone(),
            &ack_dir,
            talus_wal::Options { segment_size: 1 << 20, recycle: 1, buffer_capacity: 64 << 10 },
        )?;
        let mut buf = Vec::new();
        encode_acks(&acks, &mut buf);
        ack_wal.append(&buf, Durability::Synced)?;
        ack_wal.release_before(ack_wal.current_segment())?;
        let state = Arc::new(SyncState {
            acked_seg: acks.iter().map(|a| AtomicU64::new(a.segment)).collect(),
            flushed_seg: (0..shards).map(|_| AtomicU64::new(0)).collect(),
            stop: (Mutex::new(false), Condvar::new()),
            stats: Mutex::new(SyncStats { node: node.clone(), acked: acks.clone(), ..SyncStats::default() }),
        });
        Ok(Self { state, config, shipper, node, incarnation, acks, ack_wal })
    }

    /// Notes where flushed data of shard `k` reaches after recovery.
    pub(crate) fn set_flushed(&self, k: usize, seg: u64) {
        if let Some(f) = self.state.flushed_seg.get(k) {
            f.fetch_max(seg, Ordering::Relaxed);
        }
    }
}

/// The shipper thread.
pub(crate) fn run<E: Env + Clone>(inner: Arc<Inner<E>>, dir: PathBuf, setup: Setup<E>) {
    let Setup { state, config, mut shipper, node, incarnation, mut acks, ack_wal } = setup;
    let shards = inner.shards.len();
    let mut tails: Vec<Tail<E>> = (0..shards)
        .map(|k| Tail::new(inner.env.clone(), &shard_dir(&dir, k), acks.get(k).copied().unwrap_or_default()))
        .collect();
    let mut frames = Frames::new();
    let mut connected = false;
    let mut backoff = Duration::from_millis(100);
    let mut ack_buf = Vec::new();
    let mut acks_dirty = false;
    let mut last_persist = Instant::now();
    let per_shard_backlog = config.max_backlog / shards.max(1) as u64;

    while !state.stopped() {
        // Backlog cap: release the oldest unacknowledged segments.
        for (k, shard) in inner.shards.iter().enumerate() {
            let seg_size = inner.opts.wal.segment_size.max(1);
            let keep = (per_shard_backlog / seg_size).max(2);
            let cur = shard.wal.current_segment();
            let Some(a) = acks.get_mut(k) else { continue };
            if cur.saturating_sub(a.segment) > keep {
                let to = cur - keep;
                lock(&state.stats).lost_segments += to.saturating_sub(a.segment.max(1));
                *a = Lsn { segment: to, offset: 0 };
                acks_dirty = true;
                publish_ack(&state, &inner, k, *a);
            }
        }

        if !connected {
            match shipper.hello(&node, incarnation, shards as u32) {
                Ok(cks) => {
                    connected = true;
                    backoff = Duration::from_millis(100);
                    for (k, ck) in cks.into_iter().enumerate() {
                        // The hub is the authority on what it has. A
                        // position the backlog cap moved past is lost
                        // anyway; the tail reports it as skipped.
                        if let (Some(t), Some(a)) = (tails.get_mut(k), acks.get_mut(k)) {
                            // A hub with nothing gets the log from its first
                            // segment; if that is gone, the hub is told so.
                            let start = if ck == Lsn::default() {
                                Lsn { segment: 1, offset: talus_wal::HEADER_LEN as u64 }
                            } else {
                                ck
                            };
                            t.seek(start);
                            if *a != ck {
                                *a = ck;
                                acks_dirty = true;
                                publish_ack(&state, &inner, k, ck);
                            }
                        }
                    }
                    let mut st = lock(&state.stats);
                    st.connected = true;
                    st.connects += 1;
                }
                Err(e) => {
                    state.failed(&e);
                    persist(&ack_wal, &acks, &mut ack_buf, &mut acks_dirty, &mut last_persist, true);
                    if state.pause(backoff) {
                        break;
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            }
        }

        let mut sent_any = false;
        for k in 0..shards {
            let Some(t) = tails.get_mut(k) else { continue };
            frames.reset(k as u32);
            let read = t.read(MAX_SEND, |at, p| frames.push(at, p));
            let read = match read {
                Ok(r) => r,
                Err(e) => {
                    let mut st = lock(&state.stats);
                    st.last_error_message = Some(format!("reading the log: {e}"));
                    st.last_error = Some(match e {
                        talus_wal::Error::Io(k) | talus_wal::Error::Poisoned(k) => k,
                        _ => io::ErrorKind::InvalidData,
                    });
                    continue;
                }
            };
            if read.skipped {
                frames.set_skipped();
            }
            if frames.is_empty() {
                continue;
            }
            sent_any = true;
            match shipper.ship(&frames) {
                Ok(end) => {
                    if let Some(a) = acks.get_mut(k) {
                        *a = (*a).max(end);
                        acks_dirty = true;
                        publish_ack(&state, &inner, k, *a);
                    }
                    let mut st = lock(&state.stats);
                    st.records += frames.records();
                    st.bytes += (frames.bytes() as u64)
                        .saturating_sub(frames.records() * talus_ship::proto::FRAME_HEADER as u64);
                }
                Err(e) => {
                    connected = false;
                    shipper.disconnect();
                    state.failed(&e);
                    // Resend from the last acknowledged position.
                    for (t, a) in tails.iter_mut().zip(&acks) {
                        t.seek(*a);
                    }
                    break;
                }
            }
        }
        persist(&ack_wal, &acks, &mut ack_buf, &mut acks_dirty, &mut last_persist, false);
        if connected {
            lock(&state.stats).acked.clone_from(&acks);
        }
        if !sent_any && state.pause(config.poll) {
            break;
        }
    }
    shipper.disconnect();
    persist(&ack_wal, &acks, &mut ack_buf, &mut acks_dirty, &mut last_persist, true);
    let _ = ack_wal.flush(true);
    let mut st = lock(&state.stats);
    st.connected = false;
    st.acked = acks;
}

/// Makes an acknowledged position of shard `k` visible to the flusher and
/// releases segments that are now both flushed and acknowledged.
fn publish_ack<E: Env>(state: &SyncState, inner: &Inner<E>, k: usize, a: Lsn) {
    if let Some(s) = state.acked_seg.get(k) {
        s.store(a.segment, Ordering::Release);
    }
    let flushed = state.flushed_seg.get(k).map_or(0, |f| f.load(Ordering::Relaxed));
    if let Some(shard) = inner.shards.get(k) {
        // A failure only leaves extra segments behind for the next release.
        let _ = shard.wal.release_before(flushed.min(a.segment));
    }
}

/// Writes the acknowledged positions, at most once a second unless `now`.
/// A lost write only means older positions after a crash: segments are kept
/// longer and the hub's own checkpoint decides what is resent.
fn persist<E: Env>(
    wal: &Wal<E>,
    acks: &[Lsn],
    buf: &mut Vec<u8>,
    dirty: &mut bool,
    last: &mut Instant,
    now: bool,
) {
    if !*dirty || (!now && last.elapsed() < Duration::from_secs(1)) {
        return;
    }
    encode_acks(acks, buf);
    let seg = wal.current_segment();
    if wal.append(buf, Durability::Written).is_ok() {
        *dirty = false;
        *last = Instant::now();
        // Every record holds all shards, so older segments are not needed.
        if wal.current_segment() != seg {
            let _ = wal.release_before(wal.current_segment());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_file_round_trips() {
        let mut c = SyncConfig::new("tcp://hub:7070", "s3cret");
        c.node = Some("edge-1".into());
        c.max_backlog = 5 << 20;
        c.poll = Duration::from_millis(50);
        assert_eq!(SyncConfig::parse(&c.to_file()).unwrap(), c);
        assert!(!format!("{c:?}").contains("s3cret"));
        if cfg!(feature = "tls") {
            c.hub = "tls://hub:7070".into();
            c.ca = Some(std::env::temp_dir().join("hub ca.pem"));
            assert_eq!(SyncConfig::parse(&c.to_file()).unwrap(), c);
            c.ca = Some("ca.pem".into());
            assert!(c.validate().is_err(), "relative path");
        } else {
            assert!(SyncConfig::parse("hub = tls://h:1\ntoken = t\n").is_err());
        }
        assert!(SyncConfig::parse("hub = tcp://h:1\ntoken = t\nca = /ca.pem\n").is_err(), "ca without TLS");
        assert!(SyncConfig::parse("hub = tcp://h:1\n").is_err(), "token required");
        assert!(SyncConfig::parse("hub = https://h:1\ntoken = t\n").is_err());
        assert!(SyncConfig::parse("hub = tcp://h:1\ntoken = t\ncolour = red\n").is_err());
        assert!(SyncConfig::parse("hub = tcp://h:1\ntoken = t\npoll_ms = 0\n").is_err());
        let d = SyncConfig::parse("# c\n\nhub=h:1\ntoken=t\n").unwrap();
        assert_eq!((d.hub.as_str(), d.node, d.max_backlog), ("h:1", None, 1 << 30));
    }

    #[test]
    fn acks_round_trip() {
        let a = vec![Lsn { segment: 3, offset: 90 }, Lsn::default()];
        let mut b = Vec::new();
        encode_acks(&a, &mut b);
        assert_eq!(decode_acks(&b).unwrap(), a);
        for cut in 0..b.len() {
            assert!(decode_acks(&b[..cut]).is_err());
        }
    }
}
