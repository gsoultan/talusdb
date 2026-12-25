//! A TalusDB hub: a database that many TalusDB nodes ship their logs to
//! (DESIGN.md 13.5).
//!
//! Each node's engine tails its write-ahead log and sends the records over
//! the `talus-ship` protocol. The hub writes the rows into its own
//! database, optionally tagged with a `node` field, and keeps a checkpoint
//! per node and shard: the position before which it has every record.
//!
//! # Delivery
//!
//! A node resends from the hub's checkpoint after any reconnect, and the
//! hub skips records before it, so a lost acknowledgment never stores rows
//! twice. Rows reach the hub's log (synced) before the checkpoint moves.
//! The one gap: if the hub itself crashes after syncing rows but before
//! syncing the checkpoint that covers them, the node resends that last
//! message and its rows are stored twice. Closing that gap needs the
//! checkpoint inside the same log record as the rows (a follow-up).
//!
//! ```no_run
//! use std::sync::Arc;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let dir = std::path::Path::new("/var/lib/talus-hub");
//! let db = Arc::new(talus::Talus::open(dir)?);
//! let opts = talus_hub::HubOptions::new(vec!["s3cret".into()]);
//! let hub = Arc::new(talus_hub::Hub::open(talus::RealEnv::new(), db, dir, opts)?);
//! let tls = talus::ship::tls::server_config("cert.pem".as_ref(), "key.pem".as_ref())?;
//! hub.serve_tls(std::net::TcpListener::bind("0.0.0.0:7070")?, tls)?;
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]

mod checkpoints;

use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use talus::ship::proto::{self, ErrorCode, Message};
use talus::ship::tls::{self, ServerConfig};
use talus::{Durability, Env, Talus, WriteBatch};
use talus_wal::Lsn;

use checkpoints::Checkpoints;
pub use checkpoints::NodeState;

/// Hub settings.
#[derive(Clone)]
pub struct HubOptions {
    /// Tokens nodes may present. Empty accepts any node (for tests and
    /// trusted networks only).
    pub tokens: Vec<String>,
    /// Field added to every row with the id of the node it came from;
    /// `None` adds nothing. Default `node`.
    pub node_field: Option<String>,
    /// Most connections served at once. Default 1024.
    pub max_connections: usize,
    /// A connection idle this long is closed. Default 5 minutes.
    pub idle_timeout: Duration,
}

impl core::fmt::Debug for HubOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HubOptions")
            .field("tokens", &self.tokens.len())
            .field("node_field", &self.node_field)
            .field("max_connections", &self.max_connections)
            .field("idle_timeout", &self.idle_timeout)
            .finish()
    }
}

impl HubOptions {
    /// Options accepting `tokens`, with defaults for the rest.
    pub fn new(tokens: Vec<String>) -> Self {
        Self {
            tokens,
            node_field: Some("node".into()),
            max_connections: 1024,
            idle_timeout: Duration::from_secs(300),
        }
    }
}

/// Most bytes written per hub batch.
const HUB_BATCH: usize = 1 << 20;
/// A new TLS connection may be silent this long before it is set up.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The hub: a database plus the checkpoints of the nodes that ship to it.
/// Share it between connection threads with `Arc`.
pub struct Hub<E: Env + Clone> {
    db: Arc<Talus<E>>,
    opts: HubOptions,
    checkpoints: Checkpoints<E>,
    /// One writer per node at a time, so two connections of one node (an
    /// old one not yet timed out, and its replacement) never interleave.
    node_locks: Mutex<HashMap<Vec<u8>, Arc<Mutex<()>>>>,
    connections: AtomicUsize,
}

impl<E: Env + Clone> core::fmt::Debug for Hub<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hub").field("opts", &self.opts).finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Constant-time comparison, so a token cannot be guessed byte by byte from
/// response times.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

struct Conn<'a> {
    node: Option<(Vec<u8>, u64, u32)>,
    batch: WriteBatch,
    scratch: Vec<u8>,
    wbuf: Vec<u8>,
    tag: Option<(&'a str, String)>,
}

impl<E: Env + Clone> Hub<E> {
    /// Opens the hub's checkpoints in `dir` (a `hub` folder is made inside
    /// it; it may be the database's own folder) for `db`.
    pub fn open(env: E, db: Arc<Talus<E>>, dir: &Path, opts: HubOptions) -> talus::Result<Self> {
        let checkpoints = Checkpoints::open(env, &dir.join("hub"))?;
        Ok(Self {
            db,
            opts,
            checkpoints,
            node_locks: Mutex::new(HashMap::new()),
            connections: AtomicUsize::new(0),
        })
    }

    /// The database rows are written to.
    pub fn db(&self) -> &Arc<Talus<E>> {
        &self.db
    }

    /// What the hub knows of every node that ever shipped to it.
    pub fn nodes(&self) -> Vec<NodeState> {
        self.checkpoints.all()
    }

    /// Accepts connections from `listener` until it fails, serving each on
    /// its own thread. Nothing is encrypted: for networks you trust.
    pub fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        self.accept(&listener, None)
    }

    /// Like [`Hub::serve`], but every connection must use TLS. Make `tls`
    /// with [`talus::ship::tls::server_config`].
    pub fn serve_tls(self: Arc<Self>, listener: TcpListener, tls: Arc<ServerConfig>) -> io::Result<()> {
        self.accept(&listener, Some(tls))
    }

    fn accept(self: Arc<Self>, listener: &TcpListener, tls: Option<Arc<ServerConfig>>) -> io::Result<()> {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(e) => return Err(e),
            };
            if self.connections.load(Ordering::Relaxed) >= self.opts.max_connections {
                drop(stream);
                continue;
            }
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(self.opts.idle_timeout));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            let (hub, tls) = (Arc::clone(&self), tls.clone());
            hub.connections.fetch_add(1, Ordering::Relaxed);
            let spawned = std::thread::Builder::new().name("talus-hub-conn".into()).spawn(move || {
                let r = match tls {
                    None => hub.handle(BufReader::new(&stream), BufWriter::new(&stream)),
                    Some(t) => {
                        // Nobody has shown a token yet: no long waits.
                        let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                        tls::accept(t, &stream).and_then(|s| {
                            let _ = stream.set_read_timeout(Some(hub.opts.idle_timeout));
                            hub.handle(BufReader::new(&s), BufWriter::new(&s))
                        })
                    }
                };
                hub.connections.fetch_sub(1, Ordering::Relaxed);
                drop(r);
            });
            if spawned.is_err() {
                self.connections.fetch_sub(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    /// Serves one connection until the node disconnects or breaks the
    /// protocol.
    pub fn handle(&self, mut r: impl Read, mut w: impl Write) -> io::Result<()> {
        let mut rbuf = Vec::new();
        let mut conn =
            Conn { node: None, batch: WriteBatch::new(), scratch: Vec::new(), wbuf: Vec::new(), tag: None };
        loop {
            let msg = match proto::read_message(&mut r, &mut rbuf) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => {
                    let _ = self.reply_err(&mut w, &mut conn, ErrorCode::BadRequest, "malformed message");
                    return Err(e);
                }
            };
            let reply = self.on_message(msg, &mut conn);
            match reply {
                Ok(m) => proto::write_message(&mut w, &m, &mut conn.wbuf)?,
                Err((code, why)) => {
                    self.reply_err(&mut w, &mut conn, code, why)?;
                    return Err(io::Error::new(code.kind(), why));
                }
            }
        }
    }

    fn reply_err(
        &self,
        w: &mut impl Write,
        conn: &mut Conn<'_>,
        code: ErrorCode,
        why: &str,
    ) -> io::Result<()> {
        proto::write_message(w, &Message::Error { code, message: why.as_bytes() }, &mut conn.wbuf)
    }

    fn on_message<'c>(
        &'c self,
        msg: Message<'_>,
        conn: &mut Conn<'c>,
    ) -> Result<Message<'static>, (ErrorCode, &'static str)> {
        match msg {
            Message::Hello { version, token, node, incarnation, shards } => {
                if version != proto::VERSION {
                    return Err((ErrorCode::Version, "unsupported protocol version"));
                }
                if !self.opts.tokens.is_empty() && !self.opts.tokens.iter().any(|t| same(t.as_bytes(), token))
                {
                    return Err((ErrorCode::Unauthorized, "bad token"));
                }
                let name = core::str::from_utf8(node)
                    .map_err(|_| (ErrorCode::BadRequest, "node id is not UTF-8"))?;
                if name.is_empty() || shards == 0 || shards > 4096 {
                    return Err((ErrorCode::BadRequest, "bad node id or shard count"));
                }
                let checkpoints = self
                    .checkpoints
                    .hello(node, incarnation, shards)
                    .map_err(|_| (ErrorCode::Unavailable, "could not store checkpoint"))?;
                conn.tag = self.opts.node_field.as_deref().map(|f| (f, name.to_owned()));
                conn.node = Some((node.to_vec(), incarnation, shards));
                Ok(Message::Welcome { checkpoints })
            }
            Message::Frames { shard, skipped, codec, raw_len, data, .. } => {
                let Some((node, incarnation, shards)) = conn.node.clone() else {
                    return Err((ErrorCode::BadRequest, "frames before hello"));
                };
                if shard >= shards {
                    return Err((ErrorCode::BadRequest, "shard out of range"));
                }
                let node_lock = {
                    let mut locks = lock(&self.node_locks);
                    Arc::clone(locks.entry(node.clone()).or_default())
                };
                let _g = lock(&node_lock);
                let from = self
                    .checkpoints
                    .get(&node, incarnation, shard)
                    .ok_or((ErrorCode::BadRequest, "node replaced"))?;
                let acked = self.apply(conn, from, codec, raw_len, data)?;
                if acked > from || skipped {
                    self.checkpoints
                        .advance(&node, incarnation, shard, acked, skipped)
                        .map_err(|_| (ErrorCode::Unavailable, "could not store checkpoint"))?;
                }
                Ok(Message::Ack { shard, end: acked })
            }
            _ => Err((ErrorCode::BadRequest, "unexpected message")),
        }
    }

    /// Writes the records at or after `from` and syncs them. Returns the
    /// position the hub now has everything before.
    fn apply(
        &self,
        conn: &mut Conn<'_>,
        from: Lsn,
        codec: u8,
        raw_len: u32,
        data: &[u8],
    ) -> Result<Lsn, (ErrorCode, &'static str)> {
        let db = &*self.db;
        let tag = conn.tag.as_ref().map(|(k, v)| (*k, v.as_str()));
        // Batches must fit the hub database's buffers and log segments.
        let o = db.options();
        let max_bytes = HUB_BATCH.min(o.buffer_bytes / 4).min((o.wal.segment_size / 4) as usize).max(1);
        let max_rows = (o.buffer_rows / 4).max(1);
        let batch = &mut conn.batch;
        batch.clear();
        let mut last = from;
        let mut wrote = false;
        let mut prev: Option<Lsn> = None;
        let mut write_err = None;
        let res = proto::for_each_frame(codec, raw_len, data, &mut conn.scratch, |at, payload| {
            if prev.is_some_and(|p| at <= p) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "records out of order"));
            }
            prev = Some(at);
            let after = Lsn {
                segment: at.segment,
                offset: at.offset + (talus_wal::RECORD_HEADER_LEN + payload.len()) as u64,
            };
            if at < from {
                // Already stored: a resend after a lost acknowledgment.
                return Ok(());
            }
            batch
                .append_encoded(payload, tag, max_bytes, max_rows, |b| {
                    wrote = true;
                    db.write_with(b, Durability::Buffered)
                })
                .map_err(|e| {
                    write_err = Some(e);
                    io::Error::other("write")
                })?;
            last = after;
            Ok(())
        });
        if res.is_err() {
            return Err(match write_err {
                None
                | Some(
                    talus::Error::Corrupt(_) | talus::Error::TooLarge(_) | talus::Error::InvalidQuery(_),
                ) => (ErrorCode::BadRequest, "damaged records"),
                Some(_) => (ErrorCode::Unavailable, "hub could not store records"),
            });
        }
        if !batch.is_empty() {
            wrote = true;
            db.write_with(batch, Durability::Buffered)
                .map_err(|_| (ErrorCode::Unavailable, "hub could not store records"))?;
            batch.clear();
        }
        if wrote {
            db.sync().map_err(|_| (ErrorCode::Unavailable, "hub could not sync"))?;
        }
        Ok(last)
    }
}
