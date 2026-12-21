//! The node side: the [`Shipper`] trait and its TCP implementation.

use std::io::{self, BufReader, BufWriter};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use talus_wal::Lsn;

use crate::proto::{self, Frames, Message, VERSION};

/// Sends a node's log records to a hub. The engine's shipper thread drives
/// it: [`Shipper::hello`] after (re)connecting, then [`Shipper::ship`] for
/// each set of records. Any error drops the connection; the engine calls
/// `hello` again after a pause.
pub trait Shipper: Send + 'static {
    /// Connects and introduces the node (see [`Message::Hello`]). Returns,
    /// per shard, the position before which the hub already has every
    /// record (the default position if it has none).
    fn hello(&mut self, node: &str, incarnation: u64, shards: u32) -> io::Result<Vec<Lsn>>;

    /// Sends records and waits for the hub to store them. Returns the
    /// position the hub acknowledged.
    fn ship(&mut self, frames: &Frames) -> io::Result<Lsn>;

    /// Drops the connection, if any.
    fn disconnect(&mut self) {}
}

/// Parses a hub address: `tcp://host:port`, `talus://host:port` or
/// `host:port`.
pub fn parse_hub_addr(url: &str) -> io::Result<String> {
    let url = url.trim();
    let rest = if let Some((scheme, rest)) = url.split_once("://") {
        match scheme {
            "tcp" | "talus" => rest,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "hub address must start with tcp:// or talus:// (TLS is not supported yet)",
                ));
            }
        }
    } else {
        url
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || !rest.contains(':') || rest.contains('/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "hub address must be host:port"));
    }
    Ok(rest.to_owned())
}

/// A [`Shipper`] over plain TCP.
///
/// The token travels unencrypted: run it on a trusted network or through a
/// tunnel (WireGuard, SSH, stunnel) until TLS support lands.
pub struct TcpShipper {
    addr: String,
    token: Vec<u8>,
    timeout: Duration,
    conn: Option<(BufReader<TcpStream>, BufWriter<TcpStream>)>,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
    zbuf: Vec<u8>,
}

impl core::fmt::Debug for TcpShipper {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpShipper").field("addr", &self.addr).finish_non_exhaustive()
    }
}

impl TcpShipper {
    /// A shipper to the hub at `url` (see [`parse_hub_addr`]).
    pub fn new(url: &str, token: &str) -> io::Result<Self> {
        Ok(Self {
            addr: parse_hub_addr(url)?,
            token: token.as_bytes().to_vec(),
            timeout: Duration::from_secs(30),
            conn: None,
            rbuf: Vec::new(),
            wbuf: Vec::new(),
            zbuf: Vec::new(),
        })
    }

    /// Sets the connect, read and write timeout. Default 30 s.
    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    fn connect(&mut self) -> io::Result<()> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "hub address did not resolve");
        for a in self.addr.to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, self.timeout) {
                Ok(s) => {
                    s.set_nodelay(true)?;
                    s.set_read_timeout(Some(self.timeout))?;
                    s.set_write_timeout(Some(self.timeout))?;
                    let r = s.try_clone()?;
                    self.conn = Some((BufReader::new(r), BufWriter::with_capacity(256 << 10, s)));
                    return Ok(());
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn call(&mut self, m: &Message<'_>) -> io::Result<Message<'_>> {
        let Some((r, w)) = self.conn.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "not connected"));
        };
        let res = proto::write_message(w, m, &mut self.wbuf);
        if let Err(e) = res {
            self.conn = None;
            return Err(e);
        }
        match proto::read_message(r, &mut self.rbuf) {
            Ok(Message::Error { code, message }) => {
                let msg = String::from_utf8_lossy(message).into_owned();
                self.conn = None;
                Err(io::Error::new(code.kind(), format!("hub: {msg}")))
            }
            Ok(m) => Ok(m),
            Err(e) => {
                self.conn = None;
                Err(e)
            }
        }
    }
}

fn unexpected() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected reply from hub")
}

impl Shipper for TcpShipper {
    fn hello(&mut self, node: &str, incarnation: u64, shards: u32) -> io::Result<Vec<Lsn>> {
        self.conn = None;
        self.connect()?;
        let token = core::mem::take(&mut self.token);
        let res = match self.call(&Message::Hello {
            version: VERSION,
            token: &token,
            node: node.as_bytes(),
            incarnation,
            shards,
        }) {
            Ok(Message::Welcome { checkpoints }) if checkpoints.len() == shards as usize => Ok(checkpoints),
            Ok(_) => Err(unexpected()),
            Err(e) => Err(e),
        };
        self.token = token;
        if res.is_err() {
            self.conn = None;
        }
        res
    }

    fn ship(&mut self, frames: &Frames) -> io::Result<Lsn> {
        let mut z = core::mem::take(&mut self.zbuf);
        let res = match frames.message(&mut z) {
            Ok(m) => match self.call(&m) {
                Ok(Message::Ack { shard, end }) if shard == frames.shard() => Ok(end),
                Ok(_) => Err(unexpected()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        self.zbuf = z;
        if res.is_err() {
            self.conn = None;
        }
        res
    }

    fn disconnect(&mut self) {
        self.conn = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_addresses() {
        assert_eq!(parse_hub_addr("tcp://hub.local:7070").unwrap(), "hub.local:7070");
        assert_eq!(parse_hub_addr("talus://10.0.0.1:7070/").unwrap(), "10.0.0.1:7070");
        assert_eq!(parse_hub_addr("[::1]:7070").unwrap(), "[::1]:7070");
        assert!(parse_hub_addr("https://hub:443").is_err());
        assert!(parse_hub_addr("hub").is_err());
        assert!(parse_hub_addr("tcp://hub:1/path").is_err());
    }
}
