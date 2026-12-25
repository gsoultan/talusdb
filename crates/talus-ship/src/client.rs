//! The node side: the [`Shipper`] trait and its TCP implementation.

use std::io::{self, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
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

/// Where a hub is and how to talk to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubAddr {
    /// `host:port`.
    pub addr: String,
    /// Encrypt the connection and check the hub's certificate.
    pub tls: bool,
}

/// Parses a hub address: `tls://host:port` (encrypted), or
/// `tcp://host:port`, `talus://host:port` or `host:port` (not encrypted).
pub fn parse_hub_addr(url: &str) -> io::Result<HubAddr> {
    let url = url.trim();
    let (tls, rest) = match url.split_once("://") {
        Some(("tls", rest)) if cfg!(feature = "tls") => (true, rest),
        Some(("tls", _)) => {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "this program was built without TLS"));
        }
        Some(("tcp" | "talus", rest)) => (false, rest),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hub address must start with tls://, tcp:// or talus://",
            ));
        }
        None => (false, url),
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || !rest.contains(':') || rest.contains('/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "hub address must be host:port"));
    }
    Ok(HubAddr { addr: rest.to_owned(), tls })
}

/// The connection to the hub. The protocol is one question, one answer, so
/// a single stream serves both directions.
enum Stream {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.flush(),
        }
    }
}

/// A [`Shipper`] over TLS (`tls://` hubs) or plain TCP.
///
/// Over plain TCP the token and the data travel unencrypted: use it only on
/// a trusted network or through a tunnel (WireGuard, SSH).
pub struct TcpShipper {
    hub: HubAddr,
    ca: Option<PathBuf>,
    token: Vec<u8>,
    timeout: Duration,
    conn: Option<BufReader<Stream>>,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
    zbuf: Vec<u8>,
}

impl core::fmt::Debug for TcpShipper {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpShipper").field("hub", &self.hub).field("ca", &self.ca).finish_non_exhaustive()
    }
}

impl TcpShipper {
    /// A shipper to the hub at `url` (see [`parse_hub_addr`]).
    pub fn new(url: &str, token: &str) -> io::Result<Self> {
        let hub = parse_hub_addr(url)?;
        #[cfg(feature = "tls")]
        if hub.tls {
            crate::tls::server_name(&hub.addr)?;
        }
        Ok(Self {
            hub,
            ca: None,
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

    /// For `tls://` hubs: trust only the certificates in this PEM file, not
    /// the operating system's. It is read at each connect, so a replaced
    /// file is picked up and a missing one is a connection error.
    pub fn with_ca(mut self, ca: Option<PathBuf>) -> Self {
        self.ca = ca;
        self
    }

    fn connect(&mut self) -> io::Result<()> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "hub address did not resolve");
        for a in self.hub.addr.to_socket_addrs()? {
            let conn = TcpStream::connect_timeout(&a, self.timeout).and_then(|s| {
                s.set_nodelay(true)?;
                s.set_read_timeout(Some(self.timeout))?;
                s.set_write_timeout(Some(self.timeout))?;
                self.secure(s)
            });
            match conn {
                Ok(s) => {
                    self.conn = Some(BufReader::new(s));
                    return Ok(());
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Wraps a new connection in TLS if the address asks for it.
    fn secure(&self, s: TcpStream) -> io::Result<Stream> {
        if !self.hub.tls {
            return Ok(Stream::Plain(s));
        }
        #[cfg(feature = "tls")]
        {
            let config = crate::tls::client_config(self.ca.as_deref())?;
            let name = crate::tls::server_name(&self.hub.addr)?;
            Ok(Stream::Tls(Box::new(crate::tls::connect(config, name, s)?)))
        }
        #[cfg(not(feature = "tls"))]
        Err(io::Error::new(io::ErrorKind::Unsupported, "this program was built without TLS"))
    }

    fn call(&mut self, m: &Message<'_>) -> io::Result<Message<'_>> {
        let Some(conn) = self.conn.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "not connected"));
        };
        let res = proto::write_message(conn.get_mut(), m, &mut self.wbuf);
        if let Err(e) = res {
            self.conn = None;
            return Err(e);
        }
        match proto::read_message(conn, &mut self.rbuf) {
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
        let plain = |a: &str| HubAddr { addr: a.into(), tls: false };
        assert_eq!(parse_hub_addr("tcp://hub.local:7070").unwrap(), plain("hub.local:7070"));
        assert_eq!(parse_hub_addr("talus://10.0.0.1:7070/").unwrap(), plain("10.0.0.1:7070"));
        assert_eq!(parse_hub_addr("[::1]:7070").unwrap(), plain("[::1]:7070"));
        // Never plain TCP by accident: encrypted, or refused.
        match parse_hub_addr("tls://hub.local:7070") {
            Ok(h) => assert_eq!(h, HubAddr { addr: "hub.local:7070".into(), tls: true }),
            Err(e) => assert!(!cfg!(feature = "tls") && e.kind() == io::ErrorKind::Unsupported),
        }
        assert!(parse_hub_addr("https://hub:443").is_err());
        assert!(parse_hub_addr("TLS://hub:443").is_err());
        assert!(parse_hub_addr("hub").is_err());
        assert!(parse_hub_addr("tcp://hub:1/path").is_err());
    }
}
