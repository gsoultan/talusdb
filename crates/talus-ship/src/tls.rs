//! TLS 1.3 for the sync protocol, both ends.
//!
//! The protocol inside is the same as over plain TCP. The node checks the
//! hub's certificate before it sends its token; the hub then checks the
//! token. There is no way to skip the certificate check and no fallback to
//! plain TCP.

use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
pub use rustls::{ClientConfig, ServerConfig};
use rustls::{ClientConnection, RootCertStore, ServerConnection, StreamOwned};

fn invalid(what: &str, e: impl core::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{what}: {e}"))
}

fn certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let list = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| invalid(&path.display().to_string(), e))?;
    if list.is_empty() {
        return Err(invalid(&path.display().to_string(), "no certificate in this file"));
    }
    Ok(list)
}

/// Settings for a node. The hub's certificate must be signed by (or be) a
/// certificate in the PEM file `ca`. Without `ca`, the certificates the
/// operating system trusts are used.
pub fn client_config(ca: Option<&Path>) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca {
        for c in certs(path)? {
            roots.add(c).map_err(|e| invalid(&path.display().to_string(), e))?;
        }
    } else {
        // Some of a system's certificates may be unusable; the rest count.
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if roots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "this system has no trusted certificates; set ca to the hub's certificate file",
            ));
        }
    }
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| invalid("TLS", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Settings for a hub, from a PEM certificate chain and its private key.
pub fn server_config(cert: &Path, key: &Path) -> io::Result<Arc<ServerConfig>> {
    let chain = certs(cert)?;
    let key_der = PrivateKeyDer::from_pem_file(key).map_err(|e| invalid(&key.display().to_string(), e))?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| invalid("TLS", e))?
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map_err(|e| invalid(&cert.display().to_string(), e))?;
    Ok(Arc::new(config))
}

/// The name a hub's certificate must carry, from a `host:port` address.
pub(crate) fn server_name(addr: &str) -> io::Result<ServerName<'static>> {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    ServerName::try_from(host.to_owned()).map_err(|e| invalid("hub address", e))
}

/// Does the node's side of the handshake, including the certificate check.
pub(crate) fn connect<S: Read + Write>(
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    mut sock: S,
) -> io::Result<StreamOwned<ClientConnection, S>> {
    let mut conn = ClientConnection::new(config, name).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    Ok(StreamOwned::new(conn, sock))
}

/// A hub's encrypted connection to one node. Like a `TcpStream`, it is read
/// and written through shared references, so one thread can hold a reader
/// and a writer.
pub struct ServerStream<S: Read + Write>(RefCell<StreamOwned<ServerConnection, S>>);

impl<S: Read + Write> core::fmt::Debug for ServerStream<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerStream").finish_non_exhaustive()
    }
}

/// Does the hub's side of the handshake on a new connection. Set timeouts
/// on `sock` first: the peer is not known yet.
pub fn accept<S: Read + Write>(config: Arc<ServerConfig>, mut sock: S) -> io::Result<ServerStream<S>> {
    let mut conn = ServerConnection::new(config).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    Ok(ServerStream(RefCell::new(StreamOwned::new(conn, sock))))
}

fn busy<E>(_: E) -> io::Error {
    io::Error::other("connection is already in use")
}

impl<S: Read + Write> Read for &ServerStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_borrow_mut().map_err(busy)?.read(buf)
    }
}

impl<S: Read + Write> Write for &ServerStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_borrow_mut().map_err(busy)?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.try_borrow_mut().map_err(busy)?.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_addresses() {
        assert_eq!(server_name("hub.local:7070").unwrap().to_str(), "hub.local");
        assert_eq!(server_name("10.0.0.1:7070").unwrap().to_str(), "10.0.0.1");
        assert_eq!(server_name("[::1]:7070").unwrap().to_str(), "::1");
        assert!(server_name("bad name:1").is_err());
    }
}
