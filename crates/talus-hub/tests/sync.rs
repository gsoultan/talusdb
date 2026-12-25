#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
//! End to end: TalusDB nodes ship their logs to a hub over TCP.

use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use talus::ship::{Frames, Shipper, TcpShipper};
use talus::sync::{SyncConfig, SyncStats};
use talus::{Lsn, Options, Query, RealEnv, Talus, WriteBatch};
use talus_hub::{Hub, HubOptions};

const TOKEN: &str = "test-token";

fn tmp(name: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "talus-hub-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn small_opts() -> Options {
    Options {
        shards: 2,
        buffer_bytes: 64 << 10,
        buffer_rows: 2_000,
        wal: talus::WalOptions { segment_size: 64 << 10, recycle: 1, buffer_capacity: 16 << 10 },
        background_compaction: false,
        ..Options::default()
    }
}

/// A hub that can be stopped (closing every connection) and restarted on
/// the same port.
struct TestHub {
    hub: Arc<Hub<RealEnv>>,
    stop: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<JoinHandle<()>>,
}

impl TestHub {
    fn start(dir: &Path, addr: SocketAddr, opts: HubOptions) -> Self {
        let db = Arc::new(Talus::open_with(RealEnv::new(), dir, small_opts()).unwrap());
        let hub = Arc::new(Hub::open(RealEnv::new(), db, dir, opts).unwrap());
        let listener = TcpListener::bind(addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let conns: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let (h, s, c) = (Arc::clone(&hub), Arc::clone(&stop), Arc::clone(&conns));
        let thread = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        c.lock().unwrap().push(stream.try_clone().unwrap());
                        let h = Arc::clone(&h);
                        handlers.push(std::thread::spawn(move || {
                            let r = stream.try_clone().unwrap();
                            let _ = h.handle(std::io::BufReader::new(r), std::io::BufWriter::new(stream));
                        }));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
            for c in c.lock().unwrap().drain(..) {
                let _ = c.shutdown(Shutdown::Both);
            }
            for h in handlers {
                let _ = h.join();
            }
        });
        Self { hub, stop, conns, thread: Some(thread) }
    }

    fn rows(&self) -> u64 {
        let st = self.hub.db().stats();
        st.file_rows + st.memory_rows
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
        drop(self.conns);
        // The hub holds the last reference to the database.
        let hub = Arc::try_unwrap(self.hub).expect("hub still shared");
        drop(hub);
    }
}

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn open_node(dir: &Path, addr: SocketAddr, token: &str, cfg: impl FnOnce(&mut SyncConfig)) -> Talus {
    let mut c = SyncConfig::new(format!("tcp://{addr}"), token);
    c.node = Some("edge-1".into());
    c.poll = Duration::from_millis(10);
    cfg(&mut c);
    let shipper = TcpShipper::new(&c.hub, token).unwrap().with_timeout(Duration::from_secs(5));
    Talus::open_synced(RealEnv::new(), dir, small_opts(), c, Box::new(shipper)).unwrap()
}

fn write_rows(db: &Talus, from: u64, n: u64) {
    let mut b = WriteBatch::new();
    for i in from..from + n {
        b.push(1_766_000_000_000_000_000 + i, b"web-1", 3, format!("GET /item/{i} 200").as_bytes()).unwrap();
        b.field("i", i as i64).unwrap();
        if b.len() == 50 {
            db.write(&b).unwrap();
            b.clear();
        }
    }
    if !b.is_empty() {
        db.write(&b).unwrap();
    }
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stats(db: &Talus) -> SyncStats {
    db.sync_stats().unwrap()
}

/// Every row at the hub, as (i, node field), sorted.
fn hub_rows(hub: &TestHub) -> Vec<(i64, String)> {
    let db = hub.hub.db();
    let mut sc = db.scanner();
    let mut out = Vec::new();
    db.scan(&Query::all(), &mut sc, |row| {
        let i = match row.fields.get("i") {
            Some(talus::Value::Int(i)) => i,
            other => panic!("row without i: {other:?}"),
        };
        let node = match row.fields.get("node") {
            Some(talus::Value::Str(s)) => String::from_utf8_lossy(s).into_owned(),
            _ => String::new(),
        };
        assert_eq!(row.body, format!("GET /item/{i} 200").as_bytes());
        out.push((i, node));
        true
    })
    .unwrap();
    out.sort();
    out
}

fn wal_segments(dir: &Path) -> usize {
    let mut n = 0;
    for k in 0..2 {
        let d = dir.join("wal").join(format!("shard-{k:03}"));
        if let Ok(rd) = std::fs::read_dir(d) {
            n += rd
                .filter_map(|e| e.ok())
                .filter(|e| !e.file_name().to_string_lossy().starts_with("free-"))
                .count();
        }
    }
    n
}

#[test]
fn rows_reach_the_hub_tagged_with_their_node() {
    let addr = free_addr();
    let (hdir, ndir) = (tmp("hub"), tmp("node"));
    let hub = TestHub::start(&hdir, addr, HubOptions::new(vec![TOKEN.into()]));
    let node = open_node(&ndir, addr, TOKEN, |_| ());
    write_rows(&node, 0, 1000);
    wait_for("rows at the hub", || hub.rows() == 1000);
    let rows = hub_rows(&hub);
    assert_eq!(rows.len(), 1000);
    for (k, (i, n)) in rows.iter().enumerate() {
        assert_eq!((*i, n.as_str()), (k as i64, "edge-1"));
    }
    // Rows can be read at the hub before the node hears that they arrived.
    wait_for("acknowledgments", || stats(&node).records >= 20);
    let st = stats(&node);
    assert!(st.connected);
    assert_eq!(st.node, "edge-1");
    assert_eq!(st.records, 20);
    assert_eq!(st.lost_segments, 0);
    let nodes = hub.hub.nodes();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node, "edge-1");
    node.close().unwrap();
    hub.stop();
}

#[test]
fn hub_down_then_up_gets_everything_once_even_after_flushes_and_restarts() {
    let addr = free_addr();
    let (hdir, ndir) = (tmp("hub"), tmp("node"));

    // The hub is down: the node keeps writing and flushing; log segments
    // the hub has not acknowledged stay on disk.
    let node = open_node(&ndir, addr, TOKEN, |_| ());
    write_rows(&node, 0, 3000);
    node.flush().unwrap();
    wait_for("a failed connect", || stats(&node).last_error.is_some());
    assert!(!stats(&node).connected);
    assert!(node.stats().flushes > 0);
    assert!(wal_segments(&ndir) > 3, "unacknowledged segments must be kept");
    node.close().unwrap();

    // The node restarts, still offline, writes more.
    let node = open_node(&ndir, addr, TOKEN, |_| ());
    write_rows(&node, 3000, 500);

    // The hub comes up: everything arrives once.
    let hub = TestHub::start(&hdir, addr, HubOptions::new(vec![TOKEN.into()]));
    wait_for("rows at the hub", || hub.rows() == 3500);
    let rows = hub_rows(&hub);
    assert_eq!(rows.iter().map(|r| r.0).collect::<Vec<_>>(), (0..3500).collect::<Vec<_>>());

    // Acknowledged and flushed segments are released.
    node.flush().unwrap();
    write_rows(&node, 3500, 10);
    wait_for("rows at the hub", || hub.rows() == 3510);
    node.flush().unwrap();
    wait_for("segments released", || wal_segments(&ndir) <= 6);

    // The hub restarts; the node reconnects and resumes with no duplicates.
    hub.stop();
    write_rows(&node, 3510, 90);
    let hub = TestHub::start(&hdir, addr, HubOptions::new(vec![TOKEN.into()]));
    wait_for("rows at the hub", || hub.rows() >= 3600);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(hub_rows(&hub).iter().map(|r| r.0).collect::<Vec<_>>(), (0..3600).collect::<Vec<_>>());
    assert!(stats(&node).connects >= 2);

    // And a node restart while connected sends nothing twice either.
    node.close().unwrap();
    let node = open_node(&ndir, addr, TOKEN, |_| ());
    write_rows(&node, 3600, 5);
    wait_for("rows at the hub", || hub.rows() >= 3605);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(hub.rows(), 3605);
    node.close().unwrap();
    hub.stop();
}

#[test]
fn backlog_cap_releases_the_oldest_segments() {
    let addr = free_addr();
    let ndir = tmp("node");
    let node = open_node(&ndir, addr, TOKEN, |c| c.max_backlog = 4 * (64 << 10));
    for k in 0..10 {
        write_rows(&node, k * 1000, 1000);
        node.flush().unwrap();
    }
    wait_for("lost segments", || stats(&node).lost_segments > 0);
    wait_for("bounded log", || wal_segments(&ndir) <= 10);
    node.close().unwrap();

    // The hub gets the newest rows; the node says some were lost.
    let hdir = tmp("hub");
    let hub = TestHub::start(&hdir, addr, HubOptions::new(vec![TOKEN.into()]));
    let node = open_node(&ndir, addr, TOKEN, |c| c.max_backlog = 4 * (64 << 10));
    wait_for("connected", || stats(&node).connected && stats(&node).records > 0);
    wait_for("shipping done", || {
        let n = hub.hub.nodes();
        !n.is_empty() && n[0].lost > 0
    });
    let rows = hub_rows(&hub);
    assert!(!rows.is_empty() && rows.len() < 10_000, "got {}", rows.len());
    assert_eq!(rows.last().unwrap().0, 9999);
    node.close().unwrap();
    hub.stop();
}

#[test]
fn wrong_token_is_refused() {
    let addr = free_addr();
    let (hdir, ndir) = (tmp("hub"), tmp("node"));
    let hub = TestHub::start(&hdir, addr, HubOptions::new(vec![TOKEN.into()]));
    let node = open_node(&ndir, addr, "wrong", |_| ());
    write_rows(&node, 0, 10);
    wait_for("refusal", || stats(&node).last_error == Some(std::io::ErrorKind::PermissionDenied));
    assert_eq!(hub.rows(), 0);
    node.close().unwrap();
    hub.stop();
}

#[test]
fn hub_skips_records_it_already_has() {
    let addr = free_addr();
    let hdir = tmp("hub");
    let mut opts = HubOptions::new(vec![TOKEN.into()]);
    opts.node_field = None;
    let hub = TestHub::start(&hdir, addr, opts);
    let mut s = TcpShipper::new(&format!("tcp://{addr}"), TOKEN).unwrap();
    assert_eq!(s.hello("raw", 1, 1).unwrap(), vec![Lsn::default()]);
    let mut f = Frames::new();
    f.reset(0);
    let mut at = Lsn { segment: 1, offset: 32 };
    for i in 0..3u64 {
        let mut b = WriteBatch::new();
        b.push(i, b"s", 1, format!("GET /item/{i} 200").as_bytes()).unwrap();
        b.field("i", i as i64).unwrap();
        f.push(at, b.as_encoded());
        at.offset += (8 + b.as_encoded().len()) as u64;
    }
    assert_eq!(s.ship(&f).unwrap(), at);
    // A resend (the acknowledgment was lost) stores nothing new.
    assert_eq!(s.ship(&f).unwrap(), at);
    assert_eq!(hub.rows(), 3);
    // A new connection starts from the hub's checkpoint.
    assert_eq!(s.hello("raw", 1, 1).unwrap(), vec![at]);
    // A recreated node database (new incarnation) starts over.
    assert_eq!(s.hello("raw", 2, 1).unwrap(), vec![Lsn::default()]);
    // Damaged records are refused.
    let mut bad = Frames::new();
    bad.reset(0);
    bad.push(Lsn { segment: 1, offset: 32 }, b"not a batch");
    assert!(s.ship(&bad).is_err());
    assert_eq!(hub.rows(), 3);
    hub.stop();
}

#[test]
fn sync_file_switches_sync_on() {
    let addr = free_addr();
    let (hdir, ndir) = (tmp("hub"), tmp("node"));
    let hub = TestHub::start(&hdir, addr, HubOptions::new(vec![TOKEN.into()]));
    {
        let db = Talus::open_with(RealEnv::new(), &ndir, small_opts()).unwrap();
        assert!(db.sync_stats().is_none());
        db.close().unwrap();
    }
    let mut c = SyncConfig::new(format!("tcp://{addr}"), TOKEN);
    c.node = Some("from-file".into());
    c.poll = Duration::from_millis(10);
    talus::sync::enable(&ndir, &c).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(ndir.join("SYNC")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let db = Talus::open_with(RealEnv::new(), &ndir, small_opts()).unwrap();
    write_rows(&db, 0, 100);
    wait_for("rows at the hub", || hub.rows() == 100);
    assert!(hub_rows(&hub).iter().all(|r| r.1 == "from-file"));
    db.close().unwrap();
    assert!(talus::sync::disable(&ndir).unwrap());
    let db = Talus::open_with(RealEnv::new(), &ndir, small_opts()).unwrap();
    assert!(db.sync_stats().is_none());
    db.close().unwrap();
    hub.stop();
}

#[test]
fn many_nodes_and_writer_threads() {
    let addr = free_addr();
    let hdir = tmp("hub");
    let hub = TestHub::start(&hdir, addr, HubOptions::new(vec![TOKEN.into()]));
    let mut nodes = Vec::new();
    for n in 0..3 {
        let dir = tmp("node");
        let node = Arc::new(open_node(&dir, addr, TOKEN, |c| c.node = Some(format!("edge-{n}"))));
        nodes.push(node);
    }
    std::thread::scope(|s| {
        for node in &nodes {
            for t in 0..2u64 {
                let node = Arc::clone(node);
                s.spawn(move || write_rows(&node, t * 10_000, 2_000));
            }
        }
    });
    wait_for("rows at the hub", || hub.rows() == 12_000);
    let rows = hub_rows(&hub);
    for n in 0..3 {
        let name = format!("edge-{n}");
        assert_eq!(rows.iter().filter(|r| r.1 == name).count(), 4_000);
    }
    for node in nodes {
        Arc::try_unwrap(node).unwrap().close().unwrap();
    }
    hub.stop();
}

/// A certificate for `name` and its key, as files in a new folder.
fn cert(name: &str) -> (PathBuf, PathBuf) {
    let dir = tmp("cert");
    let c = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    (cert, key)
}

/// A hub on its own thread until the test ends, encrypted if given a
/// certificate.
fn serve(tls: Option<&(PathBuf, PathBuf)>) -> (Arc<Hub<RealEnv>>, SocketAddr) {
    let dir = tmp("hub");
    let db = Arc::new(Talus::open_with(RealEnv::new(), &dir, small_opts()).unwrap());
    let hub = Arc::new(Hub::open(RealEnv::new(), db, &dir, HubOptions::new(vec![TOKEN.into()])).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let tls = tls.map(|(c, k)| talus::ship::tls::server_config(c, k).unwrap());
    let h = Arc::clone(&hub);
    std::thread::spawn(move || match tls {
        Some(t) => h.serve_tls(l, t),
        None => h.serve(l),
    });
    (hub, addr)
}

/// Passes connections on to `to` and keeps every byte that a listener on
/// the network would see.
fn wiretap(to: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    fn copy(mut from: TcpStream, mut to: TcpStream, seen: Option<Arc<Mutex<Vec<u8>>>>) {
        use std::io::{Read, Write};
        let mut b = [0; 16 << 10];
        while let Ok(n @ 1..) = from.read(&mut b) {
            if let Some(s) = &seen {
                s.lock().unwrap().extend_from_slice(&b[..n]);
            }
            if to.write_all(&b[..n]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Both);
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<u8>>> = Arc::default();
    let s = Arc::clone(&seen);
    std::thread::spawn(move || {
        for a in l.incoming() {
            let (a, b) = (a.unwrap(), TcpStream::connect(to).unwrap());
            let (a2, b2, s) = (a.try_clone().unwrap(), b.try_clone().unwrap(), Arc::clone(&s));
            std::thread::spawn(move || copy(a, b, Some(s)));
            std::thread::spawn(move || copy(b2, a2, None));
        }
    });
    (addr, seen)
}

fn has(seen: &Mutex<Vec<u8>>, what: &str) -> bool {
    seen.lock().unwrap().windows(what.len()).any(|w| w == what.as_bytes())
}

/// A node switched on by its `SYNC` file, as in production.
fn file_node(hub: String, ca: Option<&Path>) -> Talus {
    let dir = tmp("node");
    let mut c = SyncConfig::new(hub, TOKEN);
    c.ca = ca.map(Path::to_owned);
    c.node = Some("edge-1".into());
    c.poll = Duration::from_millis(10);
    talus::sync::enable(&dir, &c).unwrap();
    Talus::open_with(RealEnv::new(), &dir, small_opts()).unwrap()
}

fn rows(hub: &Hub<RealEnv>) -> u64 {
    let st = hub.db().stats();
    st.file_rows + st.memory_rows
}

#[test]
fn tls_hides_the_token_and_the_rows() {
    let c = cert("127.0.0.1");
    for tls in [false, true] {
        let (hub, addr) = serve(tls.then_some(&c));
        let (tap, seen) = wiretap(addr);
        let node = match tls {
            true => file_node(format!("tls://{tap}"), Some(&c.0)),
            false => file_node(format!("tcp://{tap}"), None),
        };
        write_rows(&node, 0, 5000);
        wait_for("rows at the hub", || rows(&hub) == 5000);
        // Plain TCP shows that the wiretap would find them.
        for secret in [TOKEN, "edge-1", "GET /item/"] {
            assert_eq!(has(&seen, secret), !tls, "{secret} with tls={tls}");
        }
        node.close().unwrap();
    }
}

#[test]
fn a_node_never_shows_its_token_to_a_hub_it_cannot_verify() {
    let (good, other) = (cert("127.0.0.1"), cert("127.0.0.1"));
    let wrong_name = cert("hub.example");
    let refused = |tls: Option<&(PathBuf, PathBuf)>, ca: Option<&Path>, why: &str| {
        let (hub, addr) = serve(tls);
        let (tap, seen) = wiretap(addr);
        let node = file_node(format!("tls://{tap}"), ca);
        write_rows(&node, 0, 10);
        wait_for("a refusal", || stats(&node).last_error_message.is_some_and(|m| m.contains(why)));
        // Long enough for another try: it must not fall back to plain TCP.
        std::thread::sleep(Duration::from_millis(400));
        let st = stats(&node);
        assert!(!st.connected && st.connects == 0, "{st:?}");
        assert!(!has(&seen, TOKEN));
        assert_eq!(rows(&hub), 0);
        node.close().unwrap();
    };
    refused(Some(&good), Some(&other.0), "certificate");
    refused(Some(&wrong_name), Some(&wrong_name.0), "not valid for name");
    // Trusted by nobody but itself: the system's certificates do not cover it.
    refused(Some(&good), None, "certificate");
    // A hub without TLS.
    refused(None, Some(&good.0), "");
    // The file with the certificate is gone.
    refused(Some(&good), Some(&good.0.with_file_name("gone.pem")), "gone.pem");
}

#[test]
fn a_tls_hub_takes_no_plain_connections_and_survives_junk() {
    use std::io::{Read, Write};
    let c = cert("127.0.0.1");
    let (hub, addr) = serve(Some(&c));
    let mut s = TcpShipper::new(&format!("tcp://{addr}"), TOKEN).unwrap();
    assert!(s.hello("raw", 1, 1).is_err());
    for junk in [&b"GET / HTTP/1.1\r\n\r\n"[..], &[0xff; 600], &[0x16, 3, 1, 0xff, 0xff]] {
        let mut t = TcpStream::connect(addr).unwrap();
        t.write_all(junk).unwrap();
        t.shutdown(Shutdown::Write).unwrap();
        let _ = t.read_to_end(&mut Vec::new());
    }
    assert!(hub.nodes().is_empty());
    let mut s = TcpShipper::new(&format!("tls://{addr}"), TOKEN).unwrap().with_ca(Some(c.0.clone()));
    assert_eq!(s.hello("raw", 1, 1).unwrap(), vec![Lsn::default()]);
    // The token still counts inside TLS, and its refusal arrives whole.
    let mut s = TcpShipper::new(&format!("tls://{addr}"), "wrong").unwrap().with_ca(Some(c.0));
    let e = s.hello("raw", 1, 1).unwrap_err();
    assert_eq!((e.kind(), e.to_string().as_str()), (std::io::ErrorKind::PermissionDenied, "hub: bad token"));
}
