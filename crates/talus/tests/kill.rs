#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Real crash test (DESIGN.md 11.4): a child process writes with
//! `Durability::Synced`, flushes and drops old files, reporting each
//! acknowledged row on stdout. The parent kills it with SIGKILL at a random
//! moment, reopens the database and checks that every acknowledged row is
//! there (unless a drop may have deleted it), that no row appears twice, and
//! that no row appears that was never written. Then it starts the next child
//! on the same directory.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use talus::{Durability, Options, Query, RealEnv, Talus, WalOptions, WriteBatch};
use talus_testkit::Rng;

const CYCLE: u64 = 1_000_000_000;

fn opts() -> Options {
    Options {
        shards: 2,
        buffer_rows: 3000,
        buffer_bytes: 1 << 20,
        block_rows: 256,
        wal: WalOptions { segment_size: 256 << 10, recycle: 1, buffer_capacity: 64 << 10 },
        // Background compaction runs while the child is killed.
        compaction_target_bytes: 300 << 10,
        compaction_max_small_files: 4,
        ..Options::default()
    }
}

fn ts_of(id: u64) -> u64 {
    id * 1000
}

/// The child: runs until killed.
#[test]
#[ignore = "run by kill_at_random_moments as a child process"]
fn kill_child() {
    let Ok(dir) = std::env::var("TALUS_KILL_DIR") else { return };
    let start: u64 = std::env::var("TALUS_KILL_START").unwrap().parse().unwrap();
    let db = Talus::open_with(RealEnv::new(), Path::new(&dir), opts()).unwrap();
    let out = std::io::stdout();
    // The test harness has printed "test kill_child ... " without a newline:
    // end that line, or the first report is lost in it.
    writeln!(out.lock()).unwrap();
    let mut b = WriteBatch::new();
    let mut id = start;
    let mut rng = Rng::new(start);
    let mut round = 0u64;
    loop {
        round += 1;
        b.clear();
        let n = 1 + rng.below(60);
        for _ in 0..n {
            let body = format!("id={id} {}", "y".repeat(rng.below(80) as usize));
            b.push(ts_of(id), format!("src-{}", id % 3).as_bytes(), 1, body.as_bytes()).unwrap();
            id += 1;
        }
        writeln!(out.lock(), "W {}", id - 1).unwrap();
        out.lock().flush().unwrap();
        db.write_with(&b, Durability::Synced).unwrap();
        writeln!(out.lock(), "A {}", id - 1).unwrap();
        out.lock().flush().unwrap();
        if round.is_multiple_of(40) {
            let cutoff = ts_of(id.saturating_sub(2000));
            writeln!(out.lock(), "D {cutoff}").unwrap();
            out.lock().flush().unwrap();
            db.drop_before(cutoff).unwrap();
        }
    }
}

#[derive(Default)]
struct Seen {
    written: u64,
    acked: Option<u64>,
    cutoff: u64,
}

fn run_child(dir: &Path, start: u64, after: Duration) -> Seen {
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args(["--exact", "kill_child", "--ignored", "--nocapture", "--test-threads", "1"])
        .env("TALUS_KILL_DIR", dir)
        .env("TALUS_KILL_START", start.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let running = Arc::new(AtomicBool::new(false));
    let started = Arc::clone(&running);
    let reader = std::thread::spawn(move || {
        let mut s = Seen { written: start, ..Seen::default() };
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            let mut it = line.split(' ');
            let (Some(k), Some(v)) = (it.next(), it.next().and_then(|v| v.parse::<u64>().ok())) else {
                continue;
            };
            match k {
                "W" => {
                    started.store(true, Ordering::SeqCst);
                    s.written = s.written.max(v);
                }
                "A" => s.acked = Some(v),
                "D" => s.cutoff = s.cutoff.max(v),
                _ => {}
            }
        }
        s
    });
    std::thread::sleep(after);
    // While the child has the database open nobody else gets in; once it is
    // killed the lock is gone (the caller opens it).
    if running.load(Ordering::SeqCst) {
        assert_eq!(Talus::open_with(RealEnv::new(), dir, opts()).err(), Some(talus::Error::Locked));
    }
    child.kill().unwrap(); // SIGKILL on Unix
    child.wait().unwrap();
    reader.join().unwrap()
}

#[test]
fn kill_at_random_moments() {
    let dir: PathBuf = std::env::temp_dir().join(format!("talus-kill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut rng = Rng::new(7);
    let mut must: Vec<(u64, u64)> = Vec::new(); // acked id ranges
    let mut cutoff = 0u64;
    let mut max_written: Vec<(u64, u64)> = Vec::new(); // (start, last written)
    let mut total_acked = 0u64;
    for cycle in 1..=12u64 {
        let start = cycle * CYCLE;
        let s = run_child(&dir, start, Duration::from_millis(150 + rng.below(500)));
        cutoff = cutoff.max(s.cutoff);
        if let Some(a) = s.acked {
            must.push((start, a));
            total_acked += a - start + 1;
        }
        max_written.push((start, s.written));

        let db = Talus::open_with(RealEnv::new(), &dir, opts()).unwrap();
        let mut seen = BTreeSet::new();
        let mut sc = db.scanner();
        let mut last = 0;
        db.scan(&Query::all(), &mut sc, |r| {
            let text = std::str::from_utf8(r.body).unwrap();
            let id: u64 = text[3..].split(' ').next().unwrap().parse().unwrap();
            assert_eq!(r.ts, ts_of(id));
            assert!(r.ts >= last, "time order");
            last = r.ts;
            assert!(seen.insert(id), "row {id} appears twice");
            let (cs, w) = max_written.iter().copied().find(|&(cs, _)| id / CYCLE == cs / CYCLE).unwrap();
            assert!(id >= cs && id <= w, "row {id} was never written");
            true
        })
        .unwrap();
        for &(a, b) in &must {
            for id in a..=b {
                if ts_of(id) >= cutoff {
                    assert!(seen.contains(&id), "cycle {cycle}: acknowledged row {id} lost");
                }
            }
        }
        db.close().unwrap();
    }
    assert!(total_acked > 1000, "children made too little progress: {total_acked}");
    std::fs::remove_dir_all(&dir).unwrap();
}
