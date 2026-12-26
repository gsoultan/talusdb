#![allow(missing_docs, clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! More data files than may be open at once.

use std::path::PathBuf;

use talus::{Aggregate, Aggregator, Env, Options, Query, RealEnv, Talus, WriteBatch};

const FILES: u64 = 60;
const PER_FILE: u64 = 50;

fn opts() -> Options {
    Options {
        shards: 1,
        background_compaction: false,
        compaction_max_small_files: 2,
        templates_after: None,
        max_open_files: 4,
        buffer_rows: 4096,
        buffer_bytes: 1 << 20,
        block_rows: 16,
        ..Options::default()
    }
}

fn fill<E: Env>(db: &Talus<E>) {
    let mut b = WriteBatch::new();
    for f in 0..FILES {
        b.clear();
        for i in 0..PER_FILE {
            // Files overlap, so a scan reads all of them at once.
            b.push(i * FILES + f, b"svc", 3, b"hello").unwrap();
        }
        db.write(&b).unwrap();
        db.flush().unwrap();
    }
    assert_eq!(db.stats().files, FILES);
}

fn times<E: Env>(db: &Talus<E>, mut each: impl FnMut(u64)) -> Vec<u64> {
    let mut out = Vec::new();
    let st = db
        .scan(&Query::all(), &mut db.scanner(), |r| {
            out.push(r.ts);
            each(r.ts);
            true
        })
        .unwrap();
    assert_eq!(st.damaged_blocks, 0);
    out
}

fn all() -> Vec<u64> {
    (0..FILES * PER_FILE).collect()
}

/// Data files this process has open under `dir`.
#[cfg(target_os = "linux")]
fn open_under(dir: &std::path::Path) -> usize {
    let data = dir.join("data");
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|p| p.starts_with(&data))
        .count()
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("talus-handles-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn reads_many_files_with_few_handles() {
    let dir = temp("few");
    for reopened in [false, true] {
        let db = Talus::open_with(RealEnv, &dir, opts()).unwrap();
        if !reopened {
            fill(&db);
        }
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..3 {
                        assert_eq!(times(&db, |_| {}), all());
                        let mut a = Aggregator::new();
                        db.aggregate(&Aggregate::count(Query::range(1, u64::MAX)), &mut a).unwrap();
                        assert_eq!(a.buckets().map(|b| b.count).sum::<u64>(), FILES * PER_FILE - 1);
                    }
                });
            }
        });
        #[cfg(target_os = "linux")]
        assert!(open_under(&dir) <= 4, "{} files open", open_under(&dir));
        db.close().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Files deleted under a running scan stay readable for it, whether their
/// handle was open or not.
#[test]
fn a_running_scan_outlives_its_files() {
    for compact in [false, true] {
        let dir = temp(if compact { "compact" } else { "drop" });
        let db = Talus::open_with(RealEnv, &dir, opts()).unwrap();
        fill(&db);
        let rows = times(&db, |ts| {
            if ts == 100 {
                if compact {
                    assert!(db.compact().unwrap() > 0);
                } else {
                    assert_eq!(db.drop_before(u64::MAX).unwrap().files, FILES);
                    assert_eq!(std::fs::read_dir(dir.join("data")).unwrap().count(), 0);
                }
            }
        });
        assert_eq!(rows, all());
        assert_eq!(times(&db, |_| {}).len(), if compact { rows.len() } else { 0 });
        #[cfg(target_os = "linux")]
        assert!(open_under(&dir) <= 4, "{} files open", open_under(&dir));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
