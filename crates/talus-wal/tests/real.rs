#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
//! Tests on the real file system: concurrent group commit.

use std::path::PathBuf;
use std::sync::Arc;

use talus_env::RealEnv;
use talus_wal::{Durability, Lsn, Options, Wal, replay};

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("talus-wal-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn concurrent_synced_appends_share_fsyncs() {
    let dir = temp_dir("group");
    let opts = Options { segment_size: 1 << 20, ..Options::default() };
    let wal = Arc::new(Wal::open(RealEnv, &dir, opts).unwrap());
    let threads: u32 = 8;
    let per = 500u32;
    std::thread::scope(|s| {
        for t in 0..threads {
            let wal = Arc::clone(&wal);
            s.spawn(move || {
                for i in 0..per {
                    let mut p = [0u8; 64];
                    p[..4].copy_from_slice(&t.to_le_bytes());
                    p[4..8].copy_from_slice(&i.to_le_bytes());
                    wal.append(&p, Durability::Synced).unwrap();
                }
            });
        }
    });
    let st = wal.stats();
    assert_eq!(st.records, u64::from(threads * per));
    assert!(st.syncs < st.records, "group commit should share syncs: {st:?}");

    let mut seen = vec![0u32; threads as usize];
    let stats = replay(&RealEnv, &dir, Lsn::default(), &mut Vec::new(), |_, p| {
        let t = u32::from_le_bytes(p[..4].try_into().unwrap()) as usize;
        let i = u32::from_le_bytes(p[4..8].try_into().unwrap());
        // Each thread's records replay in the order that thread wrote them.
        assert_eq!(i, seen[t]);
        seen[t] += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(stats.records, u64::from(threads * per));
    std::fs::remove_dir_all(&dir).unwrap();
}
