//! Steady-state appends allocate nothing (DESIGN.md section 10).

use talus_env::RealEnv;
use talus_testkit::CountingAllocator;
use talus_wal::{Durability, Options, Wal};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn appends_do_not_allocate_after_warm_up() {
    let dir = std::env::temp_dir().join(format!("talus-wal-alloc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let wal = Wal::open(RealEnv, &dir, Options { segment_size: 64 << 20, ..Options::default() }).unwrap();
    let payload = [7u8; 200];
    for _ in 0..1000 {
        wal.append(&payload, Durability::Synced).unwrap();
    }
    let ((), allocs) = ALLOC.count(|| {
        for i in 0..5000 {
            let d = match i % 3 {
                0 => Durability::Buffered,
                1 => Durability::Written,
                _ => Durability::Synced,
            };
            wal.append(&payload, d).unwrap();
        }
        wal.flush(true).unwrap();
    });
    assert_eq!(allocs, 0, "append allocated {allocs} times");
    std::fs::remove_dir_all(&dir).unwrap();
}
