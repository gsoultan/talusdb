//! Proves the block encode and decode paths allocate nothing after warm-up
//! (DESIGN.md section 10). Kept as its own test binary because it installs a
//! counting global allocator.

use talus_format::block::{self, Columns};
use talus_format::file::FileReader;
use talus_format::{BlockBuilder, Codec, Codecs, DecodedBlock, FileWriter};
use talus_testkit::{CountingAllocator, LogGen};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn encode_and_decode_do_not_allocate_after_warm_up() {
    let mut g = LogGen::new(7, 32);
    let mut line = Vec::new();
    let mut builder = BlockBuilder::new();
    let mut codecs = Codecs::new();
    let mut out = Vec::new();
    let mut decoded = DecodedBlock::new();
    let mut scratch = talus_format::tscol::TsScratch::new();

    let mut round = |g: &mut LogGen, line: &mut Vec<u8>| {
        for codec in [Codec::Lz4, Codec::Zstd(3)] {
            out.clear();
            for _ in 0..4096 {
                let r = g.next_into(line);
                builder.push(r.ts, r.source, r.severity, line).unwrap();
            }
            builder.finish(codec, &mut codecs, &mut out).unwrap();
            decoded.decode(&out, Columns::ALL, &mut codecs).unwrap();
            assert_eq!(decoded.rows(), 4096);
            let mid = decoded.row(2048).unwrap().ts;
            assert!(block::seek(&out, mid, &mut scratch).unwrap() <= 2048);
        }
    };

    // Warm-up grows every buffer to its working size.
    for _ in 0..3 {
        round(&mut g, &mut line);
    }
    let ((), allocs) = ALLOC.count(|| {
        for _ in 0..20 {
            round(&mut g, &mut line);
        }
    });
    assert_eq!(allocs, 0, "hot path allocated {allocs} times");

    // Reading a file held in memory does not allocate either.
    let mut w = FileWriter::new(Vec::new());
    w.add_block(&out).unwrap();
    let (file, _) = w.finish().unwrap();
    let ((), allocs) = ALLOC.count(|| {
        let r = FileReader::open(&file).unwrap();
        for i in r.blocks_in_range(0, u64::MAX) {
            decoded.decode(r.block(i).unwrap(), Columns::ALL, &mut codecs).unwrap();
        }
    });
    assert_eq!(allocs, 0, "file read allocated {allocs} times");
}
