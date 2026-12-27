//! Any bytes given to the block decoder must return Ok or Err, never panic,
//! hang or allocate without bound.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::block::{self, Columns};
use talus_format::textindex::WordIndexReader;
use talus_format::tscol::TsScratch;
use talus_format::{Codecs, DecodedBlock};

fuzz_target!(|data: &[u8]| {
    let mut d = DecodedBlock::new();
    let _ = d.decode(data, Columns::ALL, &mut Codecs::new());
    let _ = block::seek(data, u64::from_le_bytes([0x55; 8]), &mut TsScratch::new());
    for id in [block::COL_WORDS, block::COL_WORD_CLASSES] {
        let _ = WordIndexReader::new().rows_containing(
            id,
            data,
            300,
            &mut Codecs::new(),
            |_, w| w.contains(&b'a'),
            &mut [Vec::new()],
        );
    }
});
