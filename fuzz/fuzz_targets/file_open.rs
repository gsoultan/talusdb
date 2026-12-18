//! Any bytes given to the file reader must return Ok or Err, never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::block::Columns;
use talus_format::{Codecs, DecodedBlock, FileReader};

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = FileReader::open(data) {
        let mut d = DecodedBlock::new();
        let mut codecs = Codecs::new();
        for i in r.blocks_in_range(0, u64::MAX) {
            if let Ok(b) = r.block(i) {
                let _ = d.decode(b, Columns::ALL, &mut codecs);
            }
        }
    }
});
