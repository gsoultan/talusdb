//! Any bytes given to the file reader must return Ok or Err, never panic,
//! including the column map and blocks decoded column by column.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::block::Columns;
use talus_format::colmap::{self, ColRange};
use talus_format::{Codecs, DecodedBlock, FileReader};

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = FileReader::open(data) {
        let mut d = DecodedBlock::new();
        let mut codecs = Codecs::new();
        let map = r.column_map().ok().flatten();
        for i in r.blocks_in_range(0, u64::MAX) {
            if let Ok(b) = r.block(i) {
                let _ = d.decode(b, Columns::ALL, &mut codecs);
                let (Some(map), Ok(e)) = (&map, r.entry(i)) else { continue };
                let Ok(entry) = map.entry(i) else { continue };
                let mut cols: Vec<ColRange> = Vec::new();
                let _ = colmap::for_each_range(entry, |c| cols.push(c));
                let bytes = |c: &ColRange| b.get(c.range()).filter(|x| c.check(x).is_ok());
                let find = |id: u8| cols.iter().find(|c| c.col == id).and_then(bytes);
                let fields = cols.iter().filter(|c| c.col == 6).filter_map(bytes);
                let _ = d.decode_columns(e.meta, r.meta().series, find(1), find(2), find(3), fields, &mut codecs);
            }
        }
    }
});
