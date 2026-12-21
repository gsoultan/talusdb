//! Any bytes given to the field column decoder, block index parser, hash
//! set reader and raw field reader return Ok or Err, never panic or hang.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::Codecs;
use talus_format::cursor::Cursor;
use talus_format::fields::{self, BlockIndex, DecodedFields, RawIter};
use talus_format::fuse::HashSet;

fuzz_target!(|data: &[u8]| {
    let rows = usize::from(data.first().copied().unwrap_or(0)) * 3;
    let body = data.get(1..).unwrap_or_default();
    let mut d = DecodedFields::new();
    if d.decode(body, rows, &mut Codecs::new()).is_ok() {
        for c in d.columns() {
            for i in 0..rows + 1 {
                let _ = c.get(i);
            }
        }
    }
    let mut bi = BlockIndex::new();
    bi.buf.extend_from_slice(body);
    if bi.parse().is_ok() {
        let _ = bi.tokens().map(|t| t.contains(7));
    }
    if let Ok(set) = HashSet::read(&mut Cursor::new(body)) {
        let _ = set.contains(u64::from_le_bytes([0x33; 8]));
    }
    let _ = fields::check_raw(body);
    let _ = RawIter::new(body).count();
    let _ = talus_format::file::for_each_id(body, |_, s| {
        let _ = s.contains(1);
    });
});
