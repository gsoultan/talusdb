//! Any bytes given to the template decoder must return Ok or Err, never
//! panic, hang or allocate without bound. The input is stored uncompressed so
//! the fuzzer reaches the payload parser.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus_format::Codecs;
use talus_format::template::TemplateDecoder;

fuzz_target!(|data: &[u8]| {
    let rows = usize::from(data.first().copied().unwrap_or(0));
    let payload = data.get(1..).unwrap_or(&[]);
    let mut col = vec![0u8];
    for n in [payload.len(), payload.len()] {
        let mut v = n as u64;
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            col.push(if v == 0 { b } else { b | 0x80 });
            if v == 0 {
                break;
            }
        }
    }
    col.extend_from_slice(payload);
    let (mut offs, mut body) = (Vec::new(), Vec::new());
    let _ = TemplateDecoder::new().decode(&col, rows, &mut Codecs::new(), &mut offs, &mut body, |i| i % 3 != 0);
});
