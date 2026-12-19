//! Compares plain zstd bodies with templated bodies on real log files, for
//! example the Loghub samples (<https://github.com/logpai/loghub>):
//!
//! ```text
//! cargo run --release -p talus-format --example loghub -- HDFS_2k.log Spark_2k.log
//! ```
//!
//! Each file becomes one block of up to 64Ki lines (bodies only; timestamps
//! stay in the text). Prints raw size, both encodings and the ratios, and
//! checks every line comes back exactly.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used, missing_docs)]

use talus_format::block::{Columns, DecodedBlock};
use talus_format::{BlockBuilder, Codec, Codecs};

thread_local!(static LEVEL: i32 = std::env::var("LEVEL").ok().and_then(|v| v.parse().ok()).unwrap_or(3));

fn main() {
    let mut codecs = Codecs::new();
    println!(
        "{:<14} {:>9} {:>9} {:>9} {:>6} {:>6} {:>6}",
        "file", "raw", "zstd", "template", "zstd", "tmpl", "gain"
    );
    let (mut tr, mut tz, mut tt) = (0usize, 0usize, 0usize);
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).expect("read");
        let lines: Vec<&[u8]> = data.split(|&b| b == b'\n').filter(|l| !l.is_empty()).take(1 << 16).collect();
        let raw: usize = lines.iter().map(|l| l.len()).sum();
        let mut sizes = [0usize; 2];
        for (k, templates) in [false, true].into_iter().enumerate() {
            let mut b = BlockBuilder::new();
            b.set_templates(templates);
            for (i, l) in lines.iter().enumerate() {
                b.push(i as u64, 0, 0, l).unwrap();
            }
            let mut out = Vec::new();
            b.finish(Codec::Zstd(LEVEL.with(|l| *l)), &mut codecs, &mut out).unwrap();
            let mut d = DecodedBlock::new();
            d.decode(&out, Columns::ALL, &mut codecs).unwrap();
            for (i, l) in lines.iter().enumerate() {
                assert_eq!(d.row(i).unwrap().body, *l, "{path} line {i}");
            }
            sizes[k] = out.len();
            if std::env::var_os("TIME").is_some() {
                let t0 = std::time::Instant::now();
                for _ in 0..20 {
                    for (i, l) in lines.iter().enumerate() {
                        b.push(i as u64, 0, 0, l).unwrap();
                    }
                    out.clear();
                    b.finish(Codec::Zstd(LEVEL.with(|l| *l)), &mut codecs, &mut out).unwrap();
                }
                let ns = t0.elapsed().as_nanos() as f64 / 20.0 / lines.len() as f64;
                eprintln!("{path} templates={templates}: {ns:.0} ns/row encode");
                let t0 = std::time::Instant::now();
                for _ in 0..20 {
                    d.decode(&out, Columns::ALL, &mut codecs).unwrap();
                }
                let ns = t0.elapsed().as_nanos() as f64 / 20.0 / lines.len() as f64;
                eprintln!("{path} templates={templates}: {ns:.0} ns/row decode");
            }
        }
        tr += raw;
        tz += sizes[0];
        tt += sizes[1];
        let name = std::path::Path::new(&path).file_stem().unwrap().to_string_lossy().into_owned();
        println!(
            "{:<14} {:>9} {:>9} {:>9} {:>5.1}x {:>5.1}x {:>5.2}x",
            name,
            raw,
            sizes[0],
            sizes[1],
            raw as f64 / sizes[0] as f64,
            raw as f64 / sizes[1] as f64,
            sizes[0] as f64 / sizes[1] as f64
        );
    }
    println!(
        "{:<14} {:>9} {:>9} {:>9} {:>5.1}x {:>5.1}x {:>5.2}x",
        "total",
        tr,
        tz,
        tt,
        tr as f64 / tz as f64,
        tr as f64 / tt as f64,
        tz as f64 / tt as f64
    );
}
