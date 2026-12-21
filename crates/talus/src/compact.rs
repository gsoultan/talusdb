//! Compaction (DESIGN.md 6.2): small files written by flushes are merged, in
//! time order, into large files compressed with the cold-tier codec. Each
//! row is rewritten once (flush, then one compaction), so the write cost
//! stays near 2x. Runs in the background; it holds no lock while reading or
//! writing files, and swaps the result in with one manifest record.

use core::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io::{self, Write};
use std::sync::Arc;

use talus_env::{Env, File};
use talus_format::block::Columns;
use talus_format::{BlockBuilder, Codecs, DecodedBlock, FileMeta, FileTables, FileWriter};

use crate::arena::SourceDict;
use crate::datafile::{self, DataFile, WriteOpts};
use crate::db::FileInfo;
use crate::error::{Error, Result};

/// Size at which the writer hands its buffer to the file.
const WRITE_CHUNK: usize = 1 << 20;
const UNSET: u32 = u32::MAX;

/// Buffers writes to an [`Env`] file with positioned writes, so a large file
/// is written with bounded memory.
pub(crate) struct EnvWriter<'a, F: File> {
    file: &'a F,
    at: u64,
    buf: &'a mut Vec<u8>,
}

impl<'a, F: File> EnvWriter<'a, F> {
    pub fn new(file: &'a F, buf: &'a mut Vec<u8>) -> Self {
        buf.clear();
        Self { file, at: 0, buf }
    }

    fn drain(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            self.file.write_all_at(self.buf, self.at)?;
            self.at += self.buf.len() as u64;
            self.buf.clear();
        }
        Ok(())
    }
}

impl<F: File> Write for EnvWriter<'_, F> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= WRITE_CHUNK {
            self.drain()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain()
    }
}

/// Most files merged at once on the size-tier path.
const MAX_MERGE: usize = 32;

/// Size tier: files within a factor of 4 of each other share a tier.
fn tier(bytes: u64) -> u32 {
    (64 - bytes.leading_zeros()) / 2
}

/// Chooses files to merge, oldest first. Files at least half of `target`
/// are done.
///
/// * A run of small files is merged once it adds up to `target`: those rows
///   are then rewritten only once.
/// * With more than `max_small` small files (a slow stream that takes long
///   to fill a file), the oldest files of the smallest size tier holding at
///   least 4 (or `max_small`, if lower) are merged. Merging only files of
///   similar size keeps the rewrites per row logarithmic; merging a big
///   output with each new small file would rewrite it over and over.
pub(crate) fn pick(files: &[FileInfo], target: u64, max_small: usize) -> Vec<u64> {
    let mut small: Vec<&FileInfo> = files.iter().filter(|f| f.bytes < target / 2).collect();
    if small.len() < 2 {
        return Vec::new();
    }
    small.sort_unstable_by_key(|f| (f.min_ts, f.no));
    let mut run = Vec::new();
    let mut sum = 0u64;
    for f in &small {
        run.push(f.no);
        sum += f.bytes;
        if sum >= target {
            return if run.len() >= 2 { run } else { Vec::new() };
        }
    }
    if small.len() <= max_small {
        return Vec::new();
    }
    let need = max_small.clamp(2, 4);
    let mut tiers: Vec<u32> = small.iter().map(|f| tier(f.bytes)).collect();
    tiers.sort_unstable();
    tiers.dedup();
    for t in tiers {
        let same: Vec<&&FileInfo> = small.iter().filter(|f| tier(f.bytes) == t).collect();
        if same.len() < need {
            continue;
        }
        run.clear();
        sum = 0;
        for f in same {
            if run.len() >= MAX_MERGE || (run.len() >= 2 && sum + f.bytes > target) {
                break;
            }
            run.push(f.no);
            sum += f.bytes;
        }
        return run;
    }
    Vec::new()
}

#[derive(Default)]
struct Input {
    next_block: usize,
    buf: Vec<u8>,
    block: DecodedBlock,
    pos: usize,
    /// File-local source id -> output id.
    remap: Vec<u32>,
    /// File-local field key id -> output id.
    keys: Vec<u32>,
}

/// Reusable buffers for compaction.
#[derive(Default)]
pub(crate) struct CompactScratch {
    inputs: Vec<Input>,
    heap: BinaryHeap<Reverse<(u64, usize)>>,
    dict: SourceDict,
    keys: SourceDict,
    id_keys: Vec<u32>,
    builder: BlockBuilder,
    block: Vec<u8>,
    pub write_buf: Vec<u8>,
    codecs: Codecs,
}

impl Input {
    /// Current row's timestamp, loading the next block if needed.
    fn settle<E: Env>(&mut self, file: &DataFile<E>, codecs: &mut Codecs) -> Result<Option<u64>> {
        loop {
            if let Some(&ts) = self.block.timestamps().get(self.pos) {
                return Ok(Some(ts));
            }
            if self.next_block >= file.blocks() {
                return Ok(None);
            }
            file.read_block(self.next_block, &mut self.buf)?;
            self.block.decode(&self.buf, Columns::ALL, codecs)?;
            self.next_block += 1;
            self.pos = 0;
        }
    }
}

/// Merges `files` in time order into one data file written to `w`.
pub(crate) fn merge<E: Env, W: Write>(
    files: &[Arc<DataFile<E>>],
    w: W,
    o: WriteOpts<'_>,
    templates: bool,
    file_seq: u64,
    scratch: &mut CompactScratch,
) -> Result<FileMeta> {
    let (codec, block_rows) = (o.codec, o.block_rows);
    let CompactScratch { inputs, heap, dict, keys, id_keys, builder, block, codecs, .. } = scratch;
    builder.reset();
    builder.set_templates(templates);
    builder.set_tokens(o.tokens);
    builder.set_word_index(o.words);
    builder.set_id_keys(&[]);
    id_keys.clear();
    keys.clear();
    dict.clear();
    heap.clear();
    while inputs.len() < files.len() {
        inputs.push(Input::default());
    }
    for (i, (inp, file)) in inputs.iter_mut().zip(files).enumerate() {
        inp.next_block = 0;
        inp.pos = 0;
        inp.block = DecodedBlock::new();
        inp.remap.clear();
        inp.remap.resize(file.source_ids(), UNSET);
        inp.keys.clear();
        inp.keys.resize(file.fields.ids(), UNSET);
        if let Some(ts) = inp.settle(file, codecs)? {
            heap.push(Reverse((ts, i)));
        }
    }
    let mut fw = FileWriter::new(w);
    fw.set_cold(templates);
    while let Some(Reverse((_, i))) = heap.pop() {
        let (Some(inp), Some(file)) = (inputs.get_mut(i), files.get(i)) else {
            return Err(Error::Corrupt("compaction input"));
        };
        // Copy rows from this input while it stays the oldest.
        loop {
            let Some(r) = inp.block.row(inp.pos) else { return Err(Error::Corrupt("block row")) };
            let slot = inp.remap.get_mut(r.source as usize).ok_or(Error::Corrupt("source id"))?;
            if *slot == UNSET {
                *slot = dict.intern(file.source_name(r.source))?;
            }
            builder.push(r.ts, *slot, r.severity, r.body)?;
            for col in inp.block.fields().columns() {
                let Some(v) = col.get(inp.pos) else { continue };
                let k = inp.keys.get_mut(col.key as usize).ok_or(Error::Corrupt("field key id"))?;
                if *k == UNSET {
                    *k = datafile::intern_key(keys, id_keys, builder, o.id_fields, file.fields.get(col.key))?;
                }
                builder.field(*k, v)?;
            }
            if builder.rows() >= block_rows || builder.body_bytes() >= (1 << 20) {
                block.clear();
                builder.finish(codec, codecs, block)?;
                fw.add_built(block, builder)?;
            }
            inp.pos += 1;
            match inp.settle(file, codecs)? {
                Some(ts) if heap.peek().is_none_or(|p| ts <= p.0.0) => continue,
                Some(ts) => {
                    heap.push(Reverse((ts, i)));
                    break;
                }
                None => break,
            }
        }
    }
    if builder.rows() > 0 {
        block.clear();
        builder.finish(codec, codecs, block)?;
        fw.add_built(block, builder)?;
    }
    // Free decoded blocks of big inputs; keep the small buffers.
    for inp in inputs.iter_mut() {
        inp.block = DecodedBlock::new();
    }
    let sources: Vec<(u32, &[u8])> =
        (0..dict.len() as u32).map(|id| (id, dict.get(id).unwrap_or_default())).collect();
    let fields: Vec<(u32, &[u8])> =
        (0..keys.len() as u32).map(|id| (id, keys.get(id).unwrap_or_default())).collect();
    let tables = FileTables { file_seq, sources: &sources, fields: &fields, ..FileTables::default() };
    let (_, meta) = fw.finish_with(&tables)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(no: u64, min_ts: u64, bytes: u64) -> FileInfo {
        FileInfo { no, min_ts, max_ts: min_ts + 10, bytes }
    }

    #[test]
    fn picks_oldest_run_that_fills_a_file() {
        let files = [info(1, 50, 40), info(2, 10, 40), info(3, 30, 40), info(4, 70, 600), info(5, 90, 40)];
        // Sorted small files by time: 2, 3, 1, 5. 2+3+1 = 120 >= 100.
        assert_eq!(pick(&files, 100, 32), vec![2, 3, 1]);
        // Not enough bytes and few files: wait.
        assert!(pick(&files, 1000, 32).is_empty());
        // Too many small files: merge the oldest anyway.
        assert_eq!(pick(&files, 1000, 3), vec![2, 3, 1, 5]);
        assert_eq!(pick(&files, 90, 3), vec![2, 3, 1]);
        assert!(pick(&[info(1, 0, 10)], 100, 0).is_empty());
    }

    #[test]
    fn a_merged_file_is_not_merged_again_with_each_new_small_file() {
        // One earlier merge output plus a trickle of new small files.
        let mut files = vec![info(1, 0, 4000)];
        for i in 0..3 {
            files.push(info(10 + i, 100 + i, 40));
        }
        // Only the three similar small files are merged, not the big one.
        assert_eq!(pick(&files, 1 << 20, 2), vec![10, 11, 12]);
        // Simulate a long trickle: total bytes rewritten stays near
        // n * log4(n), far below the n^2 of re-merging everything.
        let mut live = vec![];
        let (mut next, mut rewritten, mut written) = (100u64, 0u64, 0u64);
        for step in 0..2000u64 {
            live.push(info(next, step, 40));
            next += 1;
            written += 40;
            loop {
                let run = pick(&live, 1 << 30, 8);
                if run.is_empty() {
                    break;
                }
                let bytes: u64 = live.iter().filter(|f| run.contains(&f.no)).map(|f| f.bytes).sum();
                let min_ts = live.iter().filter(|f| run.contains(&f.no)).map(|f| f.min_ts).min().unwrap();
                live.retain(|f| !run.contains(&f.no));
                live.push(info(next, min_ts, bytes));
                next += 1;
                rewritten += bytes;
            }
        }
        assert!(live.len() < 40, "{} files left", live.len());
        assert!(rewritten < written * 8, "rewrote {rewritten} bytes for {written} written");
    }
}
