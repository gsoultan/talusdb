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
use talus_format::fields::Value;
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

/// Log line bytes after which a block is cut.
const BLOCK_BODY_BYTES: usize = 1 << 20;

/// Rows sorted together into series order before being cut into blocks:
/// a series is one stretch of rows over this many rows of input, so a
/// query for one series reads few blocks. About 100 bytes of memory each.
const SERIES_ROWS: usize = 1 << 20;

/// Log line bytes held for series sorting at most.
const SERIES_BODY_BYTES: usize = 32 << 20;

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
    /// The file read, and its lane of blocks in time order.
    file: usize,
    lane: usize,
    next_block: usize,
    buf: Vec<u8>,
    block: DecodedBlock,
    pos: usize,
    /// For a series-ordered block, its rows in time order; `pos` indexes
    /// this. Empty for a block in time order.
    order: Vec<u32>,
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
    series: SeriesBuf,
}

/// A field value held by [`SeriesBuf`]; strings point into its bytes.
#[derive(Clone, Copy)]
enum Held {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(u32, u32),
}

/// One block's rows, held to be written grouped by series (DESIGN.md
/// 13.2.1).
#[derive(Default)]
struct SeriesBuf {
    ts: Vec<u64>,
    meta: Vec<(u32, u8)>,
    /// Per row: body and fields as ranges of `bytes` and `fields`, and its
    /// sort key as a range of `keys`.
    rows: Vec<[u32; 6]>,
    bytes: Vec<u8>,
    fields: Vec<(u32, Held)>,
    keys: Vec<u8>,
    order: Vec<u32>,
    body_bytes: usize,
    /// Output key id of each series field, once seen.
    series_ids: Vec<Option<u32>>,
}

impl SeriesBuf {
    fn clear(&mut self) {
        self.ts.clear();
        self.meta.clear();
        self.rows.clear();
        self.bytes.clear();
        self.fields.clear();
        self.keys.clear();
        self.body_bytes = 0;
    }

    fn len(&self) -> usize {
        self.ts.len()
    }

    fn is_empty(&self) -> bool {
        self.ts.is_empty()
    }

    /// Log line bytes held (the block limit that matters).
    fn body_bytes(&self) -> usize {
        self.body_bytes
    }

    fn off(n: usize) -> Result<u32> {
        u32::try_from(n).map_err(|_| Error::TooLarge("series block"))
    }

    /// Holds a row; `fields` are (output key id, value).
    fn push<'v>(
        &mut self,
        ts: u64,
        source: u32,
        severity: u8,
        body: &[u8],
        fields: impl Iterator<Item = (u32, Value<'v>)>,
    ) -> Result<()> {
        let b0 = Self::off(self.bytes.len())?;
        self.bytes.extend_from_slice(body);
        self.body_bytes += body.len();
        let b1 = Self::off(self.bytes.len())?;
        let f0 = Self::off(self.fields.len())?;
        for (k, v) in fields {
            let h = match v {
                Value::Int(x) => Held::Int(x),
                Value::Float(x) => Held::Float(x),
                Value::Bool(x) => Held::Bool(x),
                Value::Str(x) => {
                    let at = Self::off(self.bytes.len())?;
                    self.bytes.extend_from_slice(x);
                    Held::Str(at, Self::off(x.len())?)
                }
            };
            self.fields.push((k, h));
        }
        let f1 = Self::off(self.fields.len())?;
        // Sort key: source, then each series field's value (kind and
        // bytes, or nothing if the row lacks it).
        let k0 = Self::off(self.keys.len())?;
        self.keys.extend_from_slice(&source.to_be_bytes());
        for id in &self.series_ids {
            let held = id.and_then(|id| {
                self.fields
                    .get(f0 as usize..f1 as usize)
                    .and_then(|fs| fs.iter().find(|f| f.0 == id))
                    .map(|f| f.1)
            });
            match held {
                None => self.keys.push(0),
                Some(Held::Int(x)) => {
                    self.keys.push(1);
                    self.keys.extend_from_slice(&((x as u64) ^ (1 << 63)).to_be_bytes());
                }
                Some(Held::Float(x)) => {
                    self.keys.push(2);
                    self.keys.extend_from_slice(&x.to_bits().to_be_bytes());
                }
                Some(Held::Bool(x)) => self.keys.extend_from_slice(&[3, u8::from(x)]),
                Some(Held::Str(at, len)) => {
                    self.keys.push(4);
                    self.keys.extend_from_slice(&len.to_be_bytes());
                    let v = self.bytes.get(at as usize..(at + len) as usize).unwrap_or_default();
                    self.keys.extend_from_slice(v);
                }
            }
        }
        let k1 = Self::off(self.keys.len())?;
        self.ts.push(ts);
        self.meta.push((source, severity));
        self.rows.push([b0, b1, f0, f1, k0, k1]);
        Ok(())
    }

    /// Writes the held rows into `builder`, grouped by series, each group
    /// in time order (ties in arrival order).
    fn drain(
        &mut self,
        builder: &mut BlockBuilder,
        block_rows: usize,
        mut cut: impl FnMut(&mut BlockBuilder) -> Result<()>,
    ) -> Result<()> {
        let Self { ts, meta, rows, bytes, fields, keys, order, .. } = self;
        order.clear();
        order.extend(0..ts.len() as u32);
        let key = |i: u32| {
            let r = rows.get(i as usize).copied().unwrap_or_default();
            keys.get(r[4] as usize..r[5] as usize).unwrap_or_default()
        };
        let at = |i: u32| ts.get(i as usize).copied().unwrap_or(0);
        order.sort_by(|&a, &b| key(a).cmp(key(b)).then(at(a).cmp(&at(b))).then(a.cmp(&b)));
        let mut last_src = None;
        for &i in order.iter() {
            let i = i as usize;
            let (Some(&t), Some(&(src, sev)), Some(r)) = (ts.get(i), meta.get(i), rows.get(i)) else {
                return Err(Error::Corrupt("series row"));
            };
            // A new source starts a new block once the block is a quarter
            // full: a query for one source then reads few other rows.
            if last_src.is_some_and(|s| s != src) && builder.rows() >= block_rows / 4 {
                cut(builder)?;
            }
            last_src = Some(src);
            builder.push(t, src, sev, bytes.get(r[0] as usize..r[1] as usize).unwrap_or_default())?;
            for &(k, h) in fields.get(r[2] as usize..r[3] as usize).unwrap_or_default() {
                let v = match h {
                    Held::Int(x) => Value::Int(x),
                    Held::Float(x) => Value::Float(x),
                    Held::Bool(x) => Value::Bool(x),
                    Held::Str(at, len) => {
                        Value::Str(bytes.get(at as usize..(at + len) as usize).unwrap_or_default())
                    }
                };
                builder.field(k, v)?;
            }
            if builder.rows() >= block_rows || builder.body_bytes() >= BLOCK_BODY_BYTES {
                cut(builder)?;
            }
        }
        // A block holds rows of one drain only, so its sources are sorted.
        if builder.rows() > 0 {
            cut(builder)?;
        }
        self.clear();
        Ok(())
    }
}

impl Input {
    /// Current row's timestamp, loading the next block if needed.
    fn settle<E: Env>(&mut self, file: &DataFile<E>, codecs: &mut Codecs) -> Result<Option<u64>> {
        loop {
            if let Some(&ts) = self.block.timestamps().get(self.row()) {
                return Ok(Some(ts));
            }
            while self.next_block < file.blocks() && file.lane_of(self.next_block) != self.lane {
                self.next_block += 1;
            }
            if self.next_block >= file.blocks() {
                return Ok(None);
            }
            let b = self.next_block;
            file.read_block(b, &mut self.buf)
                .and_then(|()| Ok(self.block.decode(&self.buf, Columns::ALL, codecs)?))
                .inspect_err(|&e| file.unreadable(b, e))?;
            self.order.clear();
            if self.block.is_series() {
                let ts = self.block.timestamps();
                self.order.extend(0..ts.len() as u32);
                self.order.sort_by_key(|&i| (ts.get(i as usize).copied().unwrap_or(0), i));
            }
            self.next_block += 1;
            self.pos = 0;
        }
    }

    /// The block row at `pos`.
    fn row(&self) -> usize {
        if self.order.is_empty() {
            self.pos
        } else {
            self.order.get(self.pos).map_or(usize::MAX, |&r| r as usize)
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
    // Stretches sorted by series: big, but at most about 256 blocks (lanes):
    // 64 full blocks, or 256 cut early at a new source.
    let group_rows = block_rows.saturating_mul(64).min(SERIES_ROWS).max(block_rows);
    let CompactScratch { inputs, heap, dict, keys, id_keys, builder, block, codecs, series, .. } = scratch;
    let names = o.series.unwrap_or_default();
    series.clear();
    series.series_ids.clear();
    series.series_ids.resize(names.len(), None);
    builder.reset();
    builder.set_series(o.series.is_some());
    builder.set_templates(templates);
    builder.set_tokens(o.tokens);
    builder.set_word_index(o.words);
    builder.set_id_keys(&[]);
    id_keys.clear();
    keys.clear();
    dict.clear();
    heap.clear();
    // One input per lane of each file: each reads its blocks in time order.
    let total: usize = files.iter().map(|f| f.lanes()).sum();
    while inputs.len() < total {
        inputs.push(Input::default());
    }
    let mut i = 0;
    for (fi, file) in files.iter().enumerate() {
        for lane in 0..file.lanes() {
            if let Some(inp) = inputs.get_mut(i) {
                inp.file = fi;
                inp.lane = lane;
            }
            i += 1;
        }
    }
    for (i, inp) in inputs.iter_mut().take(total).enumerate() {
        let file = files.get(inp.file).ok_or(Error::Corrupt("compaction input"))?;
        inp.next_block = 0;
        inp.pos = 0;
        inp.order.clear();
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
    fw.set_series(o.series.is_some());
    while let Some(Reverse((_, i))) = heap.pop() {
        let Some(inp) = inputs.get_mut(i) else {
            return Err(Error::Corrupt("compaction input"));
        };
        let Some(file) = files.get(inp.file) else {
            return Err(Error::Corrupt("compaction input"));
        };
        // Copy rows from this input while it stays the oldest.
        loop {
            let row = inp.row();
            let Some(r) = inp.block.row(row) else { return Err(Error::Corrupt("block row")) };
            let slot = inp.remap.get_mut(r.source as usize).ok_or(Error::Corrupt("source id"))?;
            if *slot == UNSET {
                *slot = dict.intern(file.source_name(r.source))?;
            }
            // Output key ids of this row's fields, interned on first sight.
            for col in inp.block.fields().columns() {
                let k = inp.keys.get_mut(col.key as usize).ok_or(Error::Corrupt("field key id"))?;
                if *k == UNSET && col.has(row) {
                    let name = file.fields.get(col.key);
                    *k = datafile::intern_key(keys, id_keys, builder, o.id_fields, name)?;
                    if let Some(p) = names.iter().position(|n| n.as_bytes() == name)
                        && let Some(s) = series.series_ids.get_mut(p)
                    {
                        *s = Some(*k);
                    }
                }
            }
            let ikeys = &inp.keys;
            let row_fields = inp.block.fields().columns().iter().filter_map(|col| {
                Some((ikeys.get(col.key as usize).copied().filter(|&k| k != UNSET)?, col.get(row)?))
            });
            if o.series.is_some() {
                series.push(r.ts, *slot, r.severity, r.body, row_fields)?;
                if series.len() >= group_rows || series.body_bytes() >= SERIES_BODY_BYTES {
                    series.drain(builder, block_rows, |b| {
                        block.clear();
                        b.finish(codec, codecs, block)?;
                        Ok(fw.add_built(block, b)?)
                    })?;
                }
            } else {
                builder.push(r.ts, *slot, r.severity, r.body)?;
                for (k, v) in row_fields {
                    builder.field(k, v)?;
                }
                if builder.rows() >= block_rows || builder.body_bytes() >= BLOCK_BODY_BYTES {
                    block.clear();
                    builder.finish(codec, codecs, block)?;
                    fw.add_built(block, builder)?;
                }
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
    if !series.is_empty() {
        series.drain(builder, block_rows, |b| {
            block.clear();
            b.finish(codec, codecs, block)?;
            Ok(fw.add_built(block, b)?)
        })?;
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
