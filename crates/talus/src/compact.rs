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
use talus_format::{BlockBuilder, Codec, Codecs, DecodedBlock, FileMeta, FileTables, FileWriter};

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

/// Most output blocks compressed at once, however many cores there are.
const MAX_WIDTH: usize = 8;

/// Most files merged at once. A merge holds a block of each, and after it
/// fell behind there may be hundreds.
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
/// * At most twice `max_small` files, and never more than [`MAX_MERGE`], are
///   merged at once. A run that needs more to add up to `target` is merged
///   like the second case, in steps.
pub(crate) fn pick(files: &[FileInfo], target: u64, max_small: usize) -> Vec<u64> {
    let mut small: Vec<&FileInfo> = files.iter().filter(|f| f.bytes < target / 2).collect();
    if small.len() < 2 {
        return Vec::new();
    }
    small.sort_unstable_by_key(|f| (f.min_ts, f.no));
    let most = max_small.saturating_mul(2).clamp(4, MAX_MERGE);
    let mut run = Vec::new();
    let mut sum = 0u64;
    for f in small.iter().take(most) {
        run.push(f.no);
        sum += f.bytes;
        if sum >= target {
            return if run.len() >= 2 { run } else { Vec::new() };
        }
    }
    let fills = small.iter().map(|f| f.bytes).sum::<u64>() >= target;
    if !fills && small.len() <= max_small {
        return Vec::new();
    }
    let oldest = run;
    let need = max_small.clamp(2, 4);
    let mut tiers: Vec<u32> = small.iter().map(|f| tier(f.bytes)).collect();
    tiers.sort_unstable();
    tiers.dedup();
    for t in tiers {
        let same: Vec<&&FileInfo> = small.iter().filter(|f| tier(f.bytes) == t).collect();
        if same.len() < need {
            continue;
        }
        let mut run = Vec::new();
        sum = 0;
        for f in same {
            if run.len() >= most || (run.len() >= 2 && sum + f.bytes > target) {
                break;
            }
            run.push(f.no);
            sum += f.bytes;
        }
        return run;
    }
    if fills { oldest } else { Vec::new() }
}

/// Blocks of one input file that follow each other in time: one lane.
#[derive(Default)]
struct Input {
    file: usize,
    lane: usize,
    next_block: usize,
    /// The current block, and the next row in it (in time order).
    slot: Slot,
    pos: usize,
    /// File-local source id -> output id.
    remap: Vec<u32>,
    /// File-local field key id -> output id.
    keys: Vec<u32>,
}

/// A decoded input block.
#[derive(Default)]
struct Slot {
    file: usize,
    no: usize,
    buf: Vec<u8>,
    block: DecodedBlock,
    codecs: Codecs,
    /// For a series-ordered block, its rows in time order. Empty for a block
    /// in time order.
    order: Vec<u32>,
    failed: Option<Error>,
}

impl Slot {
    /// Reads and decodes the block.
    fn load<E: Env>(&mut self, files: &[Arc<DataFile<E>>]) {
        let Some(file) = files.get(self.file) else {
            self.failed = Some(Error::Corrupt("compaction input"));
            return;
        };
        let read = file
            .read_block(self.no, &mut self.buf)
            .and_then(|()| Ok(self.block.decode(&self.buf, Columns::ALL, &mut self.codecs)?))
            .inspect_err(|&e| file.unreadable(self.no, e));
        self.failed = read.err();
        self.order.clear();
        if self.failed.is_none() && self.block.is_series() {
            let ts = self.block.timestamps();
            self.order.extend(0..ts.len() as u32);
            self.order.sort_unstable_by_key(|&i| (ts.get(i as usize).copied().unwrap_or(0), i));
        }
    }

    /// The block row that comes `pos`th in time order.
    fn row(&self, pos: usize) -> usize {
        if self.order.is_empty() { pos } else { self.order.get(pos).map_or(usize::MAX, |&r| r as usize) }
    }

    fn ts(&self, pos: usize) -> Option<u64> {
        self.block.timestamps().get(self.row(pos)).copied()
    }
}

/// Input blocks read ahead of the merge.
#[derive(Default)]
struct Reader {
    /// Every block, as (first timestamp, file, number): about the order the
    /// merge gets to them.
    plan: Vec<(u64, u32, u32)>,
    /// Which blocks of the plan were read already, and where to look for
    /// the next one that was not.
    done: Vec<bool>,
    next: usize,
    /// Blocks being read in this round.
    loading: Vec<Slot>,
    /// Blocks read, waiting for the merge.
    ready: Vec<Slot>,
    /// Slots to reuse.
    free: Vec<Slot>,
}

impl Reader {
    fn start<E: Env>(&mut self, files: &[Arc<DataFile<E>>]) {
        self.release();
        self.next = 0;
        self.plan.clear();
        for (f, file) in files.iter().enumerate() {
            let at = |b| file.block_meta(b).map_or(0, |m| m.min_ts);
            self.plan.extend((0..file.blocks()).map(|b| (at(b), f as u32, b as u32)));
        }
        self.plan.sort_unstable();
        self.done.clear();
        self.done.resize(self.plan.len(), false);
    }

    /// Frees the decoded blocks, which are big.
    fn release(&mut self) {
        self.loading.clear();
        self.ready.clear();
        self.free.clear();
    }

    /// Chooses the blocks to read in the next round: `stalled`, which the
    /// merge is waiting for, and those it needs next, up to `ahead` blocks
    /// not merged yet.
    fn plan_round(&mut self, stalled: Option<(u64, usize, usize)>, ahead: usize) {
        // It may have been read while the merge ran.
        if let Some((ts, f, b)) = stalled
            && !self.ready.iter().any(|s| s.file == f && s.no == b)
        {
            if let Ok(i) = self.plan.binary_search(&(ts, f as u32, b as u32))
                && let Some(d) = self.done.get_mut(i)
            {
                *d = true;
            }
            self.load(f, b);
        }
        while self.ready.len() + self.loading.len() < ahead
            && let Some(&(_, f, b)) = self.plan.get(self.next)
        {
            if let Some(d) = self.done.get_mut(self.next)
                && !*d
            {
                *d = true;
                self.load(f as usize, b as usize);
            }
            self.next += 1;
        }
    }

    fn load(&mut self, file: usize, no: usize) {
        let mut slot = self.free.pop().unwrap_or_default();
        (slot.file, slot.no) = (file, no);
        self.loading.push(slot);
    }
}

/// One output block: filled by the merge, compressed in the next round.
#[derive(Default)]
struct Out {
    builder: BlockBuilder,
    block: Vec<u8>,
    codecs: Codecs,
    failed: Option<Error>,
}

impl Out {
    fn start(&mut self, o: WriteOpts<'_>, templates: bool) {
        let b = &mut self.builder;
        b.reset();
        b.set_series(o.series.is_some());
        b.set_templates(templates);
        b.set_tokens(o.tokens);
        b.set_word_index(o.words);
    }

    fn compress(&mut self, codec: Codec) {
        self.block.clear();
        self.failed = self.builder.finish(codec, &mut self.codecs, &mut self.block).err().map(Error::from);
    }
}

/// The output blocks being filled; those before `at` are full.
#[derive(Default)]
struct Outs {
    all: Vec<Out>,
    at: usize,
}

impl Outs {
    fn is_full(&self) -> bool {
        self.at >= self.all.len()
    }

    fn builder(&mut self) -> Result<&mut BlockBuilder> {
        Ok(&mut self.all.get_mut(self.at).ok_or(Error::Corrupt("output block"))?.builder)
    }
}

/// Reusable buffers for compaction.
#[derive(Default)]
pub(crate) struct CompactScratch {
    inputs: Vec<Input>,
    reader: Reader,
    heap: BinaryHeap<Reverse<(u64, usize)>>,
    dict: SourceDict,
    keys: SourceDict,
    id_keys: Vec<u32>,
    /// Blocks being filled and blocks being compressed; they trade places
    /// each round.
    fill: Outs,
    full: Outs,
    pub write_buf: Vec<u8>,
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
    /// Whether the rows are sorted and being written; how many were.
    draining: bool,
    drained: usize,
    last_src: Option<u32>,
}

impl SeriesBuf {
    fn clear(&mut self) {
        self.ts.clear();
        self.meta.clear();
        self.rows.clear();
        self.bytes.clear();
        self.fields.clear();
        self.keys.clear();
        self.order.clear();
        self.body_bytes = 0;
        self.draining = false;
        self.drained = 0;
        self.last_src = None;
    }

    fn len(&self) -> usize {
        self.ts.len()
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

    /// Puts the held rows into series order: each group in time order (ties
    /// in arrival order).
    fn sort(&mut self) {
        let Self { ts, rows, keys, order, .. } = self;
        order.clear();
        order.extend(0..ts.len() as u32);
        let key = |i: u32| {
            let r = rows.get(i as usize).copied().unwrap_or_default();
            keys.get(r[4] as usize..r[5] as usize).unwrap_or_default()
        };
        let at = |i: u32| ts.get(i as usize).copied().unwrap_or(0);
        order.sort_unstable_by(|&a, &b| key(a).cmp(key(b)).then(at(a).cmp(&at(b))).then(a.cmp(&b)));
    }

    /// Moves the held rows into `outs` in series order. Returns `false` if
    /// the output blocks are full before that is done; call it again once
    /// there are new ones.
    fn drain(&mut self, outs: &mut Outs, block_rows: usize) -> Result<bool> {
        if !self.draining {
            self.sort();
            self.draining = true;
        }
        let Self { ts, meta, rows, bytes, fields, order, drained, last_src, .. } = self;
        while let Some(&i) = order.get(*drained) {
            if outs.is_full() {
                return Ok(false);
            }
            let i = i as usize;
            let (Some(&t), Some(&(src, sev)), Some(r)) = (ts.get(i), meta.get(i), rows.get(i)) else {
                return Err(Error::Corrupt("series row"));
            };
            // A new source starts a new block once the block is a quarter
            // full: a query for one source then reads few other rows.
            if last_src.is_some_and(|s| s != src) && outs.builder()?.rows() >= (block_rows / 4).max(1) {
                outs.at += 1;
                *last_src = None;
                continue;
            }
            *last_src = Some(src);
            let builder = outs.builder()?;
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
            *drained += 1;
            if builder.is_full(block_rows, BLOCK_BODY_BYTES) {
                outs.at += 1;
            }
        }
        // A block holds rows of one drain only, so its sources are sorted.
        if !outs.is_full() && outs.builder()?.rows() > 0 {
            outs.at += 1;
        }
        self.clear();
        Ok(true)
    }
}

impl Input {
    /// First timestamp of the block after the current one, if any.
    fn next<E: Env>(&mut self, file: &DataFile<E>) -> Option<u64> {
        while self.next_block < file.blocks() && file.lane_of(self.next_block) != self.lane {
            self.next_block += 1;
        }
        file.block_meta(self.next_block).map(|m| m.min_ts)
    }
}

/// The merge itself, run in rounds next to the reading and compressing of
/// blocks (see [`merge`]).
struct Merge<'a, E: Env> {
    files: &'a [Arc<DataFile<E>>],
    o: WriteOpts<'a>,
    /// Rows sorted by series at once.
    group_rows: usize,
    inputs: &'a mut [Input],
    ready: &'a mut Vec<Slot>,
    free: &'a mut Vec<Slot>,
    /// Next timestamp of each input with rows left, except `current`.
    heap: &'a mut BinaryHeap<Reverse<(u64, usize)>>,
    /// The input rows are copied from: it stays until another one is older.
    current: &'a mut Option<(u64, usize)>,
    dict: &'a mut SourceDict,
    keys: &'a mut SourceDict,
    id_keys: &'a mut Vec<u32>,
    outs: &'a mut Outs,
    series: &'a mut SeriesBuf,
}

/// How a round of the merge ended.
#[derive(Clone, Copy)]
enum Round {
    /// Every output block is full.
    Full,
    /// This block (first timestamp, file, number) is not read yet.
    Stalled((u64, usize, usize)),
    /// Every row is in an output block.
    Done,
}

impl<E: Env> Merge<'_, E> {
    /// Merges rows until the output blocks are full or an input block is
    /// missing.
    fn run(&mut self) -> Result<Round> {
        let block_rows = self.o.block_rows;
        loop {
            if self.current.is_none() {
                *self.current = self.heap.pop().map(|r| r.0);
            }
            // A drain that began goes on before more rows are taken.
            if self.series.draining
                || self.series.len() >= self.group_rows
                || self.series.body_bytes() >= SERIES_BODY_BYTES
                || (self.current.is_none() && self.series.len() > 0)
            {
                if !self.series.drain(self.outs, block_rows)? {
                    return Ok(Round::Full);
                }
                continue;
            }
            if self.outs.is_full() {
                return Ok(Round::Full);
            }
            let Some((ts, i)) = *self.current else {
                if self.outs.builder()?.rows() > 0 {
                    self.outs.at += 1;
                }
                return Ok(Round::Done);
            };
            let inp = self.inputs.get_mut(i).ok_or(Error::Corrupt("compaction input"))?;
            if inp.slot.ts(inp.pos).is_none() {
                // On to the input's next block.
                let (file, no) = (inp.file, inp.next_block);
                let Some(at) = self.ready.iter().position(|s| s.file == file && s.no == no) else {
                    return Ok(Round::Stalled((ts, file, no)));
                };
                self.free.push(std::mem::replace(&mut inp.slot, self.ready.swap_remove(at)));
                if let Some(e) = inp.slot.failed {
                    return Err(e);
                }
                inp.pos = 0;
                inp.next_block += 1;
            }
            let next = self.copy(i)?;
            *self.current = None;
            if let Some(ts) = next {
                if self.heap.peek().is_none_or(|p| ts <= p.0.0) {
                    *self.current = Some((ts, i));
                } else {
                    self.heap.push(Reverse((ts, i)));
                }
            }
        }
    }

    /// Copies rows of input `i` while it is the oldest, its block has rows
    /// and there is room for them. Returns its next timestamp.
    fn copy(&mut self, i: usize) -> Result<Option<u64>> {
        let Self { files, o, group_rows, inputs, heap, dict, keys, id_keys, outs, series, .. } = self;
        let Input { file, slot, pos, remap, keys: ikeys, .. } =
            inputs.get_mut(i).ok_or(Error::Corrupt("compaction input"))?;
        let file = files.get(*file).ok_or(Error::Corrupt("compaction input"))?;
        let until = heap.peek().map_or(u64::MAX, |p| p.0.0);
        let names = o.series.unwrap_or_default();
        let block = &slot.block;
        while let Some(ts) = slot.ts(*pos) {
            if ts > until
                || outs.is_full()
                || series.len() >= *group_rows
                || series.body_bytes() >= SERIES_BODY_BYTES
            {
                return Ok(Some(ts));
            }
            let row = slot.row(*pos);
            let Some(r) = block.row(row) else { return Err(Error::Corrupt("block row")) };
            let source = remap.get_mut(r.source as usize).ok_or(Error::Corrupt("source id"))?;
            if *source == UNSET {
                *source = dict.intern(file.source_name(r.source))?;
            }
            // Output key ids of this row's fields, interned on first sight.
            for col in block.fields().columns() {
                let k = ikeys.get_mut(col.key as usize).ok_or(Error::Corrupt("field key id"))?;
                if *k == UNSET && col.has(row) {
                    let name = file.fields.get(col.key);
                    *k = datafile::intern_key(keys, id_keys, o.id_fields, name)?;
                    if let Some(p) = names.iter().position(|n| n.as_bytes() == name)
                        && let Some(s) = series.series_ids.get_mut(p)
                    {
                        *s = Some(*k);
                    }
                }
            }
            let row_fields = block.fields().columns().iter().filter_map(|col| {
                Some((ikeys.get(col.key as usize).copied().filter(|&k| k != UNSET)?, col.get(row)?))
            });
            if o.series.is_some() {
                series.push(r.ts, *source, r.severity, r.body, row_fields)?;
            } else {
                let builder = outs.builder()?;
                builder.push(r.ts, *source, r.severity, r.body)?;
                for (k, v) in row_fields {
                    builder.field(k, v)?;
                }
                if builder.is_full(o.block_rows, BLOCK_BODY_BYTES) {
                    outs.at += 1;
                }
            }
            *pos += 1;
        }
        let inp = inputs.get_mut(i).ok_or(Error::Corrupt("compaction input"))?;
        Ok(inp.next(file))
    }
}

/// One piece of a round's work.
enum Job<'a, 'b, E: Env> {
    Merge(&'a mut Merge<'b, E>, &'a mut Result<Round>),
    Compress(&'a mut Out),
    Load(&'a mut Slot),
}

/// Merges `files` in time order into one data file written to `w`.
///
/// Works in rounds. In each, one thread merges rows into new output blocks
/// while others compress the blocks of the round before and decode the input
/// blocks of the round after; then the compressed blocks are written, in
/// order. The file is the same whatever the number of threads.
pub(crate) fn merge<E: Env, W: Write>(
    files: &[Arc<DataFile<E>>],
    w: W,
    o: WriteOpts<'_>,
    templates: bool,
    file_seq: u64,
    scratch: &mut CompactScratch,
) -> Result<FileMeta> {
    // Stretches sorted by series: big, but at most about 256 blocks (lanes):
    // 64 full blocks, or 256 cut early at a new source.
    let group_rows = o.block_rows.saturating_mul(64).min(SERIES_ROWS).max(o.block_rows);
    let CompactScratch { inputs, reader, heap, dict, keys, id_keys, fill, full, series, .. } = scratch;
    // Output blocks per round, and input blocks held ahead of the merge.
    // Each takes a few MiB, so not more than the threads need.
    let width = looma::current_num_threads().clamp(1, MAX_WIDTH);
    let ahead = width + width.div_ceil(2);
    for outs in [&mut *fill, &mut *full] {
        outs.at = 0;
        outs.all.resize_with(width, Out::default);
        outs.all.iter_mut().for_each(|out| out.start(o, templates));
    }
    series.clear();
    series.series_ids.clear();
    series.series_ids.resize(o.series.unwrap_or_default().len(), None);
    reader.start(files);
    id_keys.clear();
    keys.clear();
    dict.clear();
    heap.clear();
    // One input per lane of each file: each reads its blocks in time order.
    let total: usize = files.iter().map(|f| f.lanes()).sum();
    inputs.resize_with(total.max(inputs.len()), Input::default);
    let lanes = files.iter().enumerate().flat_map(|(fi, f)| (0..f.lanes()).map(move |l| (fi, f, l)));
    for (i, (inp, (fi, file, lane))) in inputs.iter_mut().zip(lanes).enumerate() {
        (inp.file, inp.lane) = (fi, lane);
        (inp.next_block, inp.pos) = (0, 0);
        inp.slot = Slot::default();
        inp.remap.clear();
        inp.remap.resize(file.source_ids(), UNSET);
        inp.keys.clear();
        inp.keys.resize(file.fields.ids(), UNSET);
        if let Some(ts) = inp.next(file) {
            heap.push(Reverse((ts, i)));
        }
    }
    let mut fw = FileWriter::new(w);
    fw.set_cold(templates);
    fw.set_series(o.series.is_some());
    let mut current = None;
    let mut stalled = None;
    let mut done = false;
    while !done || full.at > 0 {
        reader.plan_round(stalled.take(), ahead);
        let mut round = Ok(Round::Done);
        {
            let mut merge = Merge {
                files,
                o,
                group_rows,
                inputs: &mut *inputs,
                ready: &mut reader.ready,
                free: &mut reader.free,
                heap: &mut *heap,
                current: &mut current,
                dict: &mut *dict,
                keys: &mut *keys,
                id_keys: &mut *id_keys,
                outs: &mut *fill,
                series: &mut *series,
            };
            let mut jobs = Vec::with_capacity(1 + full.at + reader.loading.len());
            if !done {
                jobs.push(Job::Merge(&mut merge, &mut round));
            }
            jobs.extend(full.all.iter_mut().take(full.at).map(Job::Compress));
            jobs.extend(reader.loading.iter_mut().map(Job::Load));
            looma::for_each_mut(&mut jobs, |job| match job {
                Job::Merge(m, round) => **round = m.run(),
                Job::Compress(out) => out.compress(o.codec),
                Job::Load(slot) => slot.load(files),
            });
        }
        for out in full.all.iter().take(full.at) {
            if let Some(e) = out.failed {
                return Err(e);
            }
            fw.add_built(&out.block, &out.builder)?;
        }
        full.at = 0;
        reader.ready.append(&mut reader.loading);
        match round? {
            Round::Full => {}
            Round::Stalled(block) => stalled = Some(block),
            Round::Done => done = true,
        }
        // Compress what is full in the next round. The block being filled
        // moves to the front of the new ones.
        std::mem::swap(fill, full);
        fill.at = 0;
        if let (Some(a), Some(b)) = (full.all.get_mut(full.at), fill.all.first_mut()) {
            std::mem::swap(a, b);
        }
        for out in full.all.iter_mut().take(full.at) {
            out.builder.set_id_keys(id_keys);
        }
    }
    // Free the blocks, which are big; keep the small buffers.
    reader.release();
    (*fill, *full) = (Outs::default(), Outs::default());
    for inp in inputs.iter_mut() {
        inp.slot = Slot::default();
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
    fn however_far_it_is_behind_only_so_many_files_are_merged_at_once() {
        // What a flush writes, 200 times while one merge ran: together they
        // fill a file, and each that is merged takes memory for a block.
        let files: Vec<FileInfo> = (0..200).map(|i| info(i, i * 10, 360 << 10)).collect();
        assert_eq!(pick(&files, 64 << 20, 8), (0..16).collect::<Vec<_>>());
        assert_eq!(pick(&files, 64 << 20, 32), (0..32).collect::<Vec<_>>());
        // Nor are they left until there are more of them.
        assert_eq!(pick(&files, 64 << 20, 500), (0..32).collect::<Vec<_>>());
        // Too few of any one size: the oldest, so that it never stops.
        let files: Vec<FileInfo> = (0..39).map(|i| info(i, i, 1 << (i / 3 * 2))).collect();
        assert_eq!(pick(&files, 60 << 20, 8), (0..16).collect::<Vec<_>>());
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
