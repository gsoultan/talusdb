//! Fast aggregations (DESIGN.md 8.5, build step 5c): counts and number
//! statistics over a time range, grouped by time window, source or severity,
//! without returning rows.
//!
//! Aggregations never rebuild log lines from templates and never decompress
//! bodies unless a number has to be read from a line that is not stored as a
//! template. A block that lies wholly inside the range and inside one time
//! window, with no row filter, is counted from the file index without being
//! read at all. Blocks are spread over the [looma] thread pool in fixed
//! shares; each thread has its own buffers and group table, merged at the
//! end.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;

use talus_env::Env;
use talus_format::block::Columns;
use talus_format::template::Pattern;
use talus_format::{Codecs, DecodedBlock};

use crate::arena::{Arena, SourceDict};
use crate::datafile::DataFile;
use crate::db::{Talus, lock};
use crate::error::{Error, Result};
use crate::scan::Query;

/// Most buckets one aggregation may produce (windows times groups); more
/// fails with [`Error::TooLarge`].
pub const MAX_BUCKETS: usize = 1 << 22;

/// What to group rows by, besides the time window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupBy {
    /// One group.
    #[default]
    Nothing,
    /// One group per source.
    Source,
    /// One group per severity.
    Severity,
}

/// An aggregation: which rows, how to bucket them, and what to measure.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Aggregate<'a> {
    /// Time range and source filter. A [`Query::filter`] is refused for
    /// now (`Error::InvalidQuery`); ordering, limits and projections are
    /// ignored.
    pub query: Query<'a>,
    /// Only rows with at least this severity.
    pub min_severity: u8,
    /// Bucket width in nanoseconds; 0 for one bucket over the whole range.
    /// Windows are aligned to multiples of the width (minute windows start
    /// on the minute).
    pub window: u64,
    /// Grouping inside each window.
    pub group: GroupBy,
    /// Only rows whose line matches this message pattern, such as
    /// `"GET /api/v1/users HTTP/1.1\" 200 {*} {}ms"`. A `{}` in it marks a
    /// number to measure: buckets then get its sum, minimum and maximum.
    /// See [`talus_format::template::Pattern`] for the syntax.
    pub message: Option<&'a str>,
}

impl<'a> Aggregate<'a> {
    /// Counts the rows `query` matches, in one bucket.
    pub fn count(query: Query<'a>) -> Self {
        Self { query, min_severity: 0, window: 0, group: GroupBy::Nothing, message: None }
    }

    /// One bucket per `nanos` of time (a histogram).
    pub fn window(mut self, nanos: u64) -> Self {
        self.window = nanos;
        self
    }

    /// One bucket per source in each window.
    pub fn by_source(mut self) -> Self {
        self.group = GroupBy::Source;
        self
    }

    /// One bucket per severity in each window.
    pub fn by_severity(mut self) -> Self {
        self.group = GroupBy::Severity;
        self
    }

    /// Only rows with severity `>= s`.
    pub fn min_severity(mut self, s: u8) -> Self {
        self.min_severity = s;
        self
    }

    /// Only rows whose line matches `pattern` (see [`Aggregate::message`]).
    pub fn message(mut self, pattern: &'a str) -> Self {
        self.message = Some(pattern);
        self
    }
}

/// The key of a bucket's group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key<'a> {
    /// No grouping.
    All,
    /// A source name.
    Source(&'a [u8]),
    /// A severity.
    Severity(u8),
}

/// One result bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket<'a> {
    /// Start of the time window (the range start when there are no windows).
    pub window: u64,
    /// Group.
    pub key: Key<'a>,
    /// Matching rows.
    pub count: u64,
    /// Sum of the measured numbers (0 when the pattern has no `{}`).
    pub sum: u128,
    /// Smallest measured number (0 when the pattern has no `{}`).
    pub min: u64,
    /// Largest measured number (0 when the pattern has no `{}`).
    pub max: u64,
}

impl Bucket<'_> {
    /// Mean of the numbers, if any.
    pub fn avg(&self) -> Option<f64> {
        (self.count > 0).then(|| self.sum as f64 / self.count as f64)
    }
}

/// What an aggregation read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AggStats {
    /// Rows counted.
    pub rows: u64,
    /// Blocks counted from the file index without reading them.
    pub blocks_skipped: u64,
    /// Blocks read and decoded.
    pub blocks_read: u64,
    /// Lines decompressed and split to match the message pattern (rows in
    /// files not stored as templates, and rows still in memory).
    pub lines_parsed: u64,
}

#[derive(Debug, Clone, Copy)]
struct Acc {
    window: u64,
    key: u32,
    count: u64,
    sum: u128,
    /// `u64::MAX` until a number is added.
    min: u64,
    max: u64,
}

impl Acc {
    #[inline]
    fn add(&mut self, n: u64, v: Option<u64>) {
        self.count += n;
        if let Some(v) = v {
            self.sum += u128::from(v);
            self.min = self.min.min(v);
            self.max = self.max.max(v);
        }
    }

    fn merge(&mut self, o: &Acc) {
        self.count += o.count;
        self.sum += o.sum;
        self.min = self.min.min(o.min);
        self.max = self.max.max(o.max);
    }
}

/// A fast hash for small integer keys (windows and group ids, which callers
/// do not choose freely).
#[derive(Default, Clone, Copy)]
struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.write_u64(u64::from(v));
    }
}

const UNSET: u32 = u32::MAX;
/// Group ids at or above this are sources (`SOURCE_KEY + dictionary id`);
/// below it, severities.
const SOURCE_KEY: u32 = 1 << 16;
/// Blocks a thread takes from the shared list at a time.
const CHUNK: usize = 4;

/// Buckets of one thread (or the merged result).
#[derive(Default)]
struct Table {
    index: HashMap<(u64, u32), usize, BuildHasherDefault<Fx>>,
    accs: Vec<Acc>,
    names: SourceDict,
    /// The bucket used last: rows come in time order, so it is often next.
    last: Option<(u64, u32, usize)>,
}

impl Table {
    fn clear(&mut self) {
        self.index.clear();
        self.accs.clear();
        self.names.clear();
        self.last = None;
    }

    #[inline]
    fn acc(&mut self, window: u64, key: u32) -> Result<&mut Acc> {
        let i = match self.last {
            Some((w, k, i)) if w == window && k == key => i,
            _ => {
                let n = self.accs.len();
                let i = *self.index.entry((window, key)).or_insert(n);
                if i == n {
                    if n >= MAX_BUCKETS {
                        self.index.remove(&(window, key));
                        return Err(Error::TooLarge("aggregation buckets"));
                    }
                    self.accs.push(Acc { window, key, count: 0, sum: 0, min: u64::MAX, max: 0 });
                }
                self.last = Some((window, key, i));
                i
            }
        };
        self.accs.get_mut(i).ok_or(Error::Corrupt("bucket"))
    }

    fn source_key(&mut self, name: &[u8]) -> Result<u32> {
        Ok(SOURCE_KEY + self.names.intern(name)?)
    }
}

/// One thread's buffers.
struct Worker {
    table: Table,
    /// File-local source id to group id, for file `remap_file`.
    remap: Vec<u32>,
    remap_file: usize,
    buf: Vec<u8>,
    block: DecodedBlock,
    codecs: Codecs,
    pat: Pattern,
    pairs: Vec<(usize, Option<u64>)>,
    st: AggStats,
    err: Option<Error>,
    /// Index among the threads of the current aggregation.
    id: usize,
}

impl Default for Worker {
    fn default() -> Self {
        Self {
            table: Table::default(),
            remap: Vec::new(),
            remap_file: usize::MAX,
            buf: Vec::new(),
            block: DecodedBlock::new(),
            codecs: Codecs::new(),
            pat: Pattern::new(),
            pairs: Vec::new(),
            st: AggStats::default(),
            err: None,
            id: 0,
        }
    }
}

/// Reusable aggregation state: keep one per thread and pass it to
/// [`Talus::aggregate`], so repeated aggregations reuse their memory.
pub struct Aggregator<E: Env> {
    files: Vec<Arc<DataFile<E>>>,
    /// Per file: the id of the query's source in it, if the query has one.
    file_src: Vec<Option<u32>>,
    /// Blocks to read: (index in `files`, block).
    units: Vec<(u32, u32)>,
    /// Rows still in memory, then the merged result.
    main: Worker,
    workers: Vec<Worker>,
    order: Vec<usize>,
}

impl<E: Env> core::fmt::Debug for Aggregator<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aggregator").field("buckets", &self.main.table.accs.len()).finish_non_exhaustive()
    }
}

impl<E: Env> Default for Aggregator<E> {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            file_src: Vec::new(),
            units: Vec::new(),
            main: Worker::default(),
            workers: Vec::new(),
            order: Vec::new(),
        }
    }
}

/// The compiled parts of an [`Aggregate`].
#[derive(Clone, Copy)]
struct Plan {
    start: u64,
    end: u64,
    window: u64,
    group: GroupBy,
    min_severity: u8,
    /// Rows must match the workers' pattern.
    message: bool,
    /// The query names a source.
    by_source: bool,
}

impl Plan {
    #[inline]
    fn window_of(&self, ts: u64) -> u64 {
        if self.window == 0 { self.start } else { ts - ts % self.window }
    }

    /// No row filter: every row in the range counts.
    fn counts_all(&self) -> bool {
        !self.by_source && self.min_severity == 0 && !self.message
    }
}

/// What every thread reads.
struct Ctx<'a, E: Env> {
    files: &'a [Arc<DataFile<E>>],
    file_src: &'a [Option<u32>],
    units: &'a [(u32, u32)],
    plan: Plan,
    /// Number of threads: thread `k` reads chunks `k`, `k + threads`, ...
    threads: usize,
}

impl<E: Env> Aggregator<E> {
    /// Creates an empty aggregator.
    pub fn new() -> Self {
        Self::default()
    }

    /// The buckets of the last aggregation, sorted by window, then group.
    /// Buckets with no rows are left out.
    pub fn buckets(&self) -> impl Iterator<Item = Bucket<'_>> + '_ {
        let t = &self.main.table;
        self.order.iter().filter_map(move |&i| {
            let a = t.accs.get(i)?;
            let key = match a.key {
                UNSET => Key::All,
                k if k >= SOURCE_KEY => Key::Source(t.names.get(k - SOURCE_KEY).unwrap_or_default()),
                k => Key::Severity(k as u8),
            };
            let (min, max) = if a.min == u64::MAX { (0, 0) } else { (a.min, a.max) };
            Some(Bucket { window: a.window, key, count: a.count, sum: a.sum, min, max })
        })
    }
}

impl Worker {
    fn reset(&mut self) {
        self.table.clear();
        self.remap_file = usize::MAX;
        self.st = AggStats::default();
        self.err = None;
    }

    /// Adds the rows of an in-memory buffer.
    fn arena(&mut self, a: &Arena, p: &Plan, source: Option<&[u8]>) -> Result<()> {
        let (lo, hi) = a.time_range();
        if a.is_empty() || hi < p.start || lo >= p.end {
            return Ok(());
        }
        let want = match source {
            Some(name) => match a.dict().find(name) {
                Some(id) => Some(id),
                None => return Ok(()),
            },
            None => None,
        };
        for (i, &ts) in a.timestamps().iter().enumerate() {
            if ts < p.start || ts >= p.end {
                continue;
            }
            let Some(r) = a.row(i) else { continue };
            if want.is_some_and(|id| id != r.source) || r.severity < p.min_severity {
                continue;
            }
            let v = if p.message {
                self.st.lines_parsed += 1;
                match self.pat.match_line(r.body) {
                    Some(v) => v,
                    None => continue,
                }
            } else {
                None
            };
            let key = match p.group {
                GroupBy::Nothing => UNSET,
                GroupBy::Severity => u32::from(r.severity),
                GroupBy::Source => self.table.source_key(a.dict().get(r.source).unwrap_or_default())?,
            };
            self.table.acc(p.window_of(ts), key)?.add(1, v);
            self.st.rows += 1;
        }
        Ok(())
    }

    /// Reads this thread's share of the blocks. The share is fixed (chunk
    /// `id`, `id + threads`, ...), not taken from a shared counter, so a
    /// repeated aggregation gives each thread the same blocks and its
    /// buffers, sized by the first run, never grow again.
    fn run<E: Env>(&mut self, id: usize, ctx: &Ctx<'_, E>) -> Result<()> {
        let mut at = id * CHUNK;
        loop {
            let Some(units) = ctx.units.get(at..ctx.units.len().min(at + CHUNK)) else { return Ok(()) };
            if units.is_empty() {
                return Ok(());
            }
            at += ctx.threads * CHUNK;
            for &(fi, b) in units {
                let fi = fi as usize;
                let f = ctx.files.get(fi).ok_or(Error::Corrupt("file number"))?;
                let source = ctx.file_src.get(fi).copied().flatten();
                if self.remap_file != fi {
                    self.remap.clear();
                    self.remap.resize(f.source_ids(), UNSET);
                    self.remap_file = fi;
                }
                self.block_unit(f, source, b as usize, &ctx.plan)?;
            }
        }
    }

    fn block_unit<E: Env>(&mut self, f: &DataFile<E>, source: Option<u32>, b: usize, p: &Plan) -> Result<()> {
        let m = f.block_meta(b).ok_or(Error::Corrupt("block number"))?;
        let whole = m.min_ts >= p.start && m.max_ts < p.end;
        if p.counts_all() && p.group == GroupBy::Nothing {
            // Whole block in range and in one window: the index has the count.
            if whole && p.window_of(m.min_ts) == p.window_of(m.max_ts) {
                self.table.acc(p.window_of(m.min_ts), UNSET)?.add(u64::from(m.rows), None);
                self.st.rows += u64::from(m.rows);
                self.st.blocks_skipped += 1;
                return Ok(());
            }
            // Otherwise count runs of timestamps per window.
            f.read_block(b, &mut self.buf)?;
            self.block.decode(&self.buf, Columns::TS, &mut self.codecs)?;
            self.st.blocks_read += 1;
            let ts = self.block.timestamps();
            let mut i = ts.partition_point(|&t| t < p.start);
            let hi = ts.partition_point(|&t| t < p.end);
            while i < hi {
                let w = p.window_of(ts.get(i).copied().unwrap_or(0));
                let next = if p.window == 0 { u64::MAX } else { w.saturating_add(p.window) };
                let j = i + ts.get(i..hi).unwrap_or_default().partition_point(|&t| t < next);
                self.table.acc(w, UNSET)?.add((j - i) as u64, None);
                self.st.rows += (j - i) as u64;
                i = j.max(i + 1);
            }
            return Ok(());
        }
        // Whole block in range and in one window, no message filter: the
        // block summary has its rows per source and severity.
        if !p.message
            && whole
            && p.window_of(m.min_ts) == p.window_of(m.max_ts)
            && self.summary_unit(f, source, b, p)?
        {
            self.st.blocks_skipped += 1;
            return Ok(());
        }
        f.read_block(b, &mut self.buf)?;
        self.block.decode(&self.buf, Columns::NO_BODY, &mut self.codecs)?;
        self.st.blocks_read += 1;
        let ts = self.block.timestamps();
        let lo = ts.partition_point(|&t| t < p.start);
        let hi = ts.partition_point(|&t| t < p.end);
        if !p.message {
            for i in lo..hi {
                self.row(f, p, source, i, None)?;
            }
        } else if self.block.is_templated() {
            // Match templates and read numbers from their columns, without
            // rebuilding lines.
            let Self { block, buf, codecs, pat, pairs, .. } = self;
            pairs.clear();
            block.template_matches(buf, pat, codecs, |i, v| {
                if (lo..hi).contains(&i) {
                    pairs.push((i, v));
                }
            })?;
            let pairs = core::mem::take(&mut self.pairs);
            let res = pairs.iter().try_for_each(|&(i, v)| self.row(f, p, source, i, v));
            self.pairs = pairs;
            res?;
        } else {
            self.block.decode_bodies(&self.buf, lo..hi, source, &mut self.codecs)?;
            // Search the pattern's longest literal across all the bodies at
            // once, and split only the lines it is found in.
            let mut i = lo;
            while i < hi {
                let found = {
                    let Some((body, offs)) = self.block.bodies() else {
                        return Err(Error::Corrupt("bodies"));
                    };
                    let from = offs.get(i).copied().unwrap_or(0) as usize;
                    let to = offs.get(hi).copied().unwrap_or(0) as usize;
                    match body.get(from..to).and_then(|hay| self.pat.find_literal(hay)) {
                        // The row holding byte `from + at`.
                        Some(at) => {
                            let pos = (from + at) as u64;
                            i + offs.get(i + 1..hi).unwrap_or_default().partition_point(|&o| o <= pos)
                        }
                        None => break,
                    }
                };
                i = found + 1;
                let Some(r) = self.block.row(found) else { continue };
                if source.is_some_and(|s| s != r.source) || r.severity < p.min_severity {
                    continue;
                }
                self.st.lines_parsed += 1;
                if let Some(v) = self.pat.match_line(r.body) {
                    self.row(f, p, source, found, v)?;
                }
            }
        }
        Ok(())
    }

    /// Adds block `b` from its summary. Returns `false` if it has none.
    fn summary_unit<E: Env>(
        &mut self,
        f: &DataFile<E>,
        source: Option<u32>,
        b: usize,
        p: &Plan,
    ) -> Result<bool> {
        let window = p.window_of(f.block_meta(b).map_or(0, |m| m.min_ts));
        let mut res = Ok(());
        let found = f.block_summary(b, |src, sev, n| {
            if res.is_err() || source.is_some_and(|s| s != src) || sev < p.min_severity || n == 0 {
                return;
            }
            let key = match p.group {
                GroupBy::Nothing => Ok(UNSET),
                GroupBy::Severity => Ok(u32::from(sev)),
                GroupBy::Source => self.source_group(f, src),
            };
            res = key.and_then(|k| self.table.acc(window, k).map(|a| a.add(n, None)));
            if res.is_ok() {
                self.st.rows += n;
            }
        })?;
        res?;
        Ok(found)
    }

    /// Group id of file-local source `src`.
    #[inline]
    fn source_group<E: Env>(&mut self, f: &DataFile<E>, src: u32) -> Result<u32> {
        match self.remap.get(src as usize).copied() {
            Some(k) if k != UNSET => Ok(k),
            Some(_) => {
                let k = self.table.source_key(f.source_name(src))?;
                if let Some(s) = self.remap.get_mut(src as usize) {
                    *s = k;
                }
                Ok(k)
            }
            None => Err(Error::Corrupt("source id")),
        }
    }

    /// Adds row `i` of the decoded block, if it passes the filters.
    #[inline]
    fn row<E: Env>(
        &mut self,
        f: &DataFile<E>,
        p: &Plan,
        source: Option<u32>,
        i: usize,
        v: Option<u64>,
    ) -> Result<()> {
        let src = self.block.source(i);
        let sev = self.block.severity(i);
        if source.is_some_and(|s| s != src) || sev < p.min_severity {
            return Ok(());
        }
        let ts = self.block.timestamps().get(i).copied().ok_or(Error::Corrupt("block row"))?;
        let key = match p.group {
            GroupBy::Nothing => UNSET,
            GroupBy::Severity => u32::from(sev),
            GroupBy::Source => self.source_group(f, src)?,
        };
        self.table.acc(p.window_of(ts), key)?.add(1, v);
        self.st.rows += 1;
        Ok(())
    }

    /// Adds `other`'s buckets to this table.
    fn merge(&mut self, other: &Worker) -> Result<()> {
        for a in &other.table.accs {
            let key = if a.key != UNSET && a.key >= SOURCE_KEY {
                let name = other.table.names.get(a.key - SOURCE_KEY).ok_or(Error::Corrupt("group name"))?;
                self.table.source_key(name)?
            } else {
                a.key
            };
            self.table.acc(a.window, key)?.merge(a);
        }
        let (s, o) = (&mut self.st, &other.st);
        s.rows += o.rows;
        s.blocks_skipped += o.blocks_skipped;
        s.blocks_read += o.blocks_read;
        s.lines_parsed += o.lines_parsed;
        Ok(())
    }
}

impl<E: Env> Talus<E> {
    /// Creates an aggregator for [`Talus::aggregate`].
    pub fn aggregator(&self) -> Aggregator<E> {
        Aggregator::new()
    }

    /// Runs `agg` over every row written before the call; read the result
    /// with [`Aggregator::buckets`]. Blocks are read in parallel on the
    /// looma pool (see `looma::with_max_threads` to cap the threads).
    ///
    /// ```no_run
    /// # use talus::{Aggregate, Query, Talus};
    /// # let db = Talus::open("/tmp/x")?;
    /// let minute = 60_000_000_000;
    /// let mut a = db.aggregator();
    /// // Errors per minute and source over the last hour.
    /// # let (start, end) = (0, 1);
    /// db.aggregate(&Aggregate::count(Query::range(start, end)).min_severity(5).window(minute).by_source(), &mut a)?;
    /// for b in a.buckets() {
    ///     println!("{} {:?} {}", b.window, b.key, b.count);
    /// }
    /// // Average request time in ms, per minute.
    /// let q = Aggregate::count(Query::range(start, end)).window(minute).message("GET /api {*} took {}ms");
    /// db.aggregate(&q, &mut a)?;
    /// # Ok::<(), talus::Error>(())
    /// ```
    pub fn aggregate(&self, agg: &Aggregate<'_>, a: &mut Aggregator<E>) -> Result<AggStats> {
        a.main.reset();
        a.order.clear();
        a.files.clear();
        a.file_src.clear();
        a.units.clear();
        let q = agg.query;
        if q.filter.is_some() {
            // Counted wrong rather than refused would be worse: filtered
            // aggregations come with step 7. Use `Talus::scan` meanwhile.
            return Err(Error::InvalidQuery("aggregations do not take a filter yet"));
        }
        if q.start >= q.end {
            return Ok(AggStats::default());
        }
        if let Some(pattern) = agg.message {
            a.main.pat.compile(pattern).map_err(Error::InvalidQuery)?;
        }
        let plan = Plan {
            start: q.start,
            end: q.end,
            window: agg.window,
            group: agg.group,
            min_severity: agg.min_severity,
            message: agg.message.is_some(),
            by_source: q.source.is_some(),
        };

        // Same snapshot rule as scans: files and buffers are captured while
        // the file list is locked, so every row is counted exactly once.
        let files = lock(&self.inner.files);
        for file in files.iter() {
            if file.meta.max_ts >= q.start && file.meta.min_ts < q.end {
                a.files.push(Arc::clone(file));
            }
        }
        for shard in &self.inner.shards {
            let g = lock(&shard.state);
            a.main.arena(&g.active, &plan, q.source)?;
            for arena in &g.pending {
                a.main.arena(arena, &plan, q.source)?;
            }
        }
        drop(files);

        for (fi, f) in a.files.iter().enumerate() {
            let source = match q.source {
                Some(name) => match f.source_id(name) {
                    Some(id) => Some(id),
                    None => {
                        a.file_src.push(None);
                        continue;
                    }
                },
                None => None,
            };
            a.file_src.push(source);
            let fi = u32::try_from(fi).map_err(|_| Error::TooLarge("files in one aggregation"))?;
            for b in f.blocks_in_range(q.start, q.end) {
                let b = u32::try_from(b).map_err(|_| Error::Corrupt("block number"))?;
                a.units.push((fi, b));
            }
        }

        let threads = looma::current_num_threads().clamp(1, a.units.len().div_ceil(CHUNK).max(1));
        if a.workers.len() < threads {
            a.workers.resize_with(threads, Worker::default);
        }
        let workers = a.workers.get_mut(..threads).ok_or(Error::Corrupt("workers"))?;
        for w in workers.iter_mut() {
            w.reset();
            if let Some(pattern) = agg.message {
                w.pat.compile(pattern).map_err(Error::InvalidQuery)?;
            }
        }
        for (id, w) in workers.iter_mut().enumerate() {
            w.id = id;
        }
        let ctx = Ctx { files: &a.files, file_src: &a.file_src, units: &a.units, plan, threads };
        match workers {
            [w] => w.err = w.run(0, &ctx).err(),
            _ => looma::for_each_mut(workers, |w| w.err = w.run(w.id, &ctx).err()),
        }
        for w in workers.iter() {
            if let Some(e) = w.err {
                return Err(e);
            }
            a.main.merge(w)?;
        }
        a.files.clear();

        let t = &a.main.table;
        a.order.extend(0..t.accs.len());
        let name = |k: u32| if k != UNSET && k >= SOURCE_KEY { t.names.get(k - SOURCE_KEY) } else { None };
        a.order.sort_unstable_by(|&x, &y| {
            let (Some(ax), Some(ay)) = (t.accs.get(x), t.accs.get(y)) else { return x.cmp(&y) };
            ax.window.cmp(&ay.window).then_with(|| match (name(ax.key), name(ay.key)) {
                (Some(nx), Some(ny)) => nx.cmp(ny),
                _ => ax.key.cmp(&ay.key),
            })
        });
        Ok(a.main.st)
    }
}
