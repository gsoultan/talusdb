//! Log templates (DESIGN.md 7.5): a body column stored as template ids plus
//! one column per template variable.
//!
//! A line is split into literal text and **variables**: maximal runs of
//! `[0-9a-f]` that contain at least one digit. `user 42 took 130ms from
//! 10.0.3.7` becomes the template `user <dec> took <dec>ms from
//! <dec>.<dec>.<dec>.<dec>` and six numbers. Variables are typed:
//!
//! * `DEC`: only digits, at most 19: stored as an integer.
//! * `HEX`: digits and `a-f`, at most 16 characters: stored as an integer.
//! * `STR`: longer runs: stored as bytes.
//!
//! `DEC` and `HEX` values also keep a width: 0 for the plain form (no leading
//! zeros), or the exact length when the text has leading zeros (`06`), so
//! every line is rebuilt byte for byte. The width is a column of its own, not
//! part of the template, so `12:06` and `12:15` share a template. Lines that
//! contain the placeholder bytes themselves are stored raw.
//!
//! Inside a block, the values of each `(template, slot)` pair are stored
//! together as one column, so the latencies of one message sit next to each
//! other instead of being mixed with ids and IP addresses (the uSlope layout).
//! Each integer column is stored either as is or as deltas, whichever is
//! smaller, and the whole payload is then compressed.
//!
//! Payload layout, before compression:
//!
//! ```text
//! templates varint | template lengths: int column | template bytes
//! template id per row: int column (id == templates means raw)
//! raw lengths: int column | raw bytes
//! per template, per slot:
//!   DEC / HEX: encoding u8 (0 plain, 1 delta) | int column | widths: int column
//!   STR:       lengths: int column | bytes
//! ```
//!
//! Column layout: `codec u8 | raw_len varint | compressed_len varint | bytes`.

use crate::bytescol::{Codec, Codecs, MAX_RAW_BYTES};
use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::intcol;
use crate::varint;

/// Placeholder byte for a decimal variable.
pub const PH_DEC: u8 = 0x11;
/// Placeholder byte for a hexadecimal variable.
pub const PH_HEX: u8 = 0x12;
/// Placeholder byte for a byte-string variable.
pub const PH_STR: u8 = 0x13;

/// Most variables one template may have; longer lines are stored raw.
pub const MAX_SLOTS: usize = 255;

/// Longest width a `DEC` or `HEX` value may carry.
const MAX_WIDTH: u64 = 20;

const ENC_PLAIN: u8 = 0;
const ENC_DELTA: u8 = 1;

const EMPTY: u32 = u32::MAX;
const NO_WIDTHS: usize = usize::MAX;
const RAW: u64 = u64::MAX;

#[inline]
fn is_placeholder(b: u8) -> bool {
    (PH_DEC..=PH_STR).contains(&b)
}

const LIT: u8 = 0;
const HEX_LETTER: u8 = 1;
const DIGIT: u8 = 2;
const PLACEHOLDER: u8 = 3;

/// Byte class for the tokenizer.
#[inline]
fn class(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => DIGIT,
        b'a'..=b'f' => HEX_LETTER,
        PH_DEC..=PH_STR => PLACEHOLDER,
        _ => LIT,
    }
}

/// Splits `line` into a template and its variables. Returns `false` when the
/// line must be stored raw.
fn tokenize(
    line: &[u8],
    tmpl: &mut Vec<u8>,
    vals: &mut Vec<u64>,
    widths: &mut Vec<u8>,
    strs: &mut Vec<u8>,
) -> bool {
    tmpl.clear();
    let mut slots = 0usize;
    let mut lit = 0usize; // start of the literal text not yet copied
    let mut i = 0usize;
    let n = line.len();
    while i < n {
        match class(line.get(i).copied().unwrap_or(0)) {
            LIT => {
                i += 1;
                continue;
            }
            PLACEHOLDER => return false,
            _ => {}
        }
        let start = i;
        let (mut digits, mut letters) = (false, false);
        while let Some(&c) = line.get(i) {
            match class(c) {
                DIGIT => digits = true,
                HEX_LETTER => letters = true,
                _ => break,
            }
            i += 1;
        }
        if !digits {
            continue;
        }
        slots += 1;
        if slots > MAX_SLOTS {
            return false;
        }
        let run = line.get(start..i).unwrap_or(&[]);
        tmpl.extend_from_slice(line.get(lit..start).unwrap_or(&[]));
        lit = i;
        let width = if run.len() > 1 && run.first() == Some(&b'0') { run.len() as u8 } else { 0 };
        if !letters && run.len() <= 19 {
            let v = run.iter().fold(0u64, |v, &c| v * 10 + u64::from(c - b'0'));
            tmpl.push(PH_DEC);
            vals.push(v);
            widths.push(width);
        } else if run.len() <= 16 {
            let v = run.iter().fold(0u64, |v, &c| {
                let d = if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
                (v << 4) | u64::from(d)
            });
            tmpl.push(PH_HEX);
            vals.push(v);
            widths.push(width);
        } else {
            tmpl.push(PH_STR);
            vals.push(((strs.len() as u64) << 32) | run.len() as u64);
            widths.push(0);
            strs.extend_from_slice(run);
        }
    }
    tmpl.extend_from_slice(line.get(lit..).unwrap_or(&[]));
    true
}

/// Whether two templates have the same text, whatever the kinds of their
/// variables.
fn same_shape(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| x == y || (is_placeholder(x) && is_placeholder(y)))
}

/// Kinds of the variables of `tmpl`, in order, into `out`.
fn slot_kinds(tmpl: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend(tmpl.iter().copied().filter(|&b| is_placeholder(b)));
}

/// A message pattern for aggregations, such as `"GET /api {} {}ms"`.
///
/// The pattern is split into words and numbers the same way log lines are
/// split into templates. A line matches when it has the same text with the
/// same count of numbers. In the pattern:
///
/// - `{}` marks the number to measure (at most one);
/// - `{*}` matches any value;
/// - any other number must be equal as written (`200` matches `200`, not
///   `201` or `0200`). Hex runs longer than 16 characters match any value.
///
/// So every piece of the pattern between `{}` and `{*}` (other than such
/// long hex runs) appears verbatim in a matching line: the longest one is
/// searched first, and only lines containing it are matched.
///
/// Compile once with [`Pattern::compile`] and reuse: matching does not
/// allocate after warm-up.
#[derive(Debug, Default)]
pub struct Pattern {
    /// The text last compiled, if that succeeded.
    text: Vec<u8>,
    compiled: bool,
    /// Longest fixed piece of the pattern: a line without it cannot match,
    /// which is cheaper to rule out than matching the line.
    needle: Option<memchr::memmem::Finder<'static>>,
    tmpl: Vec<u8>,
    measure: Option<usize>,
    /// (slot, kind, value, width) a matching line must have; the width is
    /// the digit count of a number written with leading zeros, else 0.
    checks: Vec<(usize, u8, u64, u8)>,
    line: Vec<u8>,
    vals: Vec<u64>,
    widths: Vec<u8>,
    strs: Vec<u8>,
    kinds: Vec<u8>,
}

impl Pattern {
    /// Creates an empty pattern (compile one before use).
    pub fn new() -> Self {
        Self::default()
    }

    /// Compiles `pattern`. Fails with a message for a pattern with more than
    /// one `{}`, a `{}` or `{*}` glued to digits or letters a-f (which would
    /// make one longer number), or no template (control bytes 0x11-0x13 or
    /// more than 255 numbers).
    pub fn compile(&mut self, pattern: &str) -> core::result::Result<(), &'static str> {
        if self.compiled && self.text == pattern.as_bytes() {
            return Ok(());
        }
        self.compiled = false;
        self.text.clear();
        self.text.extend_from_slice(pattern.as_bytes());
        self.needle = None;
        self.measure = None;
        self.checks.clear();
        self.line.clear();
        // Marker positions in `line`: (byte offset, is `{}`).
        let mut markers: [(usize, bool); 64] = [(0, false); 64];
        let mut nm = 0usize;
        let mut rest = pattern.as_bytes();
        loop {
            let at = rest.windows(2).position(|w| w == b"{}");
            let star = rest.windows(3).position(|w| w == b"{*}");
            let (i, len, measure) = match (at, star) {
                (Some(a), Some(s)) if s < a => (s, 3, false),
                (Some(a), _) => (a, 2, true),
                (None, Some(s)) => (s, 3, false),
                (None, None) => break,
            };
            let (head, tail) = rest.split_at(i);
            self.line.extend_from_slice(head);
            let slot = markers.get_mut(nm).ok_or("too many {} or {*} in the pattern")?;
            *slot = (self.line.len(), measure);
            nm += 1;
            self.line.push(b'1');
            rest = tail.get(len..).unwrap_or_default();
        }
        self.line.extend_from_slice(rest);
        let mut kinds = core::mem::take(&mut self.kinds);
        let mut is_marker = [false; MAX_SLOTS + 1];
        for &(off, measure) in markers.get(..nm).unwrap_or_default() {
            let slot = prefix_slots(self.line.get(..off).unwrap_or_default());
            if let Some(m) = is_marker.get_mut(slot) {
                *m = true;
            }
            if measure {
                if self.measure.is_some() {
                    return Err("pattern has more than one {}");
                }
                self.measure = Some(slot);
            }
        }
        let line = core::mem::take(&mut self.line);
        let ok = template_of(&line, &mut self.tmpl, &mut self.vals, &mut self.widths, &mut self.strs);
        self.line = line;
        if !ok {
            return Err("pattern has no template");
        }
        slot_kinds(&self.tmpl, &mut kinds);
        for &(off, _) in markers.get(..nm).unwrap_or_default() {
            // Each marker must be its own number: a plain "1".
            let slot = prefix_slots(self.line.get(..off).unwrap_or_default());
            let good = kinds.get(slot) == Some(&PH_DEC)
                && self.vals.get(slot) == Some(&1)
                && self.widths.get(slot) == Some(&0);
            if !good {
                return Err("{} and {*} must be separate numbers in the pattern");
            }
        }
        for (slot, (&kind, &v)) in kinds.iter().zip(&self.vals).enumerate() {
            if kind != PH_STR && !is_marker.get(slot).copied().unwrap_or(true) {
                let width = self.widths.get(slot).copied().unwrap_or(0);
                self.checks.push((slot, kind, v, width));
            }
        }
        self.kinds = kinds;
        // The longest fixed piece: text between markers, cut at long hex
        // runs (which match any value).
        let mut best = (0usize, 0usize);
        let mut start = 0usize;
        let ends = markers.get(..nm).unwrap_or_default().iter().map(|m| m.0).chain([self.line.len()]);
        for end in ends {
            let seg = self.line.get(start..end).unwrap_or_default();
            for (a, b) in fixed_pieces(seg) {
                if b - a > best.1 - best.0 {
                    best = (start + a, start + b);
                }
            }
            start = end + 1;
        }
        if best.1 - best.0 >= 3 {
            let piece = self.line.get(best.0..best.1).unwrap_or_default();
            self.needle = Some(memchr::memmem::Finder::new(piece).into_owned());
        }
        self.compiled = true;
        Ok(())
    }

    /// Position of the first place in `hay` that could start a matching
    /// line's longest literal, or `Some(0)` when the pattern has no literal
    /// long enough to search for (every line is a candidate).
    pub fn find_literal(&self, hay: &[u8]) -> Option<usize> {
        match &self.needle {
            Some(n) => n.find(hay),
            None => Some(0),
        }
    }

    /// Whether the pattern measures a number (has a `{}`).
    pub fn measures(&self) -> bool {
        self.measure.is_some()
    }

    /// If `line` matches: `Some` of the measured number (`None` inside when
    /// the pattern has no `{}`).
    pub fn match_line(&self, line: &[u8]) -> Option<Option<u64>> {
        // Walk the template and the line together: literal bytes must be
        // equal, and each placeholder takes one maximal run of `[0-9a-f]`
        // with a digit, as the tokenizer would split it. Compiled templates
        // never have a hex digit next to a placeholder, so this splits the
        // line exactly as `tokenize` does, without building its template.
        let mut i = 0usize;
        let mut slot = 0usize;
        let mut checks = self.checks.iter().peekable();
        let mut measured = None;
        for &tb in &self.tmpl {
            if !is_placeholder(tb) {
                if line.get(i) != Some(&tb) {
                    return None;
                }
                i += 1;
                continue;
            }
            let start = i;
            let (mut digits, mut letters) = (false, false);
            while let Some(&c) = line.get(i) {
                match class(c) {
                    DIGIT => digits = true,
                    HEX_LETTER => letters = true,
                    _ => break,
                }
                i += 1;
            }
            if !digits {
                return None;
            }
            let run = line.get(start..i).unwrap_or_default();
            let (kind, v) = if !letters && run.len() <= 19 {
                (PH_DEC, run.iter().fold(0u64, |v, &c| v * 10 + u64::from(c - b'0')))
            } else if run.len() <= 16 {
                let v = run.iter().fold(0u64, |v, &c| {
                    let d = if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
                    (v << 4) | u64::from(d)
                });
                (PH_HEX, v)
            } else {
                (PH_STR, 0)
            };
            if let Some(&&(s, k, want, w)) = checks.peek()
                && s == slot
            {
                let width = if run.len() > 1 && run.first() == Some(&b'0') { run.len() as u8 } else { 0 };
                if k != kind || want != v || w != width {
                    return None;
                }
                checks.next();
            }
            if self.measure == Some(slot) {
                if kind != PH_DEC {
                    return None;
                }
                measured = Some(v);
            }
            slot += 1;
        }
        (i == line.len()).then_some(measured)
    }
}

/// Ranges of `seg` that appear verbatim in every matching line: `seg` cut
/// around runs that tokenize as long hex strings (any value matches those).
fn fixed_pieces(seg: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut i = 0usize;
    let mut piece = 0usize;
    let mut done = false;
    core::iter::from_fn(move || {
        while !done {
            if i >= seg.len() {
                done = true;
                return Some((piece, seg.len()));
            }
            let start = i;
            let (mut digits, mut letters) = (false, false);
            while let Some(&c) = seg.get(i) {
                match class(c) {
                    DIGIT => digits = true,
                    HEX_LETTER => letters = true,
                    _ => break,
                }
                i += 1;
            }
            if i == start {
                i += 1;
                continue;
            }
            let len = i - start;
            let long = digits && ((letters && len > 16) || len > 19);
            if long {
                let out = (piece, start);
                piece = i;
                return Some(out);
            }
        }
        None
    })
}

/// Number of variables in `text` (a prefix of a line).
fn prefix_slots(text: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < text.len() {
        let start = i;
        let mut digits = false;
        while let Some(&c) = text.get(i) {
            match class(c) {
                DIGIT => digits = true,
                HEX_LETTER => {}
                _ => break,
            }
            i += 1;
        }
        if i == start {
            i += 1;
        } else if digits {
            n += 1;
        }
    }
    n
}

/// Splits `line` into its template and variables (see [`Pattern`]); string
/// variables get their length. `false` if the line has no template.
fn template_of(
    line: &[u8],
    tmpl: &mut Vec<u8>,
    vals: &mut Vec<u64>,
    widths: &mut Vec<u8>,
    strs: &mut Vec<u8>,
) -> bool {
    vals.clear();
    widths.clear();
    strs.clear();
    tokenize(line, tmpl, vals, widths, strs)
}

/// A fast hash of template bytes, 8 bytes at a time.
#[inline]
fn hash(bytes: &[u8]) -> u64 {
    const K: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut h = bytes.len() as u64;
    let (chunks, rest) = bytes.as_chunks::<8>();
    for c in chunks {
        h = (h ^ u64::from_le_bytes(*c)).wrapping_mul(K).rotate_left(29);
    }
    let mut a = [0u8; 8];
    for (d, s) in a.iter_mut().zip(rest) {
        *d = *s;
    }
    h = (h ^ u64::from_le_bytes(a)).wrapping_mul(K);
    h ^ (h >> 32)
}

#[inline]
fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

/// The kinds of a template's slots, in order. Fails on a malformed template.
fn for_each_slot(tmpl: &[u8], mut f: impl FnMut(u8) -> Result<()>) -> Result<()> {
    let mut rest = tmpl;
    while let Some(i) = rest.iter().position(|&b| is_placeholder(b)) {
        let (_, tail) = rest.split_at(i);
        let Some((&kind, tail)) = tail.split_first() else { break };
        rest = tail;
        f(kind)?;
    }
    Ok(())
}

/// Encodes body columns as templates. Reuse one: buffers keep their capacity,
/// so encoding block after block does not allocate after warm-up.
#[derive(Debug, Default)]
pub struct TemplateEncoder {
    /// Template bytes, all templates concatenated.
    tbytes: Vec<u8>,
    /// Start offset of each template in `tbytes`, plus the end.
    toff: Vec<usize>,
    /// Open-addressing table of template index + 1 (`EMPTY` when free).
    table: Vec<u32>,
    hashes: Vec<u64>,
    cur: Vec<u8>,
    ids: Vec<u64>,
    row_start: Vec<usize>,
    row_vals: Vec<u64>,
    row_widths: Vec<u8>,
    strs: Vec<u8>,
    raw_lens: Vec<u64>,
    raw: Vec<u8>,
    counts: Vec<usize>,
    order: Vec<u32>,
    col: Vec<u64>,
    alt: Vec<u64>,
    kinds: Vec<u8>,
    payload: Vec<u8>,
}

impl TemplateEncoder {
    /// Creates an empty encoder.
    pub fn new() -> Self {
        Self::default()
    }

    fn templates(&self) -> usize {
        self.toff.len().saturating_sub(1)
    }

    fn template(&self, t: usize) -> &[u8] {
        match (self.toff.get(t), self.toff.get(t + 1)) {
            (Some(&a), Some(&b)) => self.tbytes.get(a..b).unwrap_or(&[]),
            _ => &[],
        }
    }

    fn reset(&mut self) {
        self.tbytes.clear();
        self.toff.clear();
        self.toff.push(0);
        self.hashes.clear();
        self.table.clear();
        self.table.resize(64, EMPTY);
        self.ids.clear();
        self.row_start.clear();
        self.row_vals.clear();
        self.row_widths.clear();
        self.strs.clear();
        self.raw_lens.clear();
        self.raw.clear();
    }

    fn grow(&mut self) {
        let size = self.table.len() * 2;
        self.table.clear();
        self.table.resize(size, EMPTY);
        let mask = size - 1;
        for (t, &h) in self.hashes.iter().enumerate() {
            let mut i = h as usize & mask;
            while let Some(slot) = self.table.get_mut(i) {
                if *slot == EMPTY {
                    *slot = t as u32;
                    break;
                }
                i = (i + 1) & mask;
            }
        }
    }

    /// Id of the template in `self.cur`, adding it if new.
    fn intern(&mut self) -> u64 {
        if (self.templates() + 1) * 2 > self.table.len() {
            self.grow();
        }
        let h = hash(&self.cur);
        let mask = self.table.len() - 1;
        let mut i = h as usize & mask;
        loop {
            let Some(&slot) = self.table.get(i) else { return RAW };
            if slot == EMPTY {
                break;
            }
            let t = slot as usize;
            if self.hashes.get(t) == Some(&h) && self.template(t) == self.cur.as_slice() {
                return t as u64;
            }
            i = (i + 1) & mask;
        }
        let t = self.templates();
        self.tbytes.extend_from_slice(&self.cur);
        self.toff.push(self.tbytes.len());
        self.hashes.push(h);
        if let Some(slot) = self.table.get_mut(i) {
            *slot = t as u32;
        }
        t as u64
    }

    /// Appends the templated body column for rows given as `lens` and the
    /// concatenated `body`. Returns `false` (and appends nothing) when the
    /// lines share too few templates for this to pay off; store them as a
    /// plain byte column then.
    pub fn encode(
        &mut self,
        lens: &[u64],
        body: &[u8],
        codec: Codec,
        codecs: &mut Codecs,
        out: &mut Vec<u8>,
    ) -> Result<bool> {
        if body.len() > MAX_RAW_BYTES {
            return Err(Error::TooLarge("byte column"));
        }
        self.reset();
        let rows = lens.len();
        let limit = rows / 2 + 16;
        let mut rest = body;
        for &len in lens {
            let (line, tail) = rest.split_at_checked(len as usize).ok_or(Error::Corrupt("body lengths"))?;
            rest = tail;
            let start = self.row_vals.len();
            self.row_start.push(start);
            let id =
                if tokenize(line, &mut self.cur, &mut self.row_vals, &mut self.row_widths, &mut self.strs) {
                    self.intern()
                } else {
                    RAW
                };
            if id == RAW {
                self.row_vals.truncate(start);
                self.row_widths.truncate(start);
                self.raw_lens.push(len);
                self.raw.extend_from_slice(line);
            }
            self.ids.push(id);
            if self.templates() > limit || self.raw_lens.len() > limit {
                return Ok(false);
            }
        }
        self.build_payload()?;

        out.push(codec_tag(codec));
        varint::put_u64(out, self.payload.len() as u64);
        let comp = codecs.compress(codec, &self.payload)?;
        varint::put_u64(out, comp.len() as u64);
        out.extend_from_slice(comp);
        Ok(true)
    }

    fn build_payload(&mut self) -> Result<()> {
        let nt = self.templates();
        let p = &mut self.payload;
        p.clear();
        varint::put_u64(p, nt as u64);
        self.col.clear();
        self.col.extend(self.toff.windows(2).map(|w| match w {
            [a, b] => (b - a) as u64,
            _ => 0,
        }));
        intcol::encode(&self.col, p);
        p.extend_from_slice(&self.tbytes);

        // Template ids, raw rows, and a stable order of rows by template.
        self.counts.clear();
        self.counts.resize(nt + 1, 0);
        for id in self.ids.iter_mut() {
            if *id == RAW {
                *id = nt as u64;
            }
            if let Some(c) = self.counts.get_mut(*id as usize) {
                *c += 1;
            }
        }
        intcol::encode(&self.ids, p);
        intcol::encode(&self.raw_lens, p);
        p.extend_from_slice(&self.raw);

        // counts -> start of each template's run in `order`.
        let mut acc = 0usize;
        for c in self.counts.iter_mut() {
            let n = *c;
            *c = acc;
            acc += n;
        }
        self.order.clear();
        self.order.resize(self.ids.len(), 0);
        for (r, &id) in self.ids.iter().enumerate() {
            if let Some(c) = self.counts.get_mut(id as usize) {
                if let Some(o) = self.order.get_mut(*c) {
                    *o = r as u32;
                }
                *c += 1;
            }
        }
        // counts[t] is now the end of template t's run.

        for t in 0..nt {
            let start = if t == 0 { 0 } else { self.counts.get(t - 1).copied().unwrap_or(0) };
            let end = self.counts.get(t).copied().unwrap_or(start);
            let rows = self.order.get(start..end).unwrap_or(&[]);
            self.kinds.clear();
            let (a, b) = (self.toff.get(t).copied().unwrap_or(0), self.toff.get(t + 1).copied().unwrap_or(0));
            let tmpl = self.tbytes.get(a..b).unwrap_or(&[]);
            for_each_slot(tmpl, |k| {
                self.kinds.push(k);
                Ok(())
            })?;
            for (j, &kind) in self.kinds.iter().enumerate() {
                self.col.clear();
                for &r in rows {
                    let at = self.row_start.get(r as usize).copied().unwrap_or(0) + j;
                    self.col.push(self.row_vals.get(at).copied().unwrap_or(0));
                }
                if kind == PH_STR {
                    self.alt.clear();
                    self.alt.extend(self.col.iter().map(|v| v & 0xffff_ffff));
                    intcol::encode(&self.alt, p);
                    for &v in &self.col {
                        let (off, len) = ((v >> 32) as usize, (v & 0xffff_ffff) as usize);
                        p.extend_from_slice(self.strs.get(off..off + len).unwrap_or(&[]));
                    }
                } else {
                    // Per-column choice: plain or deltas, whichever is smaller.
                    self.alt.clear();
                    let mut prev = 0u64;
                    for &v in &self.col {
                        self.alt.push(zigzag(v.wrapping_sub(prev) as i64));
                        prev = v;
                    }
                    if intcol::encoded_len(&self.alt) < intcol::encoded_len(&self.col) {
                        p.push(ENC_DELTA);
                        intcol::encode(&self.alt, p);
                    } else {
                        p.push(ENC_PLAIN);
                        intcol::encode(&self.col, p);
                    }
                    self.alt.clear();
                    for &r in rows {
                        let at = self.row_start.get(r as usize).copied().unwrap_or(0) + j;
                        self.alt.push(u64::from(self.row_widths.get(at).copied().unwrap_or(0)));
                    }
                    intcol::encode(&self.alt, p);
                }
            }
        }
        if p.len() > MAX_RAW_BYTES {
            return Err(Error::TooLarge("byte column"));
        }
        Ok(())
    }
}

fn codec_tag(codec: Codec) -> u8 {
    match codec {
        Codec::None => 0,
        Codec::Lz4 => 1,
        Codec::Zstd(_) => 2,
    }
}

/// Decodes templated body columns. Reuse one per reader.
#[derive(Debug, Default)]
pub struct TemplateDecoder {
    payload: Vec<u8>,
    tlens: Vec<u64>,
    ids: Vec<u64>,
    raw_lens: Vec<u64>,
    counts: Vec<usize>,
    /// Per template: index of its first slot in `slot_base`.
    slot0: Vec<usize>,
    /// Per slot: index of its first value in `vals`.
    slot_base: Vec<usize>,
    vals: Vec<u64>,
    /// Per slot: index of its first width in `widths`, or `NO_WIDTHS`.
    slot_wbase: Vec<usize>,
    widths: Vec<u8>,
    tmp: Vec<u64>,
    seen: Vec<usize>,
    pick: Vec<bool>,
    kinds: Vec<u8>,
    ops: Vec<Op>,
    /// Short literals, each padded to 16 bytes (see `pad_literal`).
    lits: Vec<u8>,
    /// Per template: its range in `ops`.
    tops: Vec<(usize, usize)>,
    /// `slot0` and `slot_base` hold template text ranges
    /// ([`TemplateDecoder::text_prepare`]).
    text_ready: bool,
}

impl TemplateDecoder {
    /// Creates an empty decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Decompresses the payload and decodes every column except the rebuilt
    /// lines. Returns the template count, where template text starts in the
    /// payload, and where raw rows start.
    fn parse(&mut self, col: &[u8], rows: usize, codecs: &mut Codecs) -> Result<(usize, usize, usize)> {
        let (nt, tstart, rest) = self.parse_head(col, rows, codecs)?;
        let p = self.payload.as_slice();
        let pos = |c: &Cursor<'_>| p.len() - c.remaining().len();
        let mut c = Cursor::new(p);
        c.bytes(rest)?;
        self.counts.clear();
        self.counts.resize(nt + 1, 0);
        for &id in &self.ids {
            let n = self.counts.get_mut(id as usize).ok_or(Error::Corrupt("template id"))?;
            *n += 1;
        }
        intcol::decode(&mut c, self.counts.get(nt).copied().unwrap_or(0), &mut self.raw_lens)?;
        let raw_total = sum(&self.raw_lens)?;
        let raw_start = pos(&c);
        c.bytes(raw_total)?;

        self.text_ready = false;
        self.slot0.clear();
        self.slot_base.clear();
        self.vals.clear();
        self.widths.clear();
        self.slot_wbase.clear();
        let mut at = tstart;
        for (t, &len) in self.tlens.iter().enumerate() {
            let tmpl = p.get(at..at + len as usize).ok_or(Error::Corrupt("template bytes"))?;
            at += len as usize;
            self.slot0.push(self.slot_base.len());
            let n = self.counts.get(t).copied().unwrap_or(0);
            let (vals, widths, tmp, slot_base, slot_wbase) =
                (&mut self.vals, &mut self.widths, &mut self.tmp, &mut self.slot_base, &mut self.slot_wbase);
            for_each_slot(tmpl, |kind| {
                slot_base.push(vals.len());
                slot_wbase.push(NO_WIDTHS);
                if kind == PH_STR {
                    intcol::decode(&mut c, n, tmp)?;
                    let total = sum(tmp)?;
                    let mut off = pos(&c) as u64;
                    c.bytes(total)?;
                    for &l in tmp.iter() {
                        vals.push((off << 32) | l);
                        off += l;
                    }
                } else {
                    let enc = c.u8()?;
                    intcol::decode(&mut c, n, tmp)?;
                    match enc {
                        ENC_PLAIN => vals.extend_from_slice(tmp),
                        ENC_DELTA => {
                            let mut prev = 0u64;
                            for &d in tmp.iter() {
                                prev = prev.wrapping_add(unzigzag(d) as u64);
                                vals.push(prev);
                            }
                        }
                        _ => return Err(Error::Corrupt("slot encoding")),
                    }
                    intcol::decode(&mut c, n, tmp)?;
                    if tmp.iter().any(|&w| w > MAX_WIDTH) {
                        return Err(Error::Corrupt("value width"));
                    }
                    // Most slots have no leading zeros at all; keep no widths for them.
                    if tmp.iter().any(|&w| w != 0) {
                        if let Some(last) = slot_wbase.last_mut() {
                            *last = widths.len();
                        }
                        widths.extend(tmp.iter().map(|&w| w as u8));
                    }
                }
                Ok(())
            })?;
        }
        if !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in template payload"));
        }

        Ok((nt, tstart, raw_start))
    }

    /// Decompresses the payload and decodes the template texts and each
    /// row's template id. Returns the template count, where the template
    /// texts start in the payload, and where the rest starts.
    fn parse_head(&mut self, col: &[u8], rows: usize, codecs: &mut Codecs) -> Result<(usize, usize, usize)> {
        let mut c = Cursor::new(col);
        let tag = c.u8()?;
        let raw = c.varint_len(MAX_RAW_BYTES)?;
        let comp_len = c.varint_len(c.remaining().len())?;
        let comp = c.bytes(comp_len)?;
        if !c.is_empty() {
            return Err(Error::Corrupt("trailing bytes in template column"));
        }
        codecs.decompress(tag, comp, raw, &mut self.payload)?;

        let p = self.payload.as_slice();
        let pos = |c: &Cursor<'_>| p.len() - c.remaining().len();
        let mut c = Cursor::new(p);
        let nt = c.varint_len(rows)?;
        intcol::decode(&mut c, nt, &mut self.tlens)?;
        let ttotal = sum(&self.tlens)?;
        let tstart = pos(&c);
        c.bytes(ttotal)?;
        intcol::decode(&mut c, rows, &mut self.ids)?;
        if self.ids.iter().any(|&id| id > nt as u64) {
            return Err(Error::Corrupt("template id"));
        }
        Ok((nt, tstart, pos(&c)))
    }

    /// Text search, template first: decodes only the template texts and
    /// ids of a templated column. For each needle afterwards,
    /// [`TemplateDecoder::text_rows`] tells most rows apart without
    /// rebuilding lines.
    pub fn text_prepare(&mut self, col: &[u8], rows: usize, codecs: &mut Codecs) -> Result<()> {
        let (nt, tstart, _) = self.parse_head(col, rows, codecs)?;
        // Per template: its text's range in the payload, kept in `slot0`
        // and `slot_base` (rebuilt by the next full parse).
        self.slot0.clear();
        self.slot_base.clear();
        let mut at = tstart;
        for &len in self.tlens.iter().take(nt) {
            self.slot0.push(at);
            at += len as usize;
            self.slot_base.push(at);
        }
        self.text_ready = true;
        Ok(())
    }

    /// After [`TemplateDecoder::text_prepare`]: among the rows set in
    /// `cand`, sets in `hits` those whose line surely contains `needle`
    /// and in `unsure` those that must be rebuilt to tell (both sized like
    /// `cand`); the others surely do not contain it.
    ///
    /// Variables are maximal runs of `[0-9a-f]` with a digit, so a needle
    /// with no digit that neither starts nor ends with `[0-9a-f]` can only
    /// lie inside the literal text of a template: every line of a template
    /// whose text contains it matches, and no line of the other templates
    /// does. Other needles, and rows stored raw, are unsure.
    pub fn text_rows(
        &mut self,
        needle: &[u8],
        cand: &[u64],
        hits: &mut Vec<u64>,
        unsure: &mut Vec<u64>,
    ) -> Result<()> {
        if !self.text_ready {
            return Err(Error::Corrupt("templates not prepared"));
        }
        let hexy = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
        let literal_only = !needle.is_empty()
            && !needle.iter().any(|b| b.is_ascii_digit() || is_placeholder(*b))
            && !needle.first().is_some_and(hexy)
            && !needle.last().is_some_and(hexy);
        let nt = self.tlens.len();
        // Per template (and the raw id `nt`): 0 no, 1 yes, 2 unsure.
        self.kinds.clear();
        if literal_only {
            let finder = memchr::memmem::Finder::new(needle);
            let p = self.payload.as_slice();
            for t in 0..nt {
                let (a, b) =
                    (self.slot0.get(t).copied().unwrap_or(0), self.slot_base.get(t).copied().unwrap_or(0));
                let text = p.get(a..b).ok_or(Error::Corrupt("template bytes"))?;
                self.kinds.push(u8::from(finder.find(text).is_some()));
            }
        } else {
            self.kinds.resize(nt, 2);
        }
        self.kinds.push(2);
        hits.clear();
        hits.resize(cand.len(), 0);
        unsure.clear();
        unsure.resize(cand.len(), 0);
        for (w, &word) in cand.iter().enumerate() {
            let (mut h, mut u) = (0u64, 0u64);
            let mut bits = word;
            while bits != 0 {
                let j = bits.trailing_zeros();
                bits &= bits - 1;
                // Bits past the last row are not rows.
                let Some(&id) = self.ids.get(w * 64 + j as usize) else { break };
                match self.kinds.get(id as usize) {
                    Some(1) => h |= 1 << j,
                    Some(2) => u |= 1 << j,
                    _ => {}
                }
            }
            if let (Some(x), Some(y)) = (hits.get_mut(w), unsure.get_mut(w)) {
                (*x, *y) = (h, u);
            }
        }
        Ok(())
    }

    /// Calls `f(row, measured)` for each row matching `pat` (see
    /// [`Pattern::match_line`]), reading variable columns without rebuilding
    /// lines. Raw rows never match.
    pub fn matches(
        &mut self,
        col: &[u8],
        rows: usize,
        codecs: &mut Codecs,
        pat: &Pattern,
        mut f: impl FnMut(usize, Option<u64>),
    ) -> Result<()> {
        let (nt, tstart, _) = self.parse(col, rows, codecs)?;
        let p = self.payload.as_slice();
        // Per template: whether its shape and kinds fit the pattern.
        self.seen.clear();
        self.seen.resize(nt, 0);
        self.pick.clear();
        self.pick.resize(nt, false);
        let mut any = false;
        let mut at = tstart;
        for (t, &len) in self.tlens.iter().enumerate() {
            let len = len as usize;
            let tmpl = p.get(at..at + len).ok_or(Error::Corrupt("template bytes"))?;
            at += len;
            if !same_shape(tmpl, &pat.tmpl) {
                continue;
            }
            slot_kinds(tmpl, &mut self.kinds);
            let kinds = &self.kinds;
            let fits = pat.checks.iter().all(|&(slot, kind, _, _)| kinds.get(slot) == Some(&kind))
                && pat.measure.is_none_or(|slot| kinds.get(slot) == Some(&PH_DEC));
            if let (true, Some(x)) = (fits, self.pick.get_mut(t)) {
                *x = true;
                any = true;
            }
        }
        if !any {
            return Ok(());
        }
        for (i, &id) in self.ids.iter().enumerate() {
            let id = id as usize;
            if !self.pick.get(id).copied().unwrap_or(false) {
                continue;
            }
            let Some(k) = self.seen.get_mut(id) else { return Err(Error::Corrupt("template id")) };
            let row = *k;
            *k += 1;
            let first = self.slot0.get(id).copied().ok_or(Error::Corrupt("slot"))?;
            let value = |slot: usize| -> Result<u64> {
                let base = self.slot_base.get(first + slot).copied().ok_or(Error::Corrupt("slot"))?;
                self.vals.get(base + row).copied().ok_or(Error::Corrupt("slot value"))
            };
            let width = |slot: usize| -> Result<u8> {
                match self.slot_wbase.get(first + slot).copied().ok_or(Error::Corrupt("slot"))? {
                    NO_WIDTHS => Ok(0),
                    wb => self.widths.get(wb + row).copied().ok_or(Error::Corrupt("slot width")),
                }
            };
            let mut ok = true;
            for &(slot, _, v, w) in &pat.checks {
                if value(slot)? != v || width(slot)? != w {
                    ok = false;
                    break;
                }
            }
            if !ok {
                continue;
            }
            let m = match pat.measure {
                Some(slot) => Some(value(slot)?),
                None => None,
            };
            f(i, m);
        }
        Ok(())
    }

    /// Decodes a column of `rows` rows into `offs` (start offset of each row,
    /// plus the end) and `body`. Only rows for which `keep(row)` is true are
    /// rebuilt; the others read as empty. Rebuilding is most of the cost, so
    /// a filtered scan pays only for the rows it returns.
    pub fn decode(
        &mut self,
        col: &[u8],
        rows: usize,
        codecs: &mut Codecs,
        offs: &mut Vec<u64>,
        body: &mut Vec<u8>,
        keep: impl Fn(usize) -> bool,
    ) -> Result<()> {
        offs.clear();
        body.clear();
        let (nt, tstart, raw_start) = self.parse(col, rows, codecs)?;
        let p = self.payload.as_slice();

        // Compile each template once into literal pieces and slots, so
        // rebuilding a row is a few copies, never a byte-by-byte scan.
        self.ops.clear();
        self.tops.clear();
        self.lits.clear();
        let mut at = tstart;
        for (t, &len) in self.tlens.iter().enumerate() {
            let len = len as usize;
            let tmpl = p.get(at..at + len).ok_or(Error::Corrupt("template bytes"))?;
            let first = self.ops.len();
            let mut slot = self.slot0.get(t).copied().unwrap_or(0);
            let mut lit = at;
            for (i, &b) in tmpl.iter().enumerate() {
                if is_placeholder(b) {
                    let pad = pad_literal(&mut self.lits, p, lit, at + i - lit);
                    self.ops.push(Op {
                        lit: lit as u32,
                        len: (at + i - lit) as u32,
                        pad,
                        slot: slot as u32,
                        kind: b,
                    });
                    slot += 1;
                    lit = at + i + 1;
                }
            }
            let pad = pad_literal(&mut self.lits, p, lit, at + len - lit);
            self.ops.push(Op { lit: lit as u32, len: (at + len - lit) as u32, pad, slot: 0, kind: 0 });
            self.tops.push((first, self.ops.len()));
            at += len;
        }

        // Rebuild every row. `body` is kept longer than the text written so
        // far (`pos`), so every piece is a fixed-size copy into it with no
        // length bookkeeping; it is cut to `pos` at the end.
        self.seen.clear();
        self.seen.resize(nt, 0);
        offs.reserve(self.ids.len() + 1);
        let mut w = Writer { buf: body, pos: 0 };
        let mut raw_at = raw_start;
        let mut raw_i = 0usize;
        for (i, &id) in self.ids.iter().enumerate() {
            offs.push(w.pos as u64);
            let id = id as usize;
            let wanted = keep(i);
            if id == nt {
                let len = self.raw_lens.get(raw_i).copied().unwrap_or(0) as usize;
                raw_i += 1;
                if wanted {
                    w.put(p.get(raw_at..raw_at + len).ok_or(Error::Corrupt("raw row"))?);
                }
                raw_at += len;
                continue;
            }
            let Some(k) = self.seen.get_mut(id) else { return Err(Error::Corrupt("template id")) };
            let row = *k;
            *k += 1;
            if !wanted {
                continue;
            }
            let (a, b) = self.tops.get(id).copied().unwrap_or((0, 0));
            for op in self.ops.get(a..b).unwrap_or(&[]) {
                let len = op.len as usize;
                if op.pad == NO_PAD {
                    let lit = op.lit as usize;
                    w.put(p.get(lit..lit + len).ok_or(Error::Corrupt("template bytes"))?);
                } else {
                    let pad = op.pad as usize;
                    let chunk: &[u8; 16] = self
                        .lits
                        .get(pad..pad + 16)
                        .and_then(|c| c.try_into().ok())
                        .ok_or(Error::Corrupt("literal"))?;
                    w.put_fixed(chunk, len);
                }
                if op.kind == 0 {
                    break;
                }
                let at = self.slot_base.get(op.slot as usize).copied().ok_or(Error::Corrupt("slot"))? + row;
                let v = self.vals.get(at).copied().ok_or(Error::Corrupt("slot value"))?;
                if op.kind == PH_STR {
                    let (off, len) = ((v >> 32) as usize, (v & 0xffff_ffff) as usize);
                    w.put(p.get(off..off + len).ok_or(Error::Corrupt("string slot"))?);
                    continue;
                }
                let width = match self.slot_wbase.get(op.slot as usize) {
                    Some(&wb) if wb != NO_WIDTHS => {
                        usize::from(self.widths.get(wb + row).copied().unwrap_or(0))
                    }
                    _ => 0,
                };
                w.put_number(v, op.kind == PH_HEX, width);
            }
            if w.pos > MAX_RAW_BYTES {
                return Err(Error::TooLarge("byte column"));
            }
        }
        offs.push(w.pos as u64);
        let end = w.pos;
        body.truncate(end);
        Ok(())
    }
}

/// Writes into a buffer kept longer than the written text, so short pieces
/// are fixed-size copies (single wide moves) instead of calls to `memcpy`.
struct Writer<'a> {
    buf: &'a mut Vec<u8>,
    pos: usize,
}

impl Writer<'_> {
    /// Spare room kept past `pos`, enough for any fixed-size copy.
    const SLACK: usize = 64;

    #[inline(always)]
    fn room(&mut self, n: usize) {
        let need = self.pos + n + Self::SLACK;
        if need > self.buf.len() {
            let len = need.max(self.buf.len() * 2).max(4096);
            self.buf.resize(len, 0);
        }
    }

    #[inline(always)]
    fn put(&mut self, bytes: &[u8]) {
        self.room(bytes.len());
        if let Some(dst) = self.buf.get_mut(self.pos..self.pos + bytes.len()) {
            dst.copy_from_slice(bytes);
        }
        self.pos += bytes.len();
    }

    /// Writes the first `len` bytes of `chunk` (`len <= 16`).
    #[inline(always)]
    fn put_fixed(&mut self, chunk: &[u8; 16], len: usize) {
        self.room(16);
        if let Some(dst) = self.buf.get_mut(self.pos..self.pos + 16) {
            dst.copy_from_slice(chunk);
        }
        self.pos += len.min(16);
    }

    /// Writes `v` in decimal (or lowercase hex), zero-padded to `width`.
    #[inline(always)]
    fn put_number(&mut self, mut v: u64, hex: bool, width: usize) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        // Digits are written right-aligned ending at index 24 of a 48-byte
        // buffer; a fixed 24-byte window starting where the text starts is
        // then copied (leading '0's give the padding), so the copy is one
        // fixed-size move.
        let mut buf = [b'0'; 48];
        let mut i = 24;
        if hex {
            while v > 0 && i > 0 {
                i -= 1;
                if let Some(slot) = buf.get_mut(i) {
                    *slot = HEX.get((v & 15) as usize).copied().unwrap_or(b'0');
                }
                v >>= 4;
            }
        } else {
            while v >= 100 && i >= 2 {
                let d = (v % 100) as usize * 2;
                v /= 100;
                i -= 2;
                if let (Some(dst), Some(src)) = (buf.get_mut(i..i + 2), PAIRS.get(d..d + 2)) {
                    dst.copy_from_slice(src);
                }
            }
            if v >= 10 && i >= 2 {
                let d = v as usize * 2;
                i -= 2;
                if let (Some(dst), Some(src)) = (buf.get_mut(i..i + 2), PAIRS.get(d..d + 2)) {
                    dst.copy_from_slice(src);
                }
            } else if v > 0 && i >= 1 {
                i -= 1;
                if let Some(slot) = buf.get_mut(i) {
                    *slot = b'0' + v as u8;
                }
            }
        }
        let n = (24 - i).max(1).max(width).min(24);
        self.room(24);
        let src: Option<&[u8; 24]> = buf.get(24 - n..48 - n).and_then(|c| c.try_into().ok());
        if let (Some(dst), Some(src)) = (self.buf.get_mut(self.pos..self.pos + 24), src) {
            dst.copy_from_slice(src);
        }
        self.pos += n;
    }
}

const NO_PAD: u32 = u32::MAX;

/// Copies a literal of at most 16 bytes into `lits`, padded to 16, and
/// returns its offset; longer literals return `NO_PAD`.
fn pad_literal(lits: &mut Vec<u8>, p: &[u8], at: usize, len: usize) -> u32 {
    match p.get(at..at + len) {
        Some(lit) if len <= 16 && lits.len() < u32::MAX as usize - 16 => {
            let off = lits.len();
            lits.extend_from_slice(lit);
            lits.resize(off + 16, 0);
            off as u32
        }
        _ => NO_PAD,
    }
}

/// One step of rebuilding a row: copy `len` literal bytes from `lit`, then
/// write slot `slot` (a placeholder kind), or stop when `kind` is 0.
#[derive(Debug, Clone, Copy, Default)]
struct Op {
    lit: u32,
    len: u32,
    /// Offset of the padded copy in `lits`, or `NO_PAD`.
    pad: u32,
    slot: u32,
    kind: u8,
}

fn sum(v: &[u64]) -> Result<usize> {
    let s = v.iter().try_fold(0u64, |a, &l| a.checked_add(l)).ok_or(Error::Corrupt("length overflow"))?;
    usize::try_from(s).ok().filter(|&s| s <= MAX_RAW_BYTES).ok_or(Error::Corrupt("length out of range"))
}

const PAIRS: &[u8; 200] = b"0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn round_trip(lines: &[Vec<u8>], codec: Codec) -> Option<usize> {
        let lens: Vec<u64> = lines.iter().map(|l| l.len() as u64).collect();
        let body: Vec<u8> = lines.concat();
        let mut enc = TemplateEncoder::new();
        let mut codecs = Codecs::new();
        let mut out = Vec::new();
        if !enc.encode(&lens, &body, codec, &mut codecs, &mut out).unwrap() {
            assert!(out.is_empty());
            return None;
        }
        let (mut offs, mut got) = (Vec::new(), Vec::new());
        TemplateDecoder::new().decode(&out, lines.len(), &mut codecs, &mut offs, &mut got, |_| true).unwrap();
        // Rebuilding only some rows gives the same bytes for those rows.
        let (mut o2, mut g2) = (Vec::new(), Vec::new());
        TemplateDecoder::new()
            .decode(&out, lines.len(), &mut codecs, &mut o2, &mut g2, |i| i % 3 == 1)
            .unwrap();
        for (i, l) in lines.iter().enumerate() {
            let r = &g2[o2[i] as usize..o2[i + 1] as usize];
            assert_eq!(r, if i % 3 == 1 { l.as_slice() } else { &[][..] });
        }
        assert_eq!(got, body);
        assert_eq!(offs.len(), lines.len() + 1);
        for (i, l) in lines.iter().enumerate() {
            assert_eq!(&got[offs[i] as usize..offs[i + 1] as usize], l.as_slice());
        }
        Some(out.len())
    }

    /// Template-first text search never misses a line and never claims
    /// one that lacks the needle.
    fn check_text(lines: &[Vec<u8>], needles: &[Vec<u8>]) {
        let lens: Vec<u64> = lines.iter().map(|l| l.len() as u64).collect();
        let body: Vec<u8> = lines.concat();
        let mut codecs = Codecs::new();
        let mut out = Vec::new();
        if !TemplateEncoder::new().encode(&lens, &body, Codec::Lz4, &mut codecs, &mut out).unwrap() {
            return;
        }
        let mut d = TemplateDecoder::new();
        let n = lines.len();
        // Every other row is a candidate.
        let mut cand = vec![0u64; n.div_ceil(64)];
        for i in (0..n).step_by(2) {
            cand[i / 64] |= 1 << (i % 64);
        }
        d.text_prepare(&out, n, &mut codecs).unwrap();
        let (mut hits, mut unsure) = (Vec::new(), Vec::new());
        for needle in needles {
            d.text_rows(needle, &cand, &mut hits, &mut unsure).unwrap();
            for (i, l) in lines.iter().enumerate() {
                let (h, u) = (hits[i / 64] >> (i % 64) & 1 == 1, unsure[i / 64] >> (i % 64) & 1 == 1);
                let has = needle.is_empty() || l.windows(needle.len()).any(|w| w == needle.as_slice());
                if i % 2 == 1 {
                    assert!(!h && !u, "row {i} is not a candidate");
                } else if has {
                    assert!(
                        h || u,
                        "{:?} in {:?} missed",
                        String::from_utf8_lossy(needle),
                        String::from_utf8_lossy(l)
                    );
                } else {
                    assert!(
                        !h,
                        "{:?} not in {:?}",
                        String::from_utf8_lossy(needle),
                        String::from_utf8_lossy(l)
                    );
                }
                assert!(!(h && u));
            }
        }
    }

    #[test]
    fn text_search_from_templates() {
        let mut lines: Vec<Vec<u8>> = Vec::new();
        for i in 0..300u64 {
            lines.push(
                format!(
                    "ERROR timeout after 30000ms calling payments-svc request_id={:016x} attempt={}",
                    i * 7919,
                    i % 3
                )
                .into_bytes(),
            );
            lines.push(format!("GET /api/v1/users 200 {}ms deadbeef cafe{}", i, i % 5).into_bytes());
            lines.push(format!("user e{}e logged in x{}timeoutz", i, i).into_bytes());
            lines.push(b"plain words only, connection refused".to_vec());
        }
        let needles: Vec<Vec<u8>> = [
            "timeout",
            "GET",
            "connection refused",
            "ms deadbeef",
            "e1e",
            "cafe",
            "ERROR",
            "e",
            "x1",
            "logged in",
            "s, c",
            "zz",
            "",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        check_text(&lines, &needles);
        // The common case is decided from templates alone.
        let lens: Vec<u64> = lines.iter().map(|l| l.len() as u64).collect();
        let body: Vec<u8> = lines.concat();
        let mut codecs = Codecs::new();
        let mut out = Vec::new();
        assert!(TemplateEncoder::new().encode(&lens, &body, Codec::Lz4, &mut codecs, &mut out).unwrap());
        let mut d = TemplateDecoder::new();
        d.text_prepare(&out, lines.len(), &mut codecs).unwrap();
        let cand = vec![u64::MAX; lines.len().div_ceil(64)];
        let (mut hits, mut unsure) = (Vec::new(), Vec::new());
        d.text_rows(b"timeout", &cand, &mut hits, &mut unsure).unwrap();
        assert!(unsure.iter().all(|&w| w == 0));
        assert_eq!(hits.iter().map(|w| w.count_ones()).sum::<u32>(), 600);
    }

    proptest! {
        #[test]
        fn text_search_never_misses(
            lines in proptest::collection::vec(proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'e'), Just(b'1'), Just(b'0'), Just(b' '), Just(b'x'), Just(b'='), Just(b't')], 0..24), 1..80),
            needles in proptest::collection::vec(proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'e'), Just(b'1'), Just(b' '), Just(b'x'), Just(b't')], 0..4), 1..6),
        ) {
            check_text(&lines, &needles);
        }
    }

    #[test]
    fn rebuilds_typical_lines_exactly() {
        let mut lines = Vec::new();
        for i in 0..500u64 {
            lines.push(
                format!(
                    "10.0.{}.{} - - \"GET /api/v1/users HTTP/1.1\" 200 {} {}ms",
                    i % 16,
                    i % 256,
                    i * 7,
                    i % 900
                )
                .into_bytes(),
            );
            lines.push(
                format!("order {:x} created for user {} total={}.{:02}", i * 977_123, i, i % 500, i % 100)
                    .into_bytes(),
            );
            lines.push(
                format!("ERROR request_id={:016x} attempt={} 0x{:08x} 007", i << 40, i % 3, i).into_bytes(),
            );
            lines.push(b"no digits here".to_vec());
            lines.push(format!("long {}", "1234567890abcdef1234".repeat(2)).into_bytes());
            lines.push(vec![b'x', PH_DEC, b'1']);
        }
        let plain = lines.iter().map(Vec::len).sum::<usize>();
        let n = round_trip(&lines, Codec::Zstd(3)).unwrap();
        assert!(n < plain / 4, "{n} vs {plain}");
        round_trip(&lines, Codec::None).unwrap();
        round_trip(&lines, Codec::Lz4).unwrap();
    }

    #[test]
    fn edge_values() {
        let lines: Vec<Vec<u8>> = [
            "0",
            "00",
            "007",
            "18446744073709551615",
            "9999999999999999999",
            "99999999999999999999",
            "ffffffffffffffff",
            "0fffffffffffffff",
            "1ffffffffffffffff",
            "a1",
            "0a",
            "",
            "abc",
            "1",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .cycle()
        .take(200)
        .collect();
        round_trip(&lines, Codec::Zstd(1)).unwrap();
    }

    #[test]
    fn unique_lines_fall_back_to_plain() {
        let lines: Vec<Vec<u8>> =
            (0..1000).map(|i| format!("word{}", "x".repeat(i % 900)).into_bytes()).collect();
        assert_eq!(round_trip(&lines, Codec::Zstd(1)), None);
    }

    proptest! {
        #[test]
        fn any_lines_round_trip(lines in proptest::collection::vec(
            proptest::collection::vec(prop_oneof![
                Just(b'0'), Just(b'1'), Just(b'9'), Just(b'a'), Just(b'f'), Just(b'g'), Just(b' '),
                Just(b'.'), Just(PH_DEC), Just(PH_STR), any::<u8>()
            ], 0..60), 0..300)) {
            let _ = round_trip(&lines, Codec::Zstd(1));
        }

        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400), rows in 0usize..50) {
            let (mut o, mut b) = (Vec::new(), Vec::new());
            let _ = TemplateDecoder::new().decode(&bytes, rows, &mut Codecs::new(), &mut o, &mut b, |_| true);
            let mut payload = vec![0u8];
            payload.extend(varint_bytes(bytes.len() as u64));
            payload.extend(varint_bytes(bytes.len() as u64));
            payload.extend_from_slice(&bytes);
            let _ = TemplateDecoder::new().decode(&payload, rows, &mut Codecs::new(), &mut o, &mut b, |i| i % 2 == 0);
        }
    }

    fn varint_bytes(v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        varint::put_u64(&mut out, v);
        out
    }
}
