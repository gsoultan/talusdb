//! Filters (DESIGN.md 8.3): conditions on fields, severity, source and the
//! text of log lines, combined with `and`, `or` and `not`.
//!
//! A [`Filter`] is built once (that allocates) and can be reused for any
//! number of queries. At query time it is bound to each data file (field
//! names to the file's key ids), used to skip blocks from their index
//! entries without reading them, and evaluated over the rows of the blocks
//! it cannot skip a column at a time, 64 rows per step, into bitmaps.
//! Text conditions run last, only on rows every other condition kept.

use core::fmt;
use core::ops;
use std::sync::Arc;

use bytehunt::Finder;
use talus_env::Env;
use talus_format::fields::{
    self, BlockIndex, DecodedFields, FieldCol, KIND_BOOL, KIND_FLOAT, KIND_INT, KIND_STR, RawIter, Value,
};
use talus_format::fuse::HashSet;
use talus_format::textindex::{self, WordIndexReader};
use talus_format::{Codecs, DecodedBlock};

use crate::datafile::DataFile;
use crate::error::{Error, Result};

/// Deepest nesting of `and`, `or` and `not` a filter may have.
pub const MAX_DEPTH: usize = 256;
const UNBOUND: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    at: u32,
    len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Lit {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(Span),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Node {
    All,
    And(u32, u32),
    Or(u32, u32),
    Not(u32),
    Cmp {
        key: Span,
        op: Op,
        lit: Lit,
        hash: u64,
    },
    Exists {
        key: Span,
    },
    Prefix {
        key: Span,
        prefix: Span,
    },
    /// `whole`: the needle does not start or end inside a longer word.
    Text {
        needle: Span,
        toks: Span,
        whole: bool,
    },
    Severity {
        lo: u8,
        hi: u8,
    },
    Source {
        name: Span,
    },
}

/// A condition on rows. Build one with [`field`], [`text`],
/// [`severity_at_least`], [`source_is`] and friends, and combine them with
/// `&`, `|` and `!` (or [`Filter::and`], [`Filter::or`], [`Filter::not`]).
///
/// ```
/// use talus::{field, text, severity_at_least};
/// let f = field("status").ge(500) & field("host").is_in(["api-1", "api-2"]) & text("timeout");
/// let errors = severity_at_least(5) | !field("user_id").exists();
/// ```
///
/// Comparisons on a field match rows that have the field with a value of a
/// comparable kind: integers and floats compare as numbers, strings as
/// bytes, booleans with booleans. A row without the field never matches a
/// comparison (so `ne` means "has the field, with another value"); use
/// [`FieldRef::missing`] for rows without it.
#[derive(Clone, PartialEq)]
pub struct Filter {
    nodes: Vec<Node>,
    bytes: Vec<u8>,
    hashes: Vec<u64>,
    root: u32,
    depth: usize,
    text: bool,
    fields: bool,
}

impl fmt::Debug for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.show(self.root, f)
    }
}

impl Filter {
    fn leaf(node: Node, bytes: Vec<u8>, hashes: Vec<u64>) -> Self {
        let text = matches!(node, Node::Text { .. });
        let fields = matches!(node, Node::Cmp { .. } | Node::Exists { .. } | Node::Prefix { .. });
        Filter { nodes: vec![node], bytes, hashes, root: 0, depth: 1, text, fields }
    }

    /// Matches every row.
    pub fn all() -> Self {
        Filter::leaf(Node::All, Vec::new(), Vec::new())
    }

    /// Copies `other`'s nodes into `self` and returns its root's index.
    fn absorb(&mut self, other: &Filter) -> u32 {
        let base = self.nodes.len() as u32;
        let bb = self.bytes.len() as u32;
        let hb = self.hashes.len() as u32;
        let s = |sp: Span| Span { at: sp.at + bb, len: sp.len };
        for &n in &other.nodes {
            self.nodes.push(match n {
                Node::All => Node::All,
                Node::And(a, b) => Node::And(a + base, b + base),
                Node::Or(a, b) => Node::Or(a + base, b + base),
                Node::Not(a) => Node::Not(a + base),
                Node::Cmp { key, op, lit, hash } => {
                    let lit = match lit {
                        Lit::Str(sp) => Lit::Str(s(sp)),
                        l => l,
                    };
                    Node::Cmp { key: s(key), op, lit, hash }
                }
                Node::Exists { key } => Node::Exists { key: s(key) },
                Node::Prefix { key, prefix } => Node::Prefix { key: s(key), prefix: s(prefix) },
                Node::Text { needle, toks, whole } => {
                    Node::Text { needle: s(needle), toks: Span { at: toks.at + hb, len: toks.len }, whole }
                }
                Node::Severity { lo, hi } => Node::Severity { lo, hi },
                Node::Source { name } => Node::Source { name: s(name) },
            });
        }
        self.bytes.extend_from_slice(&other.bytes);
        self.hashes.extend_from_slice(&other.hashes);
        self.text |= other.text;
        self.fields |= other.fields;
        other.root + base
    }

    fn join(mut self, other: &Filter, and: bool) -> Self {
        let a = self.root;
        let b = self.absorb(other);
        self.nodes.push(if and { Node::And(a, b) } else { Node::Or(a, b) });
        self.root = self.nodes.len() as u32 - 1;
        self.depth = self.depth.max(other.depth) + 1;
        self
    }

    /// Rows matching both filters.
    pub fn and(self, other: Filter) -> Self {
        self.join(&other, true)
    }

    /// Rows matching either filter.
    pub fn or(self, other: Filter) -> Self {
        self.join(&other, false)
    }

    /// Rows not matching the filter.
    #[allow(clippy::should_implement_trait)]
    pub fn not(mut self) -> Self {
        self.nodes.push(Node::Not(self.root));
        self.root = self.nodes.len() as u32 - 1;
        self.depth += 1;
        self
    }

    /// Whether the filter has text conditions.
    pub(crate) fn has_text(&self) -> bool {
        self.text
    }

    /// Whether the filter has field conditions.
    pub(crate) fn has_fields(&self) -> bool {
        self.fields
    }

    /// Whether a block's index entry can say anything about the filter.
    pub(crate) fn has_index_terms(&self) -> bool {
        self.fields || self.text
    }

    /// The source every matching row must come from, if the filter
    /// requires one (`source_is(..)` alone or in a chain of `&`).
    pub(crate) fn required_source(&self) -> Option<&[u8]> {
        let mut stack = [self.root; MAX_DEPTH + 1];
        let mut top = 1usize;
        while top > 0 {
            top -= 1;
            let at = stack.get(top).copied()?;
            match self.nodes.get(at as usize)? {
                Node::Source { name } => return Some(self.span(*name)),
                Node::And(a, b) => {
                    if top + 2 > stack.len() {
                        return None;
                    }
                    if let Some(s) = stack.get_mut(top..top + 2) {
                        s.copy_from_slice(&[*b, *a]);
                    }
                    top += 2;
                }
                _ => {}
            }
        }
        None
    }

    /// Whether the filter reads the source or severity of rows.
    pub(crate) fn has_meta(&self) -> bool {
        self.nodes.iter().any(|n| matches!(n, Node::Severity { .. } | Node::Source { .. }))
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.depth > MAX_DEPTH {
            return Err(Error::InvalidQuery("filter nested too deeply"));
        }
        Ok(())
    }

    #[inline]
    fn node(&self, i: u32) -> Node {
        self.nodes.get(i as usize).copied().unwrap_or(Node::All)
    }

    #[inline]
    fn span(&self, s: Span) -> &[u8] {
        self.bytes.get(s.at as usize..(s.at + s.len) as usize).unwrap_or_default()
    }

    fn show(&self, i: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let txt = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        match self.node(i) {
            Node::All => f.write_str("all"),
            Node::And(a, b) | Node::Or(a, b) => {
                let op = if matches!(self.node(i), Node::And(..)) { "and" } else { "or" };
                f.write_str("(")?;
                self.show(a, f)?;
                write!(f, " {op} ")?;
                self.show(b, f)?;
                f.write_str(")")
            }
            Node::Not(a) => {
                f.write_str("not ")?;
                self.show(a, f)
            }
            Node::Cmp { key, op, lit, .. } => {
                let op = match op {
                    Op::Eq => "=",
                    Op::Lt => "<",
                    Op::Le => "<=",
                    Op::Gt => ">",
                    Op::Ge => ">=",
                };
                write!(f, "{} {op} ", txt(self.span(key)))?;
                match lit {
                    Lit::Int(v) => write!(f, "{v}"),
                    Lit::Float(v) => write!(f, "{v:?}"),
                    Lit::Bool(v) => write!(f, "{v}"),
                    Lit::Str(s) => write!(f, "{:?}", txt(self.span(s))),
                }
            }
            Node::Exists { key } => write!(f, "exists({})", txt(self.span(key))),
            Node::Prefix { key, prefix } => {
                write!(f, "{} ^= {:?}", txt(self.span(key)), txt(self.span(prefix)))
            }
            Node::Text { needle, whole: false, .. } => write!(f, "{:?}", txt(self.span(needle))),
            Node::Text { needle, .. } => write!(f, "phrase({:?})", txt(self.span(needle))),
            Node::Severity { lo, hi } => write!(f, "level in {lo}..={hi}"),
            Node::Source { name } => write!(f, "source = {:?}", txt(self.span(name))),
        }
    }
}

impl ops::BitAnd for Filter {
    type Output = Filter;
    fn bitand(self, rhs: Filter) -> Filter {
        self.and(rhs)
    }
}

impl ops::BitOr for Filter {
    type Output = Filter;
    fn bitor(self, rhs: Filter) -> Filter {
        self.or(rhs)
    }
}

impl ops::Not for Filter {
    type Output = Filter;
    fn not(self) -> Filter {
        Filter::not(self)
    }
}

/// A field to build a condition on; see [`field`].
#[derive(Debug, Clone, Copy)]
pub struct FieldRef<'k> {
    key: &'k [u8],
}

/// Starts a condition on field `key`.
pub fn field(key: &(impl AsRef<[u8]> + ?Sized)) -> FieldRef<'_> {
    FieldRef { key: key.as_ref() }
}

impl FieldRef<'_> {
    fn cmp<'v>(&self, op: Op, v: impl Into<Value<'v>>) -> Filter {
        let mut bytes = self.key.to_vec();
        let key = Span { at: 0, len: self.key.len() as u32 };
        let (lit, hash) = match v.into() {
            Value::Int(i) => (Lit::Int(i), 0),
            Value::Float(x) => (Lit::Float(x), 0),
            Value::Bool(b) => (Lit::Bool(b), 0),
            Value::Str(s) => {
                let sp = Span { at: bytes.len() as u32, len: s.len() as u32 };
                bytes.extend_from_slice(s);
                (Lit::Str(sp), fields::value_hash(s))
            }
        };
        Filter::leaf(Node::Cmp { key, op, lit, hash }, bytes, Vec::new())
    }

    /// Field equals `v`.
    pub fn eq<'v>(&self, v: impl Into<Value<'v>>) -> Filter {
        self.cmp(Op::Eq, v)
    }

    /// Field present with a value other than `v`.
    pub fn ne<'v>(&self, v: impl Into<Value<'v>>) -> Filter {
        self.exists() & !self.eq(v)
    }

    /// Field below `v`.
    pub fn lt<'v>(&self, v: impl Into<Value<'v>>) -> Filter {
        self.cmp(Op::Lt, v)
    }

    /// Field at most `v`.
    pub fn le<'v>(&self, v: impl Into<Value<'v>>) -> Filter {
        self.cmp(Op::Le, v)
    }

    /// Field above `v`.
    pub fn gt<'v>(&self, v: impl Into<Value<'v>>) -> Filter {
        self.cmp(Op::Gt, v)
    }

    /// Field at least `v`.
    pub fn ge<'v>(&self, v: impl Into<Value<'v>>) -> Filter {
        self.cmp(Op::Ge, v)
    }

    /// Field in `lo..=hi`.
    pub fn between<'v>(&self, lo: impl Into<Value<'v>>, hi: impl Into<Value<'v>>) -> Filter {
        self.ge(lo) & self.le(hi)
    }

    /// Field equal to one of `vals` (none: matches nothing).
    pub fn is_in<'v, V: Into<Value<'v>>>(&self, vals: impl IntoIterator<Item = V>) -> Filter {
        let mut it = vals.into_iter();
        let Some(first) = it.next() else { return !Filter::all() };
        it.fold(self.eq(first), |f, v| f | self.eq(v))
    }

    /// Rows that have the field, with any value.
    pub fn exists(&self) -> Filter {
        Filter::leaf(
            Node::Exists { key: Span { at: 0, len: self.key.len() as u32 } },
            self.key.to_vec(),
            Vec::new(),
        )
    }

    /// Rows without the field.
    pub fn missing(&self) -> Filter {
        !self.exists()
    }

    /// String field starting with `prefix`.
    pub fn starts_with(&self, prefix: impl AsRef<[u8]>) -> Filter {
        let p = prefix.as_ref();
        let mut bytes = self.key.to_vec();
        bytes.extend_from_slice(p);
        let key = Span { at: 0, len: self.key.len() as u32 };
        let prefix = Span { at: key.len, len: p.len() as u32 };
        Filter::leaf(Node::Prefix { key, prefix }, bytes, Vec::new())
    }
}

/// Log lines containing `needle` (bytes, case-sensitive), wherever it is:
/// `text("time")` finds `timeout`. Files and blocks that lack a word lying
/// whole inside the needle are skipped unread, but its first and last word
/// may be parts of longer ones and skip nothing. To find an id, use
/// [`phrase`].
pub fn text(needle: impl AsRef<[u8]>) -> Filter {
    text_leaf(needle.as_ref(), false)
}

/// Log lines containing `needle` as whole words (bytes, case-sensitive): a
/// letter, digit, `_` or non-ASCII byte at either end of it must not go on
/// in the line. `phrase("request_id=8f3a")` finds `request_id=8f3a ok` but
/// not `request_id=8f3a77`.
///
/// This is the way to find one id in any amount of data: every word of the
/// needle of 3 bytes or more (8 if it starts with a digit) is looked up in
/// the word sets of files and blocks, so only blocks that hold them all are
/// read. For a common word `text` is faster, as it need not check what
/// comes before and after.
pub fn phrase(needle: impl AsRef<[u8]>) -> Filter {
    text_leaf(needle.as_ref(), true)
}

fn text_leaf(n: &[u8], whole: bool) -> Filter {
    let mut hashes = Vec::new();
    let add = |t: &[u8]| hashes.push(fields::token_hash(t));
    if whole {
        fields::for_each_token(n, add)
    } else {
        fields::for_each_inner_token(n, add)
    }
    let toks = Span { at: 0, len: hashes.len() as u32 };
    let needle = Span { at: 0, len: n.len() as u32 };
    Filter::leaf(Node::Text { needle, toks, whole }, n.to_vec(), hashes)
}

/// Rows with severity at least `level`.
pub fn severity_at_least(level: u8) -> Filter {
    Filter::leaf(Node::Severity { lo: level, hi: u8::MAX }, Vec::new(), Vec::new())
}

/// Rows with severity at most `level`.
pub fn severity_at_most(level: u8) -> Filter {
    Filter::leaf(Node::Severity { lo: 0, hi: level }, Vec::new(), Vec::new())
}

/// Rows with severity `level`.
pub fn severity_is(level: u8) -> Filter {
    Filter::leaf(Node::Severity { lo: level, hi: level }, Vec::new(), Vec::new())
}

/// Rows from source `name`.
pub fn source_is(name: impl AsRef<[u8]>) -> Filter {
    let n = name.as_ref();
    Filter::leaf(Node::Source { name: Span { at: 0, len: n.len() as u32 } }, n.to_vec(), Vec::new())
}

/// Rows from any of `names` (none: matches nothing).
pub fn source_in<N: AsRef<[u8]>>(names: impl IntoIterator<Item = N>) -> Filter {
    let mut it = names.into_iter();
    let Some(first) = it.next() else { return !Filter::all() };
    it.fold(source_is(first), |f, n| f | source_is(n))
}

// ---------------------------------------------------------------------------
// Comparisons

#[inline]
fn cmp_i(op: Op, v: i64, l: i64) -> bool {
    match op {
        Op::Eq => v == l,
        Op::Lt => v < l,
        Op::Le => v <= l,
        Op::Gt => v > l,
        Op::Ge => v >= l,
    }
}

#[inline]
fn cmp_f(op: Op, v: f64, l: f64) -> bool {
    match op {
        Op::Eq => v == l,
        Op::Lt => v < l,
        Op::Le => v <= l,
        Op::Gt => v > l,
        Op::Ge => v >= l,
    }
}

#[inline]
fn cmp_b(op: Op, v: &[u8], l: &[u8]) -> bool {
    match op {
        Op::Eq => v == l,
        Op::Lt => v < l,
        Op::Le => v <= l,
        Op::Gt => v > l,
        Op::Ge => v >= l,
    }
}

/// Whether a value matches a literal (kinds that do not compare: no).
#[inline]
fn matches(f: &Filter, op: Op, lit: Lit, v: Value<'_>) -> bool {
    match (lit, v) {
        (Lit::Int(l), Value::Int(x)) => cmp_i(op, x, l),
        (Lit::Int(l), Value::Float(x)) => cmp_f(op, x, l as f64),
        (Lit::Float(l), Value::Float(x)) => cmp_f(op, x, l),
        (Lit::Float(l), Value::Int(x)) => cmp_f(op, x as f64, l),
        (Lit::Bool(l), Value::Bool(x)) => cmp_i(op, i64::from(x), i64::from(l)),
        (Lit::Str(s), Value::Str(x)) => cmp_b(op, x, f.span(s)),
        _ => false,
    }
}

/// Column kinds a literal compares with.
fn kinds(lit: Lit) -> &'static [u8] {
    match lit {
        Lit::Int(_) | Lit::Float(_) => &[KIND_INT, KIND_FLOAT],
        Lit::Bool(_) => &[KIND_BOOL],
        Lit::Str(_) => &[KIND_STR],
    }
}

// ---------------------------------------------------------------------------
// Binding to a file, pruning, evaluation

/// What a block may hold for a condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tri {
    /// No row matches.
    None,
    /// Some rows may match.
    Some,
    /// Every row matches.
    All,
}

impl Tri {
    fn not(self) -> Tri {
        match self {
            Tri::None => Tri::All,
            Tri::All => Tri::None,
            Tri::Some => Tri::Some,
        }
    }
}

/// Facts about one block used for pruning.
pub(crate) struct BlockFacts<'a> {
    pub rows: u64,
    /// Parsed index entry, if the file has them.
    pub index: Option<&'a BlockIndex>,
    /// Rows per (source id, severity) from the block summary, if any.
    pub summary: Option<&'a [(u32, u8, u64)]>,
}

/// Searches log lines for the needle of a text condition.
struct Needle {
    bytes: Vec<u8>,
    whole: bool,
    finder: Finder<'static>,
}

impl Needle {
    fn new(bytes: &[u8], whole: bool) -> Self {
        Needle { bytes: bytes.to_vec(), whole, finder: Finder::new(bytes).into_owned() }
    }

    fn is_in(&self, line: &[u8]) -> bool {
        if !self.whole {
            return self.finder.find(line).is_some();
        }
        let mut from = 0;
        while let Some(p) = line.get(from..).and_then(|l| self.finder.find(l)) {
            if self.stands_alone(line, from + p) {
                return true;
            }
            from += p + 1;
        }
        false
    }

    /// Whether the needle found at `at` is no part of a longer word.
    fn stands_alone(&self, line: &[u8], at: usize) -> bool {
        let word = |b: Option<&u8>| b.is_some_and(|&b| fields::is_token_byte(b));
        let before = at.checked_sub(1).and_then(|i| line.get(i));
        let after = line.get(at + self.bytes.len());
        !(word(self.bytes.first()) && word(before) || word(self.bytes.last()) && word(after))
    }
}

/// A filter's per-query state: bound key and source ids, text finders and
/// bitmap buffers. Reuse one; binding the same filter again allocates
/// nothing.
#[derive(Default)]
pub(crate) struct Program {
    /// Per node: index into `finders` for text nodes.
    finder_of: Vec<u32>,
    finders: Vec<Needle>,
    /// Text nodes of the prepared filter (the first entries of `finders`).
    texts: usize,
    pool: Vec<Vec<u64>>,
    dict_hits: Vec<u64>,
    /// Per text node: rows of the current templated block that contain
    /// its needle, and rows to rebuild to tell ([`Program::texts_templated`]).
    text_hits: Vec<Vec<u64>>,
    unsure: Vec<Vec<u64>>,
    any_unsure: Vec<u64>,
    words: WordIndexReader,
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Program").field("finders", &self.finders.len()).finish_non_exhaustive()
    }
}

/// Looks up names in a file (or in an in-memory buffer).
pub(crate) trait Resolve {
    fn key(&self, name: &[u8]) -> Option<u32>;
    fn source(&self, name: &[u8]) -> Option<u32>;
}

impl Program {
    /// Prepares `f` for a query: checks it and builds text finders.
    pub fn prepare(&mut self, f: &Filter) -> Result<()> {
        f.check()?;
        let n = f.nodes.len();
        self.finder_of.clear();
        self.finder_of.resize(n, UNBOUND);
        let mut k = 0usize;
        for (i, node) in f.nodes.iter().enumerate() {
            if let Node::Text { needle, whole, .. } = *node {
                let nb = f.span(needle);
                match self.finders.get_mut(k) {
                    Some(have) if have.bytes == nb && have.whole == whole => {}
                    Some(slot) => *slot = Needle::new(nb, whole),
                    None => self.finders.push(Needle::new(nb, whole)),
                }
                if let Some(s) = self.finder_of.get_mut(i) {
                    *s = k as u32;
                }
                k += 1;
            }
        }
        self.texts = k;
        while self.pool.len() < f.depth + 2 {
            self.pool.push(Vec::new());
        }
        while self.text_hits.len() < k {
            self.text_hits.push(Vec::new());
            self.unsure.push(Vec::new());
        }
        Ok(())
    }

    /// Whether every text condition can be answered from a word index
    /// ([`talus_format::textindex::answers`]).
    pub fn texts_from_words(&self) -> bool {
        self.texts > 0
            && self.finders.iter().take(self.texts).all(|n| !n.whole && textindex::answers(&n.bytes))
    }

    /// Finds, for each text condition, the rows of a block with `rows` rows
    /// whose line contains its needle, from the block's word index column
    /// `col` (block column `id`), without reading a line. Call only if
    /// [`Program::texts_from_words`]; then evaluate with
    /// [`BlockRows::texts`] set.
    pub fn texts_indexed(&mut self, id: u8, col: &[u8], rows: usize, codecs: &mut Codecs) -> Result<()> {
        let Program { finders, texts, text_hits, words, .. } = self;
        let outs = text_hits.get_mut(..*texts).ok_or(Error::Corrupt("text conditions"))?;
        let f: &[Needle] = finders;
        words.rows_containing(id, col, rows, codecs, |k, w| f.get(k).is_some_and(|n| n.is_in(w)), outs)?;
        Ok(())
    }

    /// For a templated block after `block.decode(buf, ..)`: finds, for each
    /// text condition, the rows of `cand` whose line contains its needle,
    /// from the templates first, rebuilding only the rows the templates
    /// cannot tell (see [`talus_format::template::TemplateDecoder::text_rows`]).
    /// Then evaluate with [`BlockRows::texts`] set. Returns `false`, doing
    /// nothing, for blocks that are not templated.
    pub fn texts_templated(
        &mut self,
        block: &mut DecodedBlock,
        buf: &[u8],
        cand: &[u64],
        codecs: &mut Codecs,
    ) -> Result<bool> {
        if !block.text_prepare(buf, codecs)? {
            return Ok(false);
        }
        let Program { finders, texts, text_hits, unsure, any_unsure, .. } = self;
        any_unsure.clear();
        any_unsure.resize(cand.len(), 0);
        for (needle, (hits, uns)) in
            finders.iter().zip(text_hits.iter_mut().zip(unsure.iter_mut())).take(*texts)
        {
            block.text_rows(&needle.bytes, cand, hits, uns)?;
            if needle.whole {
                // The template has the needle, but what is around it may
                // be a variable: look at the lines.
                for (h, u) in hits.iter_mut().zip(uns.iter_mut()) {
                    *u |= core::mem::take(h);
                }
            }
            for (a, u) in any_unsure.iter_mut().zip(uns.iter()) {
                *a |= u;
            }
        }
        if any_unsure.iter().all(|&w| w == 0) {
            return Ok(true);
        }
        let au: &[u64] = any_unsure;
        block.decode_bodies_where(buf, |i| au.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 == 1), codecs)?;
        let Some((body, offs)) = block.body_buffer() else { return Err(Error::Corrupt("bodies")) };
        for (needle, (hits, uns)) in finders.iter().zip(text_hits.iter_mut().zip(unsure.iter())).take(*texts)
        {
            for (w, &word) in uns.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let j = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let r = w * 64 + j;
                    let a = offs.get(r).copied().unwrap_or(0) as usize;
                    let b = offs.get(r + 1).copied().unwrap_or(0) as usize;
                    if needle.is_in(body.get(a..b).unwrap_or_default())
                        && let Some(h) = hits.get_mut(w)
                    {
                        *h |= 1 << j;
                    }
                }
            }
        }
        Ok(true)
    }

    /// Binds field keys and source names of `f` to `r`'s ids, into `out`
    /// (one per node).
    pub fn bind(f: &Filter, r: &impl Resolve, out: &mut Vec<u32>) {
        out.clear();
        out.extend(f.nodes.iter().map(|node| {
            match *node {
                Node::Cmp { key, .. } | Node::Exists { key } | Node::Prefix { key, .. } => r.key(f.span(key)),
                Node::Source { name } => r.source(f.span(name)),
                _ => None,
            }
            .unwrap_or(UNBOUND)
        }));
    }

    /// Calls `g` with each field key id `f` reads (`bound` from
    /// [`Program::bind`]).
    pub fn keys(f: &Filter, bound: &[u32], mut g: impl FnMut(u32)) {
        for (node, &id) in f.nodes.iter().zip(bound) {
            if matches!(node, Node::Cmp { .. } | Node::Exists { .. } | Node::Prefix { .. }) && id != UNBOUND {
                g(id);
            }
        }
    }

    /// What a block may hold for `f`, from its facts (`bound` from
    /// [`Program::bind`]).
    pub fn prune(f: &Filter, bound: &[u32], b: &BlockFacts<'_>) -> Tri {
        Bound(bound).prune_node(f, f.root, b, 0)
    }

    /// Whether `f` can match rows of a file at all: fields and sources the
    /// file lacks, and values and words it lacks: `has(key, hash)` says
    /// whether the file may hold a string value of field `key`, or (key
    /// `None`) a word in its log lines.
    pub fn file_may_match(f: &Filter, bound: &[u32], has: &mut impl FnMut(Option<u32>, u64) -> bool) -> bool {
        Bound(bound).file_node(f, f.root, has, 0) != Tri::None
    }
}

/// Ids bound to one file, one per filter node.
#[derive(Clone, Copy)]
struct Bound<'a>(&'a [u32]);

impl Bound<'_> {
    #[inline]
    fn id(&self, i: u32) -> u32 {
        self.0.get(i as usize).copied().unwrap_or(UNBOUND)
    }

    fn prune_node(&self, f: &Filter, i: u32, b: &BlockFacts<'_>, depth: usize) -> Tri {
        if depth > MAX_DEPTH {
            return Tri::Some;
        }
        match f.node(i) {
            Node::All => Tri::All,
            Node::And(x, y) => match self.prune_node(f, x, b, depth + 1) {
                Tri::None => Tri::None,
                t => match (t, self.prune_node(f, y, b, depth + 1)) {
                    (_, Tri::None) => Tri::None,
                    (Tri::All, Tri::All) => Tri::All,
                    _ => Tri::Some,
                },
            },
            Node::Or(x, y) => match self.prune_node(f, x, b, depth + 1) {
                Tri::All => Tri::All,
                t => match (t, self.prune_node(f, y, b, depth + 1)) {
                    (_, Tri::All) => Tri::All,
                    (Tri::None, Tri::None) => Tri::None,
                    _ => Tri::Some,
                },
            },
            Node::Not(x) => self.prune_node(f, x, b, depth + 1).not(),
            Node::Severity { lo, hi } => {
                let Some(s) = b.summary else { return Tri::Some };
                let n: u64 = s.iter().filter(|e| (lo..=hi).contains(&e.1)).map(|e| e.2).sum();
                count_tri(n, b.rows)
            }
            Node::Source { .. } => {
                let id = self.id(i);
                if id == UNBOUND {
                    return Tri::None;
                }
                let Some(s) = b.summary else { return Tri::Some };
                count_tri(s.iter().filter(|e| e.0 == id).map(|e| e.2).sum(), b.rows)
            }
            Node::Text { toks, .. } => {
                let Some(set) = b.index.and_then(BlockIndex::tokens) else { return Tri::Some };
                let hs = f.hashes.get(toks.at as usize..(toks.at + toks.len) as usize).unwrap_or_default();
                if hs.iter().all(|&h| set.contains(h)) { Tri::Some } else { Tri::None }
            }
            Node::Exists { .. } => {
                let id = self.id(i);
                if id == UNBOUND {
                    return Tri::None;
                }
                let Some(ix) = b.index else { return Tri::Some };
                if !ix.has_key(id) {
                    return Tri::None;
                }
                let one_kind = [KIND_INT, KIND_FLOAT, KIND_BOOL, KIND_STR]
                    .iter()
                    .any(|&k| ix.column(id, k).is_some_and(|c| u64::from(c.present) == b.rows));
                if one_kind { Tri::All } else { Tri::Some }
            }
            Node::Prefix { .. } => {
                let id = self.id(i);
                if id == UNBOUND {
                    return Tri::None;
                }
                match b.index {
                    Some(ix) if ix.column(id, KIND_STR).is_none() => Tri::None,
                    _ => Tri::Some,
                }
            }
            Node::Cmp { op, lit, hash, .. } => {
                let id = self.id(i);
                if id == UNBOUND {
                    return Tri::None;
                }
                let Some(ix) = b.index else { return Tri::Some };
                let may = kinds(lit).iter().any(|&k| {
                    let Some(c) = ix.column(id, k) else { return false };
                    match (lit, k) {
                        (Lit::Str(_), _) if op == Op::Eq => {
                            ix.values(c).is_none_or(|s: HashSet<'_>| s.contains(hash))
                        }
                        (Lit::Str(_), _) => true,
                        (Lit::Bool(l), _) => {
                            let trues = c.ints.0 as u64;
                            let falses = u64::from(c.present).saturating_sub(trues);
                            match (op, l) {
                                (Op::Eq, true) => trues > 0,
                                (Op::Eq, false) => falses > 0,
                                _ => true,
                            }
                        }
                        (Lit::Int(l), KIND_INT) => {
                            range_may(op, c.ints.0 as f64, c.ints.1 as f64, l as f64)
                                && int_range_may(op, c.ints.0, c.ints.1, l)
                        }
                        (Lit::Float(l), KIND_INT) => range_may(op, c.ints.0 as f64, c.ints.1 as f64, l),
                        (Lit::Int(l), _) => {
                            c.floats.0 <= c.floats.1 && range_may(op, c.floats.0, c.floats.1, l as f64)
                        }
                        (Lit::Float(l), _) => {
                            c.floats.0 <= c.floats.1 && range_may(op, c.floats.0, c.floats.1, l)
                        }
                    }
                });
                if may { Tri::Some } else { Tri::None }
            }
        }
    }

    fn file_node(
        &self,
        f: &Filter,
        i: u32,
        has: &mut impl FnMut(Option<u32>, u64) -> bool,
        depth: usize,
    ) -> Tri {
        if depth > MAX_DEPTH {
            return Tri::Some;
        }
        let may = match f.node(i) {
            Node::And(x, y) => {
                self.file_node(f, x, has, depth + 1) != Tri::None
                    && self.file_node(f, y, has, depth + 1) != Tri::None
            }
            Node::Or(x, y) => {
                self.file_node(f, x, has, depth + 1) != Tri::None
                    || self.file_node(f, y, has, depth + 1) != Tri::None
            }
            Node::Cmp { op: Op::Eq, lit: Lit::Str(_), hash, .. } => {
                let id = self.id(i);
                id != UNBOUND && has(Some(id), hash)
            }
            Node::Cmp { .. } | Node::Exists { .. } | Node::Prefix { .. } | Node::Source { .. } => {
                self.id(i) != UNBOUND
            }
            Node::Text { toks, .. } => {
                let hs = f.hashes.get(toks.at as usize..(toks.at + toks.len) as usize).unwrap_or_default();
                hs.iter().all(|&h| has(None, h))
            }
            _ => true,
        };
        if may { Tri::Some } else { Tri::None }
    }
}

/// Files checked by one thread at a time.
const CHECK_FILES: usize = 16;

/// Which of a query's files can hold matching rows, and the filter's ids in
/// each. Checking a file may read a page of it, so files are checked on
/// every core.
#[derive(Debug, Default)]
pub(crate) struct FileChecks {
    groups: Vec<CheckGroup>,
    /// Ids per file: one per filter node.
    stride: usize,
}

#[derive(Debug, Default)]
struct CheckGroup {
    first: usize,
    may: Vec<bool>,
    bounds: Vec<u32>,
    bound: Vec<u32>,
    page: Vec<u8>,
}

impl FileChecks {
    pub fn run<E: Env>(&mut self, files: &[Arc<DataFile<E>>], f: &Filter) {
        self.stride = f.nodes.len();
        let n = files.len().div_ceil(CHECK_FILES);
        if self.groups.len() < n {
            self.groups.resize_with(n, CheckGroup::default);
        }
        let groups = self.groups.get_mut(..n).unwrap_or_default();
        for (i, g) in groups.iter_mut().enumerate() {
            g.first = i * CHECK_FILES;
        }
        let check = |g: &mut CheckGroup| {
            g.may.clear();
            g.bounds.clear();
            for file in files.iter().skip(g.first).take(CHECK_FILES) {
                Program::bind(f, &**file, &mut g.bound);
                g.bounds.extend_from_slice(&g.bound);
                let page = &mut g.page;
                g.may.push(Program::file_may_match(f, &g.bound, &mut |key, h| file.may_hold(key, h, page)));
            }
        };
        match groups {
            [g] => check(g),
            _ => looma::for_each_mut(groups, check),
        }
    }

    /// Whether file `i` may hold matching rows.
    pub fn may_match(&self, i: usize) -> bool {
        self.groups.get(i / CHECK_FILES).and_then(|g| g.may.get(i % CHECK_FILES)).copied().unwrap_or(true)
    }

    /// The filter's ids bound to file `i` (see [`Program::bind`]).
    pub fn bound(&self, i: usize) -> &[u32] {
        let at = i % CHECK_FILES * self.stride;
        self.groups.get(i / CHECK_FILES).and_then(|g| g.bounds.get(at..at + self.stride)).unwrap_or_default()
    }
}

impl Program {
    /// Evaluates `f` over a block: `cand` holds the rows to consider (one
    /// bit per row); the result, valid on those rows, goes to `out`. With
    /// `exact` false, text conditions count as matching (as not matching
    /// under `not`), which gives a superset without reading bodies.
    pub fn eval_block(
        &mut self,
        f: &Filter,
        bound: &[u32],
        rows: &BlockRows<'_>,
        cand: &[u64],
        exact: bool,
        out: &mut Vec<u64>,
    ) -> Result<()> {
        let Program { pool, finders, finder_of, dict_hits, text_hits, .. } = self;
        let mut ctx = Eval { f, rows, finders, finder_of, bound, dict_hits, exact, text_hits };
        let words = cand.len();
        for p in pool.iter_mut() {
            p.clear();
            p.resize(words, 0);
        }
        ctx.node(f.root, Some(cand), pool, true, 0)?;
        let first = pool.first().ok_or(Error::Corrupt("filter pool"))?;
        out.clear();
        out.extend(first.iter().zip(cand).map(|(a, c)| a & c));
        Ok(())
    }

    /// Evaluates `f` on one row held in memory.
    pub fn eval_row(&self, f: &Filter, r: &MemRow<'_>) -> bool {
        self.row_node(f, f.root, r, 0)
    }

    fn row_node(&self, f: &Filter, i: u32, r: &MemRow<'_>, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        match f.node(i) {
            Node::All => true,
            Node::And(x, y) => self.row_node(f, x, r, depth + 1) && self.row_node(f, y, r, depth + 1),
            Node::Or(x, y) => self.row_node(f, x, r, depth + 1) || self.row_node(f, y, r, depth + 1),
            Node::Not(x) => !self.row_node(f, x, r, depth + 1),
            Node::Severity { lo, hi } => (lo..=hi).contains(&r.severity),
            Node::Source { name } => r.source == f.span(name),
            Node::Text { .. } => {
                let k = self.finder_of.get(i as usize).copied().unwrap_or(UNBOUND);
                self.finders.get(k as usize).is_some_and(|n| n.is_in(r.body))
            }
            Node::Exists { key } => {
                let key = f.span(key);
                RawIter::new(r.fields).any(|(k, _)| k == key)
            }
            Node::Prefix { key, prefix } => {
                let (key, p) = (f.span(key), f.span(prefix));
                last_per_kind(r.fields, key).any(|v| matches!(v, Value::Str(s) if s.starts_with(p)))
            }
            Node::Cmp { key, op, lit, .. } => {
                let key = f.span(key);
                last_per_kind(r.fields, key).any(|v| matches(f, op, lit, v))
            }
        }
    }
}

/// Values of `key` in raw fields, the last one of each kind.
pub(crate) fn last_per_kind<'a>(raw: &'a [u8], key: &'a [u8]) -> impl Iterator<Item = Value<'a>> + 'a {
    let mut last: [Option<Value<'a>>; 4] = [None; 4];
    for (k, v) in RawIter::new(raw) {
        if k == key
            && let Some(s) = last.get_mut(usize::from(v.kind()))
        {
            *s = Some(v);
        }
    }
    last.into_iter().flatten()
}

fn count_tri(n: u64, rows: u64) -> Tri {
    if n == 0 {
        Tri::None
    } else if n >= rows {
        Tri::All
    } else {
        Tri::Some
    }
}

/// Whether some value in `[min, max]` may satisfy `v op l`.
fn range_may(op: Op, min: f64, max: f64, l: f64) -> bool {
    match op {
        Op::Eq => min <= l && l <= max,
        Op::Lt => min < l,
        Op::Le => min <= l,
        Op::Gt => max > l,
        Op::Ge => max >= l,
    }
}

/// Exact check for integers (floats lose precision past 2^53).
fn int_range_may(op: Op, min: i64, max: i64, l: i64) -> bool {
    match op {
        Op::Eq => min <= l && l <= max,
        Op::Lt => min < l,
        Op::Le => min <= l,
        Op::Gt => max > l,
        Op::Ge => max >= l,
    }
}

/// A row held in memory, for [`Program::eval_row`].
pub(crate) struct MemRow<'a> {
    pub severity: u8,
    pub source: &'a [u8],
    pub body: &'a [u8],
    pub fields: &'a [u8],
}

/// The decoded columns of a block, for [`Program::eval_block`].
pub(crate) struct BlockRows<'a> {
    pub n: usize,
    pub sources: &'a [u64],
    pub severities: &'a [u64],
    pub fields: &'a DecodedFields,
    /// Bodies back to back and `n + 1` offsets, if decoded.
    pub bodies: Option<(&'a [u8], &'a [u64])>,
    /// Text conditions read the rows found by
    /// [`Program::texts_templated`] instead of `bodies`.
    pub texts: bool,
}

struct Eval<'a, 'b> {
    f: &'a Filter,
    rows: &'a BlockRows<'b>,
    finders: &'a [Needle],
    finder_of: &'a [u32],
    bound: &'a [u32],
    dict_hits: &'a mut Vec<u64>,
    exact: bool,
    text_hits: &'a [Vec<u64>],
}

/// Sets bit `j` of `out` for each `j` where `pred(vals[j])` (for `j < n`).
#[inline]
fn mask_vals(out: &mut [u64], vals: &[u64], pred: impl Fn(u64) -> bool) {
    let (chunks, rest) = vals.as_chunks::<64>();
    for (w, c) in out.iter_mut().zip(chunks) {
        // Eight results as bytes of 0 or 1, gathered into eight bits by
        // one multiply: the compiler vectorizes the compares.
        let mut m = 0u64;
        for (k, c8) in c.as_chunks::<8>().0.iter().enumerate() {
            let mut b = [0u8; 8];
            for (x, &v) in b.iter_mut().zip(c8) {
                *x = u8::from(pred(v));
            }
            m |= (u64::from_le_bytes(b).wrapping_mul(0x0102_0408_1020_4080) >> 56) << (k * 8);
        }
        *w = m;
    }
    if !rest.is_empty()
        && let Some(w) = out.get_mut(chunks.len())
    {
        let mut m = 0u64;
        for (j, &v) in rest.iter().enumerate() {
            m |= u64::from(pred(v)) << j;
        }
        *w = m;
    }
}

impl Eval<'_, '_> {
    fn id(&self, i: u32) -> u32 {
        self.bound.get(i as usize).copied().unwrap_or(UNBOUND)
    }

    /// Writes the rows matching node `i` into `pool[0]` (valid on `cand`).
    fn node(
        &mut self,
        i: u32,
        cand: Option<&[u64]>,
        pool: &mut [Vec<u64>],
        pos: bool,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::InvalidQuery("filter nested too deeply"));
        }
        let n = self.rows.n;
        match self.f.node(i) {
            Node::All => fill(pool, n, true),
            Node::And(x, y) => {
                self.node(x, cand, pool, pos, depth + 1)?;
                let (out, rest) = pool.split_first_mut().ok_or(Error::Corrupt("filter pool"))?;
                if out.iter().all(|&w| w == 0) {
                    return Ok(());
                }
                self.node(y, Some(out.as_slice()), rest, pos, depth + 1)?;
                let tmp = rest.first().ok_or(Error::Corrupt("filter pool"))?;
                for (a, b) in out.iter_mut().zip(tmp) {
                    *a &= b;
                }
                Ok(())
            }
            Node::Or(x, y) => {
                self.node(x, cand, pool, pos, depth + 1)?;
                let (out, rest) = pool.split_first_mut().ok_or(Error::Corrupt("filter pool"))?;
                self.node(y, cand, rest, pos, depth + 1)?;
                let tmp = rest.first().ok_or(Error::Corrupt("filter pool"))?;
                for (a, b) in out.iter_mut().zip(tmp) {
                    *a |= b;
                }
                Ok(())
            }
            Node::Not(x) => {
                self.node(x, cand, pool, !pos, depth + 1)?;
                let out = pool.first_mut().ok_or(Error::Corrupt("filter pool"))?;
                for w in out.iter_mut() {
                    *w = !*w;
                }
                trim(out, n);
                Ok(())
            }
            Node::Severity { lo, hi } => {
                let out = pool.first_mut().ok_or(Error::Corrupt("filter pool"))?;
                mask_vals(out, self.rows.severities, |s| (u64::from(lo)..=u64::from(hi)).contains(&s));
                Ok(())
            }
            Node::Source { .. } => {
                let id = u64::from(self.id(i));
                let out = pool.first_mut().ok_or(Error::Corrupt("filter pool"))?;
                if id == u64::from(UNBOUND) {
                    out.fill(0);
                } else {
                    mask_vals(out, self.rows.sources, |s| s == id);
                }
                Ok(())
            }
            Node::Exists { .. } => {
                let id = self.id(i);
                let out = pool.first_mut().ok_or(Error::Corrupt("filter pool"))?;
                out.fill(0);
                for &k in &[KIND_INT, KIND_FLOAT, KIND_BOOL, KIND_STR] {
                    if let Some(c) = self.rows.fields.column(id, k) {
                        for (a, b) in out.iter_mut().zip(&c.bits) {
                            *a |= b;
                        }
                    }
                }
                Ok(())
            }
            Node::Prefix { prefix, .. } => {
                let id = self.id(i);
                let p = self.f.span(prefix);
                let Eval { rows, dict_hits, .. } = self;
                let out = pool.first_mut().ok_or(Error::Corrupt("filter pool"))?;
                out.fill(0);
                if let Some(c) = rows.fields.column(id, KIND_STR) {
                    str_mask(out, c, dict_hits, |s| s.starts_with(p));
                }
                Ok(())
            }
            Node::Cmp { op, lit, .. } => {
                let id = self.id(i);
                let f = self.f;
                let Eval { rows, dict_hits, .. } = self;
                let (out, rest) = pool.split_first_mut().ok_or(Error::Corrupt("filter pool"))?;
                let tmp = rest.first_mut().ok_or(Error::Corrupt("filter pool"))?;
                out.fill(0);
                for &k in kinds(lit) {
                    let Some(c) = rows.fields.column(id, k) else { continue };
                    tmp.fill(0);
                    match (lit, k) {
                        (Lit::Int(l), KIND_INT)
                            if !c.int_values.is_empty() && c.codes.len() == c.nums.len() =>
                        {
                            // Ids into a short sorted list of values: the
                            // values that match are a run of ids, found
                            // once; each row compares its id to the run.
                            let vals = &c.int_values;
                            let lo = vals.iter().position(|&v| cmp_i(op, v as i64, l)).unwrap_or(vals.len());
                            let hi =
                                lo + vals.iter().skip(lo).take_while(|&&v| cmp_i(op, v as i64, l)).count();
                            let (lo, hi) = (lo as u64, hi as u64);
                            mask_vals(tmp, &c.codes, |id| id.wrapping_sub(lo) < hi - lo)
                        }
                        // One loop per operator, so each compiles to plain compares.
                        (Lit::Int(l), KIND_INT) => match op {
                            Op::Eq => mask_vals(tmp, &c.nums, |v| v as i64 == l),
                            Op::Lt => mask_vals(tmp, &c.nums, |v| (v as i64) < l),
                            Op::Le => mask_vals(tmp, &c.nums, |v| v as i64 <= l),
                            Op::Gt => mask_vals(tmp, &c.nums, |v| v as i64 > l),
                            Op::Ge => mask_vals(tmp, &c.nums, |v| v as i64 >= l),
                        },
                        (Lit::Int(l), _) => {
                            mask_vals(tmp, &c.nums, |v| cmp_f(op, f64::from_bits(v), l as f64))
                        }
                        (Lit::Float(l), KIND_INT) => {
                            mask_vals(tmp, &c.nums, |v| cmp_f(op, v as i64 as f64, l))
                        }
                        (Lit::Float(l), _) => mask_vals(tmp, &c.nums, |v| cmp_f(op, f64::from_bits(v), l)),
                        (Lit::Bool(l), _) => mask_vals(tmp, &c.nums, |v| cmp_i(op, v as i64, i64::from(l))),
                        (Lit::Str(s), _) => {
                            let l = f.span(s);
                            str_mask(tmp, c, dict_hits, |v| cmp_b(op, v, l));
                        }
                    }
                    for ((a, b), p) in out.iter_mut().zip(tmp.iter()).zip(&c.bits) {
                        *a |= b & p;
                    }
                }
                Ok(())
            }
            Node::Text { .. } => {
                let out = pool.first_mut().ok_or(Error::Corrupt("filter pool"))?;
                if !self.exact {
                    out.fill(if pos { u64::MAX } else { 0 });
                    trim(out, n);
                    return Ok(());
                }
                out.fill(0);
                let k = self.finder_of.get(i as usize).copied().unwrap_or(UNBOUND);
                if self.rows.texts {
                    if let Some(h) = self.text_hits.get(k as usize) {
                        for (o, x) in out.iter_mut().zip(h) {
                            *o = *x;
                        }
                    }
                    return Ok(());
                }
                let (Some(needle), Some((buf, offs))) = (self.finders.get(k as usize), self.rows.bodies)
                else {
                    return Ok(());
                };
                text_mask(out, cand, needle, buf, offs, n);
                Ok(())
            }
        }
    }
}

fn fill(pool: &mut [Vec<u64>], n: usize, v: bool) -> Result<()> {
    let out = pool.first_mut().ok_or(Error::Corrupt("filter pool"))?;
    out.fill(if v { u64::MAX } else { 0 });
    trim(out, n);
    Ok(())
}

/// Clears bits at and past row `n`.
pub(crate) fn trim(out: &mut [u64], n: usize) {
    let full = n / 64;
    if let Some(w) = out.get_mut(full)
        && !n.is_multiple_of(64)
    {
        *w &= (1u64 << (n % 64)) - 1;
    }
    for w in out.iter_mut().skip(full + usize::from(!n.is_multiple_of(64))) {
        *w = 0;
    }
}

/// Rows of a string column whose value satisfies `pred` (presence not
/// applied). Dictionary columns test each distinct value once.
fn str_mask(out: &mut [u64], c: &FieldCol, hits: &mut Vec<u64>, pred: impl Fn(&[u8]) -> bool) {
    match &c.dict {
        Some(d) => {
            hits.clear();
            hits.resize(d.len().div_ceil(64), 0);
            for id in 0..d.len() {
                if d.entry_bytes(id).is_some_and(&pred)
                    && let Some(w) = hits.get_mut(id / 64)
                {
                    *w |= 1 << (id % 64);
                }
            }
            let h: &[u64] = hits;
            mask_vals(out, &c.nums, |id| h.get(id as usize / 64).is_some_and(|w| w >> (id % 64) & 1 == 1));
        }
        None => {
            for (w, word) in out.iter_mut().enumerate() {
                let mut m = 0u64;
                let bits = c.bits.get(w).copied().unwrap_or(0);
                let mut b = bits;
                while b != 0 {
                    let j = b.trailing_zeros() as usize;
                    b &= b - 1;
                    if c.str_at(w * 64 + j).is_some_and(&pred) {
                        m |= 1 << j;
                    }
                }
                *word = m;
            }
        }
    }
}

/// Rows (among `cand`) whose body contains the needle.
fn text_mask(out: &mut [u64], cand: Option<&[u64]>, needle: &Needle, buf: &[u8], offs: &[u64], n: usize) {
    let cand_word = |w: usize| cand.map_or(u64::MAX, |c| c.get(w).copied().unwrap_or(0));
    let nlen = needle.bytes.len();
    if nlen == 0 {
        // The empty needle is in every line.
        for (w, o) in out.iter_mut().enumerate() {
            *o = cand_word(w);
        }
        trim(out, n);
        return;
    }
    let picked: usize = cand.map_or(n, |c| c.iter().map(|w| w.count_ones() as usize).sum());
    if picked == 0 {
        return;
    }
    let body = |r: usize| -> &[u8] {
        let a = offs.get(r).copied().unwrap_or(0) as usize;
        let b = offs.get(r + 1).copied().unwrap_or(0) as usize;
        buf.get(a..b).unwrap_or_default()
    };
    if picked * 8 < n {
        // Few candidates: search each of their lines.
        for (w, o) in out.iter_mut().enumerate() {
            let mut b = cand_word(w);
            while b != 0 {
                let j = b.trailing_zeros() as usize;
                b &= b - 1;
                let r = w * 64 + j;
                if r < n && needle.is_in(body(r)) {
                    *o |= 1 << j;
                }
            }
        }
        return;
    }
    // Many candidates: one pass over every line back to back.
    let end = offs.get(n).copied().unwrap_or(0) as usize;
    let hay = buf.get(..end).unwrap_or_default();
    let mut at = 0usize;
    let mut r = 0usize;
    while let Some(p) = hay.get(at..).and_then(|h| needle.finder.find(h)).map(|p| p + at) {
        // The row holding byte p: the last row starting at or before it.
        // Matches come in order, so walk on from the last one.
        while offs.get(r + 1).is_some_and(|&o| o as usize <= p) {
            r += 1;
        }
        let row_end = offs.get(r + 1).copied().unwrap_or(0) as usize;
        if p + nlen > row_end {
            // The match runs into the next line: look again one byte on.
            at = p + 1;
            continue;
        }
        if needle.whole {
            let start = offs.get(r).copied().unwrap_or(0) as usize;
            if !needle.stands_alone(hay.get(start..row_end).unwrap_or_default(), p - start) {
                at = p + 1;
                continue;
            }
        }
        if let Some(o) = out.get_mut(r / 64) {
            *o |= 1 << (r % 64);
        }
        at = row_end.max(p + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_prints() {
        let f = field("status").ge(500) & (field("host").eq("a") | !text("timeout"));
        assert_eq!(format!("{f:?}"), r#"(status >= 500 and (host = "a" or not "timeout"))"#);
        let g = field("x").is_in([1, 2, 3]);
        assert_eq!(format!("{g:?}"), "((x = 1 or x = 2) or x = 3)");
        assert!(f.has_text() && f.has_fields());
        let mut deep = Filter::all();
        for _ in 0..MAX_DEPTH {
            deep = !deep;
        }
        assert!(deep.check().is_err());
    }

    #[test]
    fn rows_in_memory() {
        let mut raw = Vec::new();
        fields::put_raw(&mut raw, b"status", Value::Int(503)).unwrap();
        fields::put_raw(&mut raw, b"host", Value::Str(b"api-1")).unwrap();
        fields::put_raw(&mut raw, b"lat", Value::Float(12.5)).unwrap();
        let r = MemRow { severity: 5, source: b"web", body: b"upstream timeout after 30s", fields: &raw };
        let check = |f: Filter| {
            let mut p = Program::default();
            p.prepare(&f).unwrap();
            p.eval_row(&f, &r)
        };
        assert!(check(field("status").ge(500)));
        assert!(check(field("status").eq(503.0)));
        assert!(!check(field("status").eq("503")));
        assert!(check(field("lat").lt(13)));
        assert!(check(field("host").starts_with("api")));
        assert!(check(field("host").ne("api-2")));
        assert!(!check(field("nope").ne(1)));
        assert!(check(field("nope").missing()));
        assert!(check(text("timeout after")));
        assert!(!check(text("Timeout")));
        assert!(check(severity_at_least(5) & source_is("web")));
        assert!(!check(source_in(["db", "cache"])));
        assert!(!check(field("x").is_in(Vec::<i64>::new())));
    }
}
