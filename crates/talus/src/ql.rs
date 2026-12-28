//! The text query language (DESIGN.md 8.3, build step 7): typed queries
//! such as
//!
//! ```text
//! range=1h level>=warn status>=500 host in (api-1, api-2) "timeout" | sort -ts | limit 100
//! source="api-7/nginx" level>=error | histogram 1m by source
//! ```
//!
//! are parsed into the same [`Filter`], [`Query`] and [`Aggregate`] a
//! program builds in code, so a typed query runs exactly as fast as the
//! builder one. Parsing allocates (the filter and a few vectors); running
//! the result does not allocate more than the builder query would.
//!
//! The grammar, informally:
//!
//! ```text
//! query  = [filter] { "|" stage }
//! filter = and { "or" and }
//! and    = unary { ["and"] unary }              -- terms side by side are and-ed
//! unary  = ("not" | "!" | "-") unary | "(" filter ")" | term
//! term   = "*"                                  -- every row
//!        | word | "string"                      -- text in the log line
//!        | -word                                -- text not in the log line
//!        | key op value                         -- op: = != < <= > >= ^= ~
//!        | key "in" "(" value {"," value} ")"
//!        | key "in" lo..hi                      -- both ends included
//!        | "exists(" key ")" | "missing(" key ")"
//!        | "phrase(" text ")"                   -- text as whole words
//! stage  = "sort" ("-ts" | "ts") | "limit" n | "head" n
//!        | "fields" name {"," name}            -- "-body" leaves out log lines
//!        | "count" ["by" group] | "histogram" duration ["by" group]
//!        | "match" "pattern"                    -- a message pattern (8.5)
//! group  = "source" | "level"
//! ```
//!
//! Keys `level` (or `severity`), `source`, `ts` (or `time`), `range`,
//! `since`, `until`, `body` (or `message`) are special: severities take
//! names (`trace` 1, `debug` 2, `info` 3, `warn` 4, `error` 5, `fatal` 6)
//! or numbers, times take RFC 3339 times, dates, nanoseconds or a duration
//! ago (`15m`, `1h30m`), and `body ~ "x"` is a text search. Quote a key
//! (`"level" = 3`) to mean a field of that name. Words are values as typed:
//! `true` and `false` are booleans, numbers are integers or floats, other
//! words and every quoted string are strings.

use core::fmt;
use core::str::FromStr;

use talus_env::Env;

use crate::agg::{AggStats, Aggregate, Aggregator, GroupBy};
use crate::db::{Source, Talus};
use crate::error::{Error, Result};
use crate::filter::{
    Filter, MAX_DEPTH, field, phrase, severity_at_least, severity_at_most, severity_is, source_is, text,
};
use crate::scan::{Query, Row, ScanStats, Scanner};
use talus_format::fields::Value;

/// Longest query text accepted, in bytes.
pub const MAX_QUERY_LEN: usize = 64 * 1024;

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Why a query text did not parse: what is wrong, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    /// Byte offset in the query text where the problem was found.
    pub at: usize,
    /// What is wrong.
    pub message: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (at byte {})", self.message, self.at)
    }
}

impl std::error::Error for ParseError {}

impl From<ParseError> for Error {
    fn from(e: ParseError) -> Self {
        Error::InvalidQuery(e.message)
    }
}

type PResult<T> = core::result::Result<T, ParseError>;

fn err<T>(at: usize, message: &'static str) -> PResult<T> {
    Err(ParseError { at, message })
}

/// The aggregation part of a [`TextQuery`] (`| count`, `| histogram`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TextAggregate {
    /// Bucket width in nanoseconds; 0 for one bucket.
    pub window: u64,
    /// Grouping inside each window.
    pub group: GroupBy<'static>,
    /// Lowest severity counted (from a top-level `level >= x`).
    pub min_severity: u8,
    /// Message pattern, from `| match "..."`.
    pub message: Option<String>,
}

/// A parsed query text. Run it with [`Talus::scan_text`] or
/// [`Talus::aggregate_text`], or take its parts with [`TextQuery::query`]
/// and [`TextQuery::aggregate`].
///
/// ```
/// use talus::{parse_query, Query, field, severity_at_least, text};
///
/// let q = parse_query(r#"level>=warn status>=500 "timeout" | sort -ts | limit 100"#)?;
/// let f = severity_at_least(4) & field("status").ge(500) & text("timeout");
/// assert_eq!(q.query(), Query::all().filter(&f).newest_first().limit(100));
/// # Ok::<(), talus::ParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct TextQuery {
    /// First timestamp included.
    pub start: u64,
    /// First timestamp excluded.
    pub end: u64,
    /// The one source of a top-level `source = x`, if any.
    pub source: Option<Vec<u8>>,
    /// Every other condition, if any.
    pub filter: Option<Filter>,
    /// From `| sort -ts`.
    pub newest_first: bool,
    /// From `| limit n`; `u64::MAX` when not limited.
    pub limit: u64,
    /// From `| fields a, b`: only these fields are read. Empty: all.
    pub fields: Vec<String>,
    /// False after `| fields -body`.
    pub body: bool,
    /// Set by `| count`, `| histogram` and `| match`.
    pub aggregate: Option<TextAggregate>,
}

impl TextQuery {
    /// The query to scan with, without the projection of `| fields`
    /// (a [`Query`] borrows its field list; [`Talus::scan_text`] adds it).
    pub fn query(&self) -> Query<'_> {
        let mut q = Query::range(self.start, self.end);
        q.source = self.source.as_deref();
        q.filter = self.filter.as_ref();
        q.newest_first = self.newest_first;
        q.limit = self.limit;
        q.body = self.body;
        q
    }

    /// The aggregation to run, if the query has `| count`, `| histogram`
    /// or `| match`.
    pub fn aggregate(&self) -> Option<Aggregate<'_>> {
        self.aggregate.as_ref().map(|a| Aggregate {
            query: self.query(),
            min_severity: a.min_severity,
            window: a.window,
            group: a.group,
            message: a.message.as_deref(),
            measure: None,
            top: 0,
        })
    }
}

impl FromStr for TextQuery {
    type Err = ParseError;
    fn from_str(s: &str) -> PResult<Self> {
        parse_query(s)
    }
}

/// Parses a query text. Relative times (`range=1h`, `since=15m`) are
/// refused, since they need the current time: use [`parse_query_at`].
pub fn parse_query(text: &str) -> PResult<TextQuery> {
    parse(text, None)
}

/// Parses a query text, with relative times counted back from `now`
/// (nanoseconds since the Unix epoch).
pub fn parse_query_at(text: &str, now: u64) -> PResult<TextQuery> {
    parse(text, Some(now))
}

impl<E: Env> Talus<E> {
    /// Runs a parsed query that returns rows (one without `| count`,
    /// `| histogram` or `| match`), like [`Talus::scan`].
    pub fn scan_text(
        &self,
        q: &TextQuery,
        s: &mut Scanner<E>,
        f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        s.run_text(&*self.inner, q, f)
    }

    /// Runs a parsed aggregation query (`| count`, `| histogram`,
    /// `| match`), like [`Talus::aggregate`].
    pub fn aggregate_text(&self, q: &TextQuery, a: &mut Aggregator<E>) -> Result<AggStats> {
        a.run_text(&*self.inner, q)
    }
}

impl<E: Env> Scanner<E> {
    pub(crate) fn run_text(
        &mut self,
        src: &impl Source<E>,
        q: &TextQuery,
        f: impl FnMut(Row<'_>) -> bool,
    ) -> Result<ScanStats> {
        if q.aggregate.is_some() {
            return Err(Error::InvalidQuery("an aggregation query: use aggregate_text"));
        }
        let names: Vec<&str> = q.fields.iter().map(String::as_str).collect();
        let mut query = q.query();
        if !names.is_empty() {
            query = query.select(&names);
        }
        self.run(src, &query, f)
    }
}

impl<E: Env> Aggregator<E> {
    pub(crate) fn run_text(&mut self, src: &impl Source<E>, q: &TextQuery) -> Result<AggStats> {
        let Some(agg) = q.aggregate() else {
            return Err(Error::InvalidQuery("not an aggregation query: use scan_text"));
        };
        self.run(src, &agg)
    }
}

// ---------------------------------------------------------------------------
// Lexer

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Prefix,
    Contains,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok<'s> {
    Word(&'s str),
    Str(Vec<u8>),
    LParen,
    RParen,
    Comma,
    Pipe,
    Op(Op),
    Bang,
    Minus,
    End,
}

fn is_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || b"()\"',|=<>!~".contains(&b)
}

fn lex(src: &str) -> PResult<Vec<(Tok<'_>, usize)>> {
    let b = src.as_bytes();
    let at = |i: usize| b.get(i).copied();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = at(i) {
        let start = i;
        let two = |op: Op, one: Op| if at(i + 1) == Some(b'=') { (op, 2) } else { (one, 1) };
        let tok = match c {
            c if c.is_ascii_whitespace() => {
                i += 1;
                continue;
            }
            b'(' => (Tok::LParen, 1),
            b')' => (Tok::RParen, 1),
            b',' => (Tok::Comma, 1),
            b'|' => (Tok::Pipe, 1),
            b'~' => (Tok::Op(Op::Contains), 1),
            b'=' => (Tok::Op(Op::Eq), if at(i + 1) == Some(b'=') { 2 } else { 1 }),
            b'<' => {
                let (op, n) = two(Op::Le, Op::Lt);
                (Tok::Op(op), n)
            }
            b'>' => {
                let (op, n) = two(Op::Ge, Op::Gt);
                (Tok::Op(op), n)
            }
            b'!' if at(i + 1) == Some(b'=') => (Tok::Op(Op::Ne), 2),
            b'!' => (Tok::Bang, 1),
            b'^' if at(i + 1) == Some(b'=') => (Tok::Op(Op::Prefix), 2),
            b'-' if matches!(at(i + 1), Some(b'(' | b'"' | b'\'')) => (Tok::Minus, 1),
            b'-' if b.get(i + 1..).is_some_and(starts_call) => (Tok::Minus, 1),
            b'"' | b'\'' => {
                let (s, n) = lex_string(b, i)?;
                (Tok::Str(s), n)
            }
            _ => {
                let mut j = i;
                while let Some(c) = at(j) {
                    if is_delim(c) || (c == b'^' && at(j + 1) == Some(b'=')) {
                        break;
                    }
                    j += 1;
                }
                let Some(w) = src.get(i..j) else { return err(i, "invalid text") };
                (Tok::Word(w), j - i)
            }
        };
        out.push((tok.0, start));
        i += tok.1;
    }
    out.push((Tok::End, b.len()));
    Ok(out)
}

/// Whether `b` starts with `exists(`, `missing(` or `phrase(`.
fn starts_call(b: &[u8]) -> bool {
    [&b"exists("[..], b"missing(", b"phrase("]
        .iter()
        .any(|w| b.get(..w.len()).is_some_and(|b| b.eq_ignore_ascii_case(w)))
}

/// A quoted string starting at `b[start]`; returns its bytes and length.
fn lex_string(b: &[u8], start: usize) -> PResult<(Vec<u8>, usize)> {
    let quote = b.get(start).copied().unwrap_or(b'"');
    let mut out = Vec::new();
    let mut i = start + 1;
    loop {
        let Some(c) = b.get(i).copied() else { return err(start, "unterminated string") };
        i += 1;
        if c == quote {
            return Ok((out, i - start));
        }
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let Some(e) = b.get(i).copied() else { return err(start, "unterminated string") };
        i += 1;
        out.push(match e {
            b'\\' | b'"' | b'\'' => e,
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'0' => 0,
            b'x' => {
                let hex = |k: usize| b.get(k).and_then(|&h| (h as char).to_digit(16));
                let (Some(h), Some(l)) = (hex(i), hex(i + 1)) else {
                    return err(i - 2, "\\x needs two hex digits");
                };
                i += 2;
                (h * 16 + l) as u8
            }
            _ => return err(i - 2, "unknown escape in string"),
        });
    }
}

// ---------------------------------------------------------------------------
// Syntax tree

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(Vec<u8>),
}

impl Val {
    fn value(&self) -> Value<'_> {
        match self {
            Val::Int(i) => Value::Int(*i),
            Val::Float(x) => Value::Float(*x),
            Val::Bool(b) => Value::Bool(*b),
            Val::Str(s) => Value::Str(s),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Cond {
    Cmp(Op, Val),
    In(Vec<Val>),
    Between(Val, Val),
    Exists,
    Missing,
    Prefix(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    All,
    Nothing,
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Text(Vec<u8>),
    Phrase(Vec<u8>),
    Field(Vec<u8>, Cond),
    Level(u8, u8),
    Source(Vec<u8>),
    Time { start: u64, end: u64, at: usize },
}

/// A value as written: its bytes, whether it was quoted, and where.
struct Raw {
    bytes: Vec<u8>,
    quoted: bool,
    at: usize,
}

impl Raw {
    fn str(&self) -> &str {
        core::str::from_utf8(&self.bytes).unwrap_or("")
    }

    fn typed(self) -> Val {
        if self.quoted {
            return Val::Str(self.bytes);
        }
        let s = self.str();
        match s {
            "true" => return Val::Bool(true),
            "false" => return Val::Bool(false),
            _ => {}
        }
        let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
        if digits.starts_with(|c: char| c.is_ascii_digit() || c == '.')
            && digits.bytes().any(|c| c.is_ascii_digit())
        {
            if let Ok(i) = s.parse::<i64>() {
                return Val::Int(i);
            }
            if let Ok(x) = s.parse::<f64>()
                && x.is_finite()
            {
                return Val::Float(x);
            }
        }
        Val::Str(self.bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Special {
    None,
    Level,
    Source,
    Time,
    Range,
    Since,
    Until,
    Body,
}

fn special(key: &str) -> Special {
    match key {
        "level" | "severity" => Special::Level,
        "source" => Special::Source,
        "ts" | "time" => Special::Time,
        "range" => Special::Range,
        "since" => Special::Since,
        "until" => Special::Until,
        "body" | "message" => Special::Body,
        _ => Special::None,
    }
}

fn keyword(t: &Tok<'_>, kw: &str) -> bool {
    matches!(t, Tok::Word(w) if w.eq_ignore_ascii_case(kw))
}

// ---------------------------------------------------------------------------
// Parser

struct Parser<'s> {
    toks: Vec<(Tok<'s>, usize)>,
    i: usize,
    depth: usize,
    now: Option<u64>,
}

#[derive(Default)]
struct Stages {
    sort: Option<bool>,
    limit: Option<u64>,
    fields: Option<(Vec<String>, bool)>,
    agg: Option<(u64, GroupBy<'static>)>,
    message: Option<String>,
    scan_at: Option<usize>,
    agg_at: Option<usize>,
}

fn parse(src: &str, now: Option<u64>) -> PResult<TextQuery> {
    if src.len() > MAX_QUERY_LEN {
        return err(MAX_QUERY_LEN, "query text too long");
    }
    let mut p = Parser { toks: lex(src)?, i: 0, depth: 0, now };
    let expr = if matches!(p.peek(), Tok::Pipe | Tok::End) { None } else { Some(p.or()?) };
    let mut st = Stages::default();
    loop {
        match p.peek() {
            Tok::End => break,
            Tok::Pipe => {
                p.i += 1;
                p.stage(&mut st)?;
            }
            Tok::RParen => return err(p.at(), "unbalanced ')'"),
            _ => return err(p.at(), "expected '|' or the end of the query"),
        }
    }
    finish(expr, st)
}

impl<'s> Parser<'s> {
    fn peek(&self) -> &Tok<'s> {
        self.peek_n(0)
    }

    fn peek_n(&self, n: usize) -> &Tok<'s> {
        self.toks.get(self.i + n).map_or(&Tok::End, |t| &t.0)
    }

    fn at(&self) -> usize {
        self.at_n(0)
    }

    fn at_n(&self, n: usize) -> usize {
        self.toks.get(self.i + n).or(self.toks.last()).map_or(0, |t| t.1)
    }

    fn bump(&mut self) -> Tok<'s> {
        let t = self.peek().clone();
        self.i += 1;
        t
    }

    fn expect(&mut self, t: &Tok<'_>, msg: &'static str) -> PResult<()> {
        if self.peek() == t {
            self.i += 1;
            Ok(())
        } else {
            err(self.at(), msg)
        }
    }

    fn enter(&mut self) -> PResult<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH / 2 {
            return err(self.at(), "query nested too deeply");
        }
        Ok(())
    }

    fn or(&mut self) -> PResult<Expr> {
        let mut v = vec![self.and()?];
        while keyword(self.peek(), "or") {
            self.i += 1;
            v.push(self.and()?);
        }
        Ok(if v.len() == 1 { v.pop().unwrap_or(Expr::All) } else { Expr::Or(v) })
    }

    fn and(&mut self) -> PResult<Expr> {
        let mut v = vec![self.unary()?];
        loop {
            let t = self.peek();
            if keyword(t, "and") {
                self.i += 1;
            } else if keyword(t, "or")
                || matches!(t, Tok::End | Tok::Pipe | Tok::RParen | Tok::Comma | Tok::Op(_))
            {
                break;
            }
            v.push(self.unary()?);
        }
        Ok(if v.len() == 1 { v.pop().unwrap_or(Expr::All) } else { Expr::And(v) })
    }

    fn unary(&mut self) -> PResult<Expr> {
        self.enter()?;
        let e = match self.peek() {
            Tok::Bang | Tok::Minus => {
                self.i += 1;
                Expr::Not(Box::new(self.unary()?))
            }
            t if keyword(t, "not") => {
                self.i += 1;
                Expr::Not(Box::new(self.unary()?))
            }
            Tok::LParen => {
                self.i += 1;
                let e = self.or()?;
                self.expect(&Tok::RParen, "expected ')'")?;
                e
            }
            _ => self.term()?,
        };
        self.depth -= 1;
        Ok(e)
    }

    /// Whether the tokens from the next one on start a `key op value`.
    fn at_condition(&self) -> bool {
        match self.peek_n(1) {
            Tok::Op(_) => true,
            t if keyword(t, "in") => match self.peek_n(2) {
                Tok::LParen => true,
                Tok::Word(w) => w.contains(".."),
                _ => false,
            },
            _ => false,
        }
    }

    fn term(&mut self) -> PResult<Expr> {
        let at = self.at();
        match self.peek().clone() {
            Tok::Str(s) => {
                if self.at_condition() {
                    self.i += 1;
                    return self.condition(s, Special::None, at);
                }
                self.i += 1;
                Ok(Expr::Text(s))
            }
            Tok::Word(w) => {
                let lower = w.to_ascii_lowercase();
                if lower == "phrase" && self.peek_n(1) == &Tok::LParen {
                    self.i += 2;
                    let words = self.raw()?.bytes;
                    self.expect(&Tok::RParen, "expected ')'")?;
                    return Ok(Expr::Phrase(words));
                }
                if (lower == "exists" || lower == "missing") && self.peek_n(1) == &Tok::LParen {
                    self.i += 2;
                    let key_at = self.at();
                    let key = match self.bump() {
                        Tok::Word(k) => k.as_bytes().to_vec(),
                        Tok::Str(k) => k,
                        _ => return err(key_at, "expected a field name"),
                    };
                    self.expect(&Tok::RParen, "expected ')'")?;
                    let cond = if lower == "exists" { Cond::Exists } else { Cond::Missing };
                    return Ok(Expr::Field(key, cond));
                }
                if self.at_condition() {
                    self.i += 1;
                    return self.condition(w.as_bytes().to_vec(), special(w), at);
                }
                self.i += 1;
                if w == "*" {
                    return Ok(Expr::All);
                }
                if let Some(rest) = w.strip_prefix('-')
                    && !rest.is_empty()
                {
                    return Ok(Expr::Not(Box::new(Expr::Text(rest.as_bytes().to_vec()))));
                }
                Ok(Expr::Text(w.as_bytes().to_vec()))
            }
            Tok::End | Tok::Pipe => err(at, "expected a search term"),
            Tok::RParen => err(at, "unbalanced ')'"),
            _ => err(at, "expected a search term"),
        }
    }

    fn raw(&mut self) -> PResult<Raw> {
        let at = self.at();
        match self.bump() {
            Tok::Word(w) => Ok(Raw { bytes: w.as_bytes().to_vec(), quoted: false, at }),
            Tok::Str(s) => Ok(Raw { bytes: s, quoted: true, at }),
            _ => err(at, "expected a value"),
        }
    }

    /// After `in`: a parenthesized list, or `lo..hi` (as `Err`).
    fn in_list(&mut self) -> PResult<core::result::Result<Vec<Raw>, (Raw, Raw)>> {
        let at = self.at();
        if self.peek() == &Tok::LParen {
            self.i += 1;
            let mut v = vec![self.raw()?];
            while self.peek() == &Tok::Comma {
                self.i += 1;
                v.push(self.raw()?);
            }
            self.expect(&Tok::RParen, "expected ',' or ')'")?;
            return Ok(Ok(v));
        }
        let Tok::Word(w) = self.bump() else { return err(at, "expected '(' or lo..hi") };
        let Some((lo, hi)) = w.split_once("..") else { return err(at, "expected '(' or lo..hi") };
        if lo.is_empty() || hi.is_empty() {
            return err(at, "a range needs both ends");
        }
        let hi_at = at + lo.len() + 2;
        Ok(Err((
            Raw { bytes: lo.as_bytes().to_vec(), quoted: false, at },
            Raw { bytes: hi.as_bytes().to_vec(), quoted: false, at: hi_at },
        )))
    }

    fn condition(&mut self, key: Vec<u8>, sp: Special, at: usize) -> PResult<Expr> {
        let op = match self.bump() {
            Tok::Op(op) => Some(op),
            _ => None, // `in`
        };
        match sp {
            Special::None => self.field_condition(key, op),
            Special::Level => self.level_condition(op),
            Special::Source => self.source_condition(op, at),
            Special::Time => self.time_condition(op, at),
            Special::Range | Special::Since | Special::Until => {
                if op != Some(Op::Eq) {
                    return err(at, "range, since and until take '='");
                }
                let v = self.raw()?;
                let (start, end) = match sp {
                    Special::Range => match v.str().split_once("..") {
                        Some((lo, hi)) => (self.time_str(lo, v.at)?, self.time_str(hi, v.at)?),
                        None => (self.ago(&v)?, u64::MAX),
                    },
                    Special::Since => (self.time(&v)?, u64::MAX),
                    _ => (0, self.time(&v)?),
                };
                Ok(Expr::Time { start, end, at })
            }
            Special::Body => {
                if op != Some(Op::Contains) {
                    return err(at, "body takes '~' (contains)");
                }
                Ok(Expr::Text(self.raw()?.bytes))
            }
        }
    }

    fn field_condition(&mut self, key: Vec<u8>, op: Option<Op>) -> PResult<Expr> {
        let at = self.at();
        let cond = match op {
            None => match self.in_list()? {
                Ok(v) => Cond::In(v.into_iter().map(Raw::typed).collect()),
                Err((lo, hi)) => Cond::Between(lo.typed(), hi.typed()),
            },
            Some(Op::Prefix) => Cond::Prefix(self.raw()?.bytes),
            Some(Op::Contains) => return err(at, "'~' is for body; use ^= for a prefix"),
            Some(op) => Cond::Cmp(op, self.raw()?.typed()),
        };
        Ok(Expr::Field(key, cond))
    }

    fn level_condition(&mut self, op: Option<Op>) -> PResult<Expr> {
        let Some(op) = op else {
            return Ok(match self.in_list()? {
                Ok(v) => Expr::Or(
                    v.iter().map(|r| severity(r).map(|s| Expr::Level(s, s))).collect::<PResult<_>>()?,
                ),
                Err((lo, hi)) => Expr::Level(severity(&lo)?, severity(&hi)?),
            });
        };
        let r = self.raw()?;
        let s = severity(&r)?;
        Ok(match op {
            Op::Eq => Expr::Level(s, s),
            Op::Ne => Expr::Not(Box::new(Expr::Level(s, s))),
            Op::Lt => s.checked_sub(1).map_or(Expr::Nothing, |s| Expr::Level(0, s)),
            Op::Le => Expr::Level(0, s),
            Op::Gt => s.checked_add(1).map_or(Expr::Nothing, |s| Expr::Level(s, u8::MAX)),
            Op::Ge => Expr::Level(s, u8::MAX),
            Op::Prefix | Op::Contains => return err(r.at, "level takes = != < <= > >= or in"),
        })
    }

    fn source_condition(&mut self, op: Option<Op>, at: usize) -> PResult<Expr> {
        match op {
            None => match self.in_list()? {
                Ok(v) => Ok(Expr::Or(v.into_iter().map(|r| Expr::Source(r.bytes)).collect())),
                Err(_) => err(at, "source takes a list, not a range"),
            },
            Some(Op::Eq) => Ok(Expr::Source(self.raw()?.bytes)),
            Some(Op::Ne) => Ok(Expr::Not(Box::new(Expr::Source(self.raw()?.bytes)))),
            Some(_) => err(at, "source takes =, != or in"),
        }
    }

    fn time_condition(&mut self, op: Option<Op>, at: usize) -> PResult<Expr> {
        let (start, end) = match op {
            None => match self.in_list()? {
                Ok(_) => return err(at, "ts takes a range lo..hi, not a list"),
                Err((lo, hi)) => (self.time(&lo)?, self.time(&hi)?.saturating_add(1)),
            },
            Some(op) => {
                let t = self.raw()?;
                let v = self.time(&t)?;
                match op {
                    Op::Eq => (v, v.saturating_add(1)),
                    Op::Lt => (0, v),
                    Op::Le => (0, v.saturating_add(1)),
                    Op::Gt => (v.saturating_add(1), u64::MAX),
                    Op::Ge => (v, u64::MAX),
                    Op::Ne | Op::Prefix | Op::Contains => {
                        return err(at, "ts takes = < <= > >= or in lo..hi");
                    }
                }
            }
        };
        Ok(Expr::Time { start, end, at })
    }

    /// A point in time: a timestamp, or a duration ago.
    fn time(&self, r: &Raw) -> PResult<u64> {
        self.time_str(r.str(), r.at)
    }

    fn time_str(&self, s: &str, at: usize) -> PResult<u64> {
        if let Some(d) = duration(s) {
            let Some(now) = self.now else {
                return err(at, "a relative time needs the current time (parse_query_at)");
            };
            return Ok(now.saturating_sub(d));
        }
        if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) {
            return s.parse::<u64>().or_else(|_| err(at, "timestamp too large"));
        }
        timestamp(s).map_or_else(|| err(at, "expected a time: 2026-12-01T10:00:00Z, nanoseconds or 15m"), Ok)
    }

    /// `range = 1h`: a duration ago.
    fn ago(&self, r: &Raw) -> PResult<u64> {
        if duration(r.str()).is_none() {
            return err(r.at, "range takes a duration (15m) or from..to");
        }
        self.time(r)
    }

    fn stage(&mut self, st: &mut Stages) -> PResult<()> {
        let at = self.at();
        let Tok::Word(name) = self.bump() else { return err(at, "expected a stage name") };
        let name = name.to_ascii_lowercase();
        let scan = matches!(name.as_str(), "sort" | "limit" | "head" | "fields");
        if scan {
            st.scan_at.get_or_insert(at);
        } else {
            st.agg_at.get_or_insert(at);
        }
        let twice = |set: bool| if set { err(at, "stage given twice") } else { Ok(()) };
        match name.as_str() {
            "sort" => {
                twice(st.sort.is_some())?;
                let a = self.at();
                st.sort = Some(match self.bump() {
                    Tok::Word("-ts" | "-time" | "desc") => true,
                    Tok::Word("ts" | "time" | "asc") => false,
                    _ => return err(a, "sort takes -ts (newest first) or ts"),
                });
            }
            "limit" | "head" => {
                twice(st.limit.is_some())?;
                let a = self.at();
                let Tok::Word(n) = self.bump() else { return err(a, "expected a row count") };
                st.limit = Some(n.parse::<u64>().or_else(|_| err(a, "expected a row count"))?);
            }
            "fields" => {
                twice(st.fields.is_some())?;
                let (mut names, mut body) = (Vec::new(), true);
                loop {
                    let r = self.raw()?;
                    let Ok(n) = String::from_utf8(r.bytes) else {
                        return err(r.at, "field names must be UTF-8");
                    };
                    if !r.quoted && n == "-body" {
                        body = false;
                    } else {
                        names.push(n);
                    }
                    if self.peek() != &Tok::Comma {
                        break;
                    }
                    self.i += 1;
                }
                st.fields = Some((names, body));
            }
            "count" | "histogram" => {
                twice(st.agg.is_some())?;
                let window = if name == "histogram" {
                    let a = self.at();
                    match self.bump() {
                        Tok::Word(w) => match duration(w) {
                            Some(d) if d > 0 => d,
                            _ => return err(a, "histogram takes a duration such as 1m"),
                        },
                        _ => return err(a, "histogram takes a duration such as 1m"),
                    }
                } else {
                    0
                };
                let mut group = GroupBy::Nothing;
                if keyword(self.peek(), "by") {
                    self.i += 1;
                    let a = self.at();
                    group = match self.bump() {
                        Tok::Word(w) => match special(&w.to_ascii_lowercase()) {
                            Special::Source => GroupBy::Source,
                            Special::Level => GroupBy::Severity,
                            _ => return err(a, "group by source or level (fields come later)"),
                        },
                        _ => return err(a, "group by source or level"),
                    };
                }
                st.agg = Some((window, group));
            }
            "match" => {
                twice(st.message.is_some())?;
                let r = self.raw()?;
                let Ok(p) = String::from_utf8(r.bytes) else {
                    return err(r.at, "patterns must be UTF-8");
                };
                st.message = Some(p);
            }
            _ => return err(at, "unknown stage: sort, limit, head, fields, count, histogram or match"),
        }
        if let (Some(_), Some(a)) = (st.scan_at, st.agg_at) {
            return err(at.max(a), "sort, limit and fields do not apply to count or histogram");
        }
        Ok(())
    }
}

fn severity(r: &Raw) -> PResult<u8> {
    let s = r.str().to_ascii_lowercase();
    Ok(match s.as_str() {
        "trace" => 1,
        "debug" => 2,
        "info" => 3,
        "warn" | "warning" => 4,
        "error" | "err" => 5,
        "fatal" | "critical" => 6,
        _ => return s.parse::<u8>().or_else(|_| err(r.at, "expected a level: trace .. fatal, or 0 to 255")),
    })
}

/// `1h30m`, `15m`, `500ms`: nanoseconds.
fn duration(s: &str) -> Option<u64> {
    let mut rest = s;
    let mut total: u64 = 0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        let n: u64 = rest.get(..digits)?.parse().ok()?;
        rest = rest.get(digits..)?;
        const UNITS: [(&str, u64); 9] = [
            ("ns", 1),
            ("us", 1_000),
            ("µs", 1_000),
            ("ms", 1_000_000),
            ("s", NANOS_PER_SEC),
            ("m", 60 * NANOS_PER_SEC),
            ("h", 3_600 * NANOS_PER_SEC),
            ("d", 86_400 * NANOS_PER_SEC),
            ("w", 7 * 86_400 * NANOS_PER_SEC),
        ];
        let (unit, scale) = UNITS.iter().find(|(u, _)| rest.starts_with(u))?;
        rest = rest.get(unit.len()..)?;
        total = total.checked_add(n.checked_mul(*scale)?)?;
    }
    Some(total)
}

fn digits(b: &[u8], from: usize, n: usize) -> Option<u32> {
    let d = b.get(from..from + n)?;
    if !d.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(d.iter().fold(0, |acc, &c| acc * 10 + u32::from(c - b'0')))
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        2 if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `2026-12-01`, `2026-12-01T10:00`, `2026-12-01T10:00:00.5Z`,
/// `2026-12-01T10:00:00+07:00`: nanoseconds since the epoch (UTC when no
/// offset is given).
fn timestamp(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let (y, m, d) = (digits(b, 0, 4)?, digits(b, 5, 2)?, digits(b, 8, 2)?);
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    let mut secs: i64 = days_from_civil(i64::from(y), m, d) * 86_400;
    let mut nanos: u64 = 0;
    let mut i = 10;
    if matches!(b.get(i), Some(b'T' | b't')) {
        let (h, mi) = (digits(b, i + 1, 2)?, digits(b, i + 4, 2)?);
        if b.get(i + 3) != Some(&b':') || h > 23 || mi > 59 {
            return None;
        }
        secs += i64::from(h * 3600 + mi * 60);
        i += 6;
        if b.get(i) == Some(&b':') {
            let sec = digits(b, i + 1, 2)?;
            if sec > 59 {
                return None;
            }
            secs += i64::from(sec);
            i += 3;
            if b.get(i) == Some(&b'.') {
                let n = b.get(i + 1..)?.iter().take_while(|c| c.is_ascii_digit()).count();
                if n == 0 || n > 9 {
                    return None;
                }
                nanos = u64::from(digits(b, i + 1, n)?) * 10u64.pow(9 - n as u32);
                i += 1 + n;
            }
        }
        match b.get(i) {
            None => {}
            Some(b'Z' | b'z') => i += 1,
            Some(&c @ (b'+' | b'-')) => {
                let (oh, om) = (digits(b, i + 1, 2)?, digits(b, i + 4, 2)?);
                if b.get(i + 3) != Some(&b':') || oh > 23 || om > 59 {
                    return None;
                }
                let off = i64::from(oh * 3600 + om * 60);
                secs += if c == b'+' { -off } else { off };
                i += 6;
            }
            Some(_) => return None,
        }
    }
    if i != b.len() {
        return None;
    }
    u64::try_from(secs).ok()?.checked_mul(NANOS_PER_SEC)?.checked_add(nanos)
}

// ---------------------------------------------------------------------------
// Compiling to a filter

fn finish(expr: Option<Expr>, st: Stages) -> PResult<TextQuery> {
    let agg = st.agg.is_some() || st.message.is_some();
    let mut q = TextQuery {
        start: 0,
        end: u64::MAX,
        source: None,
        filter: None,
        newest_first: st.sort.unwrap_or(false),
        limit: st.limit.unwrap_or(u64::MAX),
        fields: Vec::new(),
        body: true,
        aggregate: None,
    };
    if let Some((names, body)) = st.fields {
        q.fields = names;
        q.body = body;
    }
    let mut a = TextAggregate::default();
    if let Some((window, group)) = st.agg {
        a.window = window;
        a.group = group;
    }
    a.message = st.message;

    let terms = match expr {
        Some(Expr::And(v)) => v,
        Some(e) => vec![e],
        None => Vec::new(),
    };
    let mut rest = Vec::with_capacity(terms.len());
    for t in terms {
        match t {
            Expr::Time { start, end, .. } => {
                q.start = q.start.max(start);
                q.end = q.end.min(end);
            }
            Expr::Source(name) if q.source.is_none() => q.source = Some(name),
            Expr::Level(lo, u8::MAX) if agg => a.min_severity = a.min_severity.max(lo),
            Expr::All => {}
            t => rest.push(t),
        }
    }
    if let Some(at) = rest.iter().find_map(time_at) {
        return err(at, "time conditions must apply to the whole query (not under or / not)");
    }
    if !rest.is_empty() {
        let f = balance(rest.iter().map(compile).collect(), true);
        f.check().or_else(|_| err(0, "query nested too deeply"))?;
        q.filter = Some(f);
    }
    if agg {
        q.aggregate = Some(a);
    }
    Ok(q)
}

fn time_at(e: &Expr) -> Option<usize> {
    match e {
        Expr::Time { at, .. } => Some(*at),
        Expr::And(v) | Expr::Or(v) => v.iter().find_map(time_at),
        Expr::Not(e) => time_at(e),
        _ => None,
    }
}

/// Combines filters into a balanced tree, so long chains stay shallow.
fn balance(mut v: Vec<Filter>, and: bool) -> Filter {
    while v.len() > 1 {
        let mut next = Vec::with_capacity(v.len().div_ceil(2));
        let mut it = v.into_iter();
        while let Some(a) = it.next() {
            next.push(match it.next() {
                Some(b) if and => a & b,
                Some(b) => a | b,
                None => a,
            });
        }
        v = next;
    }
    v.pop().unwrap_or_else(|| if and { Filter::all() } else { !Filter::all() })
}

fn compile(e: &Expr) -> Filter {
    match e {
        Expr::All | Expr::Time { .. } => Filter::all(),
        Expr::Nothing => !Filter::all(),
        Expr::And(v) => balance(v.iter().map(compile).collect(), true),
        Expr::Or(v) => balance(v.iter().map(compile).collect(), false),
        Expr::Not(e) => !compile(e),
        Expr::Text(t) => text(t),
        Expr::Phrase(t) => phrase(t),
        Expr::Source(s) => source_is(s),
        Expr::Level(lo, hi) => match (*lo, *hi) {
            (lo, hi) if lo > hi => !Filter::all(),
            (0, u8::MAX) => Filter::all(),
            (lo, hi) if lo == hi => severity_is(lo),
            (lo, u8::MAX) => severity_at_least(lo),
            (0, hi) => severity_at_most(hi),
            (lo, hi) => severity_at_least(lo) & severity_at_most(hi),
        },
        Expr::Field(key, cond) => {
            let f = field(key.as_slice());
            match cond {
                Cond::Cmp(op, v) => {
                    let v = v.value();
                    match op {
                        Op::Eq => f.eq(v),
                        Op::Ne => f.ne(v),
                        Op::Lt => f.lt(v),
                        Op::Le => f.le(v),
                        Op::Gt => f.gt(v),
                        Op::Ge | Op::Prefix | Op::Contains => f.ge(v),
                    }
                }
                Cond::In(vals) => balance(vals.iter().map(|v| f.eq(v.value())).collect(), false),
                Cond::Between(lo, hi) => f.between(lo.value(), hi.value()),
                Cond::Exists => f.exists(),
                Cond::Missing => f.missing(),
                Cond::Prefix(p) => f.starts_with(p),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration("15m"), Some(15 * 60 * NANOS_PER_SEC));
        assert_eq!(duration("1h30m"), Some(5400 * NANOS_PER_SEC));
        assert_eq!(duration("500ms"), Some(500_000_000));
        assert_eq!(duration("2µs"), Some(2_000));
        assert_eq!(duration("1"), None);
        assert_eq!(duration("m"), None);
        assert_eq!(duration("1x"), None);
        assert_eq!(duration("99999999999w"), None);
    }

    #[test]
    fn timestamps() {
        assert_eq!(timestamp("1970-01-01"), Some(0));
        assert_eq!(timestamp("1970-01-02T00:00:01Z"), Some(86_401 * NANOS_PER_SEC));
        assert_eq!(timestamp("2026-12-21T09:07:55Z"), Some(1_797_844_075 * NANOS_PER_SEC));
        assert_eq!(timestamp("2026-12-21T16:07:55+07:00"), timestamp("2026-12-21T09:07:55Z"));
        assert_eq!(timestamp("2026-12-21T09:07:55.25Z"), Some(1_797_844_075 * NANOS_PER_SEC + 250_000_000));
        assert_eq!(timestamp("2024-02-29"), Some(1_709_164_800 * NANOS_PER_SEC));
        assert_eq!(timestamp("2023-02-29"), None);
        assert_eq!(timestamp("1969-12-31"), None);
        assert_eq!(timestamp("2026-13-01"), None);
        assert_eq!(timestamp("2026-12-01T25:00"), None);
        assert_eq!(timestamp("2026-12-01X"), None);
        assert_eq!(timestamp("9999-12-31"), None);
    }
}
