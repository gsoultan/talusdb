//! TalusDB: an embedded, append-only database for logs and time series.
//!
//! ```no_run
//! use talus::{Query, Talus, WriteBatch};
//!
//! # fn main() -> talus::Result<()> {
//! let db = Talus::open("/var/lib/myapp/logs")?;
//! let mut batch = WriteBatch::new();
//! batch.push(1_766_000_000_000_000_000, b"web-1", 3, b"GET /health 200")?;
//! db.write(&batch)?;
//!
//! let mut scanner = db.scanner();
//! db.scan(&Query::all().source(b"web-1"), &mut scanner, |row| {
//!     println!("{} {}", row.ts, String::from_utf8_lossy(row.body));
//!     true
//! })?;
//! db.close()
//! # }
//! ```
//!
//! While one program has the database open, others can query it with a
//! [`Reader`].
//!
//! # How a write works (DESIGN.md 5)
//!
//! Each writing thread is mapped to a shard. Under the shard's lock the batch
//! is appended to the shard's write-ahead log buffer and copied into the
//! shard's in-memory buffer, where scans see it at once; then, outside the
//! lock, the log is written or synced as [`Options::durability`] says, shared
//! with other writers of the shard (group commit). A full buffer is handed to
//! the shard's flusher thread, which sorts it by time, writes a data file,
//! records it in the manifest and recycles the buffer and old log segments.
//!
//! # Recovery
//!
//! On open the manifest says which data files are live and, per shard, where
//! in the log rows not yet in data files begin. Those log records are
//! replayed into memory. Data files left by an interrupted flush are deleted.

#![forbid(unsafe_code)]

mod agg;
mod arena;
mod batch;
mod compact;
mod datafile;
mod db;
mod error;
mod filter;
mod handles;
mod manifest;
mod ql;
mod reader;
mod scan;
pub mod sync;

pub use agg::{AggStats, Aggregate, Aggregator, Bucket, GroupBy, Key, MAX_BUCKETS};
pub use batch::{MAX_BODY, MAX_FIELDS, MAX_FIELDS_BYTES, MAX_SOURCE, WriteBatch};
pub use db::{DamagedFile, DropStats, Health, Options, Stats, Talus};
pub use error::{Error, Result};
pub use filter::{
    FieldRef, Filter, MAX_DEPTH, field, phrase, severity_at_least, severity_at_most, severity_is, source_in,
    source_is, text,
};
pub use ql::{MAX_QUERY_LEN, ParseError, TextAggregate, TextQuery, parse_query, parse_query_at};
pub use reader::{ReadOptions, Reader};
pub use scan::{FieldIter, Fields, Query, Row, ScanStats, Scanner};
pub use talus_env::{Env, Faults, RealEnv, SimEnv};
pub use talus_format::Codec;
pub use talus_format::fields::Value;
/// The wire protocol and transport hub sync uses (`talus-ship`).
pub use talus_ship as ship;
pub use talus_wal::{Durability, Lsn, Options as WalOptions};
