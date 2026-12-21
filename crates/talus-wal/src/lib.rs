//! Segmented write-ahead log with group commit (DESIGN.md 5.2).
//!
//! # Format
//!
//! The log is a directory of segment files named `<number>.wal`, each
//! preallocated to a fixed size:
//!
//! ```text
//! segment header (32 bytes):
//!   magic "TWAL" | version u8 | pad 3 | segment number u64 | reserved 12 | crc32c u32
//! records, back to back:
//!   payload length u32 (never 0) | crc32c u32 | payload
//! ```
//!
//! A record's checksum covers the segment number, the length and the payload.
//! Seeding it with the segment number means bytes left over from a recycled
//! file's previous life can never pass as records of the new segment, so
//! segments can be reused without zeroing them.
//!
//! # Durability and group commit
//!
//! Writers call [`Wal::append`] concurrently. Records are copied into a shared
//! buffer; one waiting writer becomes the leader, writes the whole buffer with
//! one positioned write and, if any writer asked for it, one `fdatasync`.
//! Writers that arrive while the leader is busy are carried by the next leader,
//! so thousands of records share one sync under load.
//!
//! After any write or sync error the log stops accepting writes (an fsync
//! error means unsynced data may be lost, so retrying is not safe); reopen it
//! and replay instead.
//!
//! # Recovery
//!
//! [`replay`] reads segments in order and stops reading a segment at its first
//! record that is truncated or fails its checksum. Rotation syncs a segment
//! before the next one is used, so only the tail of the last segment can be
//! torn by a crash.

#![forbid(unsafe_code)]

mod error;
mod format;
mod replay;
mod tail;
mod writer;

pub use error::{Error, Result};
pub use format::{HEADER_LEN, RECORD_HEADER_LEN};
pub use replay::{ReplayStats, replay};
pub use tail::{Tail, TailRead};
pub use writer::{Durability, Lsn, Options, Stats, Wal};
