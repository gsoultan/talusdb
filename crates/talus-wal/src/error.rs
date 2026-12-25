//! Error type.

use core::fmt;
use std::io;

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Write-ahead log errors. `Copy`, so reporting one never allocates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An I/O operation failed. From an append or flush: the disk is full,
    /// and the log carries on once there is space.
    Io(io::ErrorKind),
    /// A previous write or sync failed; the log accepts no more writes.
    Poisoned(io::ErrorKind),
    /// A record is empty or larger than a segment can hold.
    BadRecordSize,
    /// The log was closed.
    Closed,
    /// A segment header is damaged or from an unknown version.
    Corrupt(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(k) => write!(f, "wal i/o error: {k}"),
            Error::Poisoned(k) => {
                write!(f, "wal stopped after an earlier i/o error ({k}); reopen and replay")
            }
            Error::BadRecordSize => f.write_str("wal record is empty or larger than a segment"),
            Error::Closed => f.write_str("wal is closed"),
            Error::Corrupt(what) => write!(f, "wal segment is corrupt: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e.kind())
    }
}
