//! Error type.

use core::fmt;
use std::io;

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Engine errors. `Copy`, so reporting one never allocates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A file or directory operation failed.
    Io(io::ErrorKind),
    /// The write-ahead log failed.
    Wal(talus_wal::Error),
    /// Encoding or decoding a data file failed.
    Format(talus_format::Error),
    /// Stored data is damaged.
    Corrupt(&'static str),
    /// A value is over a limit (for example a source name over 64 KiB).
    TooLarge(&'static str),
    /// A batch is larger than one in-memory buffer or log segment can hold.
    BatchTooLarge,
    /// An [`crate::Options`] value is out of range.
    InvalidOptions(&'static str),
    /// A query or aggregation is malformed or asks for too much.
    InvalidQuery(&'static str),
    /// The database folder is already open, in this process or another. A
    /// [`crate::Reader`] can still query it.
    Locked,
    /// The database is closed.
    Closed,
    /// A [`crate::Reader`]'s view is out of date: the program writing the
    /// database has since deleted a data file it needs. Call
    /// [`crate::Reader::refresh`] and repeat the query.
    Stale,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(k) => write!(f, "i/o error: {k}"),
            Error::Wal(e) => write!(f, "write-ahead log: {e}"),
            Error::Format(e) => write!(f, "data file: {e}"),
            Error::Corrupt(what) => write!(f, "corrupt data: {what}"),
            Error::TooLarge(what) => write!(f, "value too large: {what}"),
            Error::BatchTooLarge => f.write_str("batch is larger than an in-memory buffer or log segment"),
            Error::InvalidOptions(what) => write!(f, "invalid option: {what}"),
            Error::InvalidQuery(what) => write!(f, "invalid query: {what}"),
            Error::Locked => f.write_str("database is already open (in this process or another)"),
            Error::Closed => f.write_str("database is closed"),
            Error::Stale => f.write_str("the view is out of date: refresh it and repeat the query"),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// True if the disk is full (or over a quota). The database keeps
    /// answering queries and accepts writes again once there is space.
    pub fn is_disk_full(&self) -> bool {
        match *self {
            Error::Io(k)
            | Error::Wal(talus_wal::Error::Io(k))
            | Error::Format(talus_format::Error::Io(k)) => talus_env::is_full(k),
            _ => false,
        }
    }

    /// True if stored bytes are not what was written: a failed checksum, a
    /// value no writer produces, or a file cut short. Not true for a file
    /// of a newer format version, nor for a read the system refused.
    pub fn is_damage(&self) -> bool {
        use talus_format::Error as F;
        match *self {
            Error::Corrupt(_) => true,
            Error::Io(k) | Error::Format(F::Io(k)) => k == io::ErrorKind::UnexpectedEof,
            Error::Format(F::UnsupportedVersion(_)) => false,
            Error::Format(_) => true,
            _ => false,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e.kind())
    }
}

impl From<talus_wal::Error> for Error {
    fn from(e: talus_wal::Error) -> Self {
        match e {
            // Not the log's fault and not fatal: one error for a full disk.
            talus_wal::Error::Io(k) if talus_env::is_full(k) => Error::Io(k),
            e => Error::Wal(e),
        }
    }
}

impl From<talus_format::Error> for Error {
    fn from(e: talus_format::Error) -> Self {
        Error::Format(e)
    }
}
