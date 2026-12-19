//! Error type shared by all decoders and encoders.

use core::fmt;

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Everything that can go wrong while encoding or decoding.
///
/// The type is `Copy` so hot paths never format strings or allocate to report
/// an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input ended early or a length/offset points outside the input.
    Corrupt(&'static str),
    /// A CRC32C checksum did not match.
    Checksum,
    /// The data was written by an unknown format version.
    UnsupportedVersion(u8),
    /// A value exceeds a format limit (for example more than `u32::MAX` rows).
    TooLarge(&'static str),
    /// Rows were not in non-decreasing timestamp order.
    Unsorted,
    /// A compression library reported an error.
    Compression,
    /// The underlying writer failed.
    Io(std::io::ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Corrupt(what) => write!(f, "corrupt data: {what}"),
            Error::Checksum => f.write_str("checksum mismatch"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported format version {v}"),
            Error::TooLarge(what) => write!(f, "value too large: {what}"),
            Error::Unsorted => f.write_str("rows are not sorted by timestamp"),
            Error::Compression => f.write_str("compression error"),
            Error::Io(kind) => write!(f, "i/o error: {kind}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.kind())
    }
}
