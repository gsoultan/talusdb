//! Platform layer for TalusDB (DESIGN.md 11.6, ARCHITECTURE.md 2).
//!
//! Every file and clock operation in the engine goes through [`Env`]. Two
//! implementations exist:
//!
//! * [`RealEnv`]: the operating system (positioned reads and writes,
//!   `fdatasync`).
//! * [`SimEnv`]: an in-memory, deterministic simulation that can inject I/O
//!   errors, full disks and crashes that lose or tear unsynced writes. Tests
//!   run the whole engine on it from a random seed, and any failing seed
//!   replays exactly.

#![forbid(unsafe_code)]

mod real;
mod sim;

pub use real::{RealEnv, RealLock};
pub use sim::{Faults, SimEnv, SimFile, SimLock};

use std::io;
use std::path::{Path, PathBuf};

/// Whether an error means "no space right now" (disk full, or over a quota):
/// a failed write that may succeed later, once space is freed.
pub fn is_full(kind: io::ErrorKind) -> bool {
    matches!(kind, io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded)
}

/// How to open a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    /// Read an existing file.
    Read,
    /// Read and write an existing file.
    ReadWrite,
    /// Create a new file (fails if it exists), read and write.
    CreateNew,
}

/// A file opened through an [`Env`]. All I/O is positioned, so a file can be
/// shared between threads without a cursor.
pub trait File: Send + Sync {
    /// Reads up to `buf.len()` bytes at `offset`; returns bytes read (0 at end).
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;

    /// Reads exactly `buf.len()` bytes at `offset`.
    fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read_at(buf, offset)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf = buf.get_mut(n..).unwrap_or_default();
            offset += n as u64;
        }
        Ok(())
    }

    /// Says that `len` bytes at `offset` will be read soon, so that the
    /// system can fetch them meanwhile. Only a hint: does not wait, cannot
    /// fail, and does nothing by default.
    fn will_read(&self, _offset: u64, _len: u64) {}

    /// Writes all of `buf` at `offset`.
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;

    /// Makes written data durable (`fdatasync`).
    fn sync_data(&self) -> io::Result<()>;

    /// Current length in bytes.
    fn len(&self) -> io::Result<u64>;

    /// True if the file is empty.
    fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Truncates or extends the file.
    fn set_len(&self, len: u64) -> io::Result<()>;
}

/// Files, directories and time.
pub trait Env: Send + Sync + 'static {
    /// File handle type.
    type File: File + 'static;
    /// An exclusive lock, held until it is dropped.
    type Lock: Send + Sync + 'static;

    /// Takes the exclusive lock on `path`, creating the file if needed.
    /// Fails at once with [`io::ErrorKind::WouldBlock`] if anyone holds it,
    /// in this process or another. The lock goes away when the returned value
    /// is dropped or the process ends, however it ends, so a crash never
    /// leaves a stale lock behind.
    fn lock(&self, path: &Path) -> io::Result<Self::Lock>;

    /// Opens a file.
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Self::File>;

    /// Removes a file.
    fn remove(&self, path: &Path) -> io::Result<()>;

    /// Atomically renames a file, replacing `to` if it exists.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;

    /// Creates a directory and its parents.
    fn create_dir_all(&self, path: &Path) -> io::Result<()>;

    /// Makes creates, renames and removes inside `dir` durable.
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;

    /// Appends the paths of the files directly inside `dir` to `out`.
    fn list(&self, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()>;

    /// True if a file exists at `path`.
    fn exists(&self, path: &Path) -> bool;

    /// Wall-clock time in nanoseconds since the Unix epoch.
    fn now_nanos(&self) -> u64;
}
