//! Reading the log back after a restart.

use std::path::Path;

use talus_env::{Env, File, OpenMode};

use crate::error::{Error, Result};
use crate::format::{self, HEADER_LEN, RECORD_HEADER_LEN};
use crate::writer::{Lsn, scan_dir, segment_end};

/// What a replay found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayStats {
    /// Segments read.
    pub segments: u64,
    /// Records passed to the callback.
    pub records: u64,
    /// Payload bytes passed to the callback.
    pub bytes: u64,
    /// Position just after the last valid record.
    pub end: Lsn,
}

/// Calls `f` for every record at or after `from`, in order. `buf` is reused
/// to hold one segment at a time.
///
/// A segment is read up to its first invalid record (end of data, torn write
/// or checksum mismatch). If the newest segment's header is invalid (a crash
/// while it was being created) it is treated as empty; an invalid header on
/// any other segment is reported as corruption. A newest segment started
/// before the one ahead of it was synced is left out if a power loss cut that
/// one short: what is read is always all that was appended up to some point.
pub fn replay<E: Env>(
    env: &E,
    dir: &Path,
    from: Lsn,
    buf: &mut Vec<u8>,
    mut f: impl FnMut(Lsn, &[u8]) -> Result<()>,
) -> Result<ReplayStats> {
    let mut stats = ReplayStats { end: from, ..ReplayStats::default() };
    let found = match scan_dir(env, dir) {
        Ok(found) => found,
        Err(Error::Io(std::io::ErrorKind::NotFound)) => return Ok(stats),
        Err(e) => return Err(e),
    };
    let newest = found.newest();
    // Where the last segment read ended.
    let mut before = None;
    for seg in found.all().filter(|&s| s >= from.segment) {
        if let Some((n, end)) = found.provisional
            && n == seg
            && found.segments.contains(&(n - 1))
        {
            let got = match before {
                Some((s, e)) if s == n - 1 => e,
                _ => segment_end(env, dir, n - 1)?,
            };
            if got < end {
                break;
            }
        }
        let file = env.open(&found.path(dir, seg), OpenMode::Read)?;
        let len = usize::try_from(file.len()?).map_err(|_| Error::Corrupt("segment too large"))?;
        buf.clear();
        buf.resize(len, 0);
        file.read_exact_at(buf, 0)?;
        stats.segments += 1;
        if format::check_header(buf, seg).is_err() {
            if Some(seg) == newest {
                break;
            }
            return Err(Error::Corrupt("segment header"));
        }
        let mut off = HEADER_LEN;
        while let Some(payload) = buf.get(off..).and_then(|rest| format::get_record(rest, seg)) {
            let lsn = Lsn { segment: seg, offset: off as u64 };
            let next = off + RECORD_HEADER_LEN + payload.len();
            if lsn >= from {
                f(lsn, payload)?;
                stats.records += 1;
                stats.bytes += payload.len() as u64;
            }
            stats.end = Lsn { segment: seg, offset: next as u64 };
            off = next;
        }
        before = Some((seg, off as u64));
    }
    Ok(stats)
}
