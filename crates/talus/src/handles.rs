//! Open file handles of data files, at most a set number at a time: a
//! database may have many more files than a process may have open.

use core::sync::atomic::{AtomicU64, Ordering};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use talus_env::{Env, OpenMode};

use crate::db::lock;
use crate::error::{Error, Result};

/// One data file's handle, opened when first needed.
#[derive(Debug)]
pub(crate) struct Handle<F> {
    path: PathBuf,
    file: Mutex<Option<Arc<F>>>,
    /// [`Handles::clock`] when last used.
    used: AtomicU64,
}

/// Every handle open now. Lock order: `open`, then a handle's `file`.
#[derive(Debug)]
pub(crate) struct Handles<E: Env> {
    env: E,
    limit: usize,
    open: Mutex<Vec<Arc<Handle<E::File>>>>,
    /// Counts opens: precise enough to tell old uses from new ones, and
    /// using an open handle only reads it.
    clock: AtomicU64,
}

impl<E: Env> Handles<E> {
    pub fn new(env: E, limit: usize) -> Arc<Self> {
        Arc::new(Self { env, limit: limit.max(1), open: Mutex::default(), clock: AtomicU64::new(0) })
    }

    /// A handle for `path`, not opened yet.
    pub fn handle(&self, path: PathBuf) -> Arc<Handle<E::File>> {
        Arc::new(Handle { path, file: Mutex::new(None), used: AtomicU64::new(0) })
    }

    /// The open file of `h`. It stays usable while the caller holds it,
    /// even if the handle is closed here meanwhile.
    pub fn file(&self, h: &Arc<Handle<E::File>>) -> Result<Arc<E::File>> {
        if let Some(f) = &*lock(&h.file) {
            h.used.store(self.clock.load(Ordering::Relaxed), Ordering::Relaxed);
            return Ok(Arc::clone(f));
        }
        let f = loop {
            match self.env.open(&h.path, OpenMode::Read) {
                Ok(f) => break Arc::new(f),
                // The process is out of handles: give up some of ours.
                Err(e) if out_of_handles(&e) && self.close_half() => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Error::Corrupt("data file is missing"));
                }
                Err(e) => return Err(e.into()),
            }
        };
        let mut open = lock(&self.open);
        {
            let mut slot = lock(&h.file);
            if let Some(f) = &*slot {
                // Another thread was faster.
                return Ok(Arc::clone(f));
            }
            *slot = Some(Arc::clone(&f));
        }
        h.used.store(self.clock.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
        while open.len() >= self.limit {
            close_oldest(&mut open);
        }
        open.push(Arc::clone(h));
        Ok(f)
    }

    /// Opens `h` and keeps it open until its data file is dropped: the file
    /// is about to be deleted, and could not be opened again.
    pub fn pin(&self, h: &Arc<Handle<E::File>>) -> Result<()> {
        let f = self.file(h)?;
        let mut open = lock(&self.open);
        open.retain(|o| !Arc::ptr_eq(o, h));
        *lock(&h.file) = Some(f);
        Ok(())
    }

    /// Drops `h` from the list; its file closes with it.
    pub fn forget(&self, h: &Arc<Handle<E::File>>) {
        lock(&self.open).retain(|o| !Arc::ptr_eq(o, h));
    }

    fn close_half(&self) -> bool {
        let mut open = lock(&self.open);
        let n = open.len().div_ceil(2);
        for _ in 0..n {
            close_oldest(&mut open);
        }
        n > 0
    }
}

fn close_oldest<F>(open: &mut Vec<Arc<Handle<F>>>) {
    let oldest = open.iter().enumerate().min_by_key(|(_, h)| h.used.load(Ordering::Relaxed));
    if let Some((i, _)) = oldest {
        *lock(&open.swap_remove(i).file) = None;
    }
}

/// Whether the process or the system has no file handles left (`EMFILE`,
/// `ENFILE`; `ERROR_TOO_MANY_OPEN_FILES` on Windows).
fn out_of_handles(e: &std::io::Error) -> bool {
    match e.raw_os_error() {
        Some(23 | 24) => cfg!(unix),
        Some(4) => cfg!(windows),
        _ => false,
    }
}
