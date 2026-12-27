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
    /// What it means if a file is not there.
    missing: Error,
    open: Mutex<Vec<Arc<Handle<E::File>>>>,
    /// Counts opens: precise enough to tell old uses from new ones, and
    /// using an open handle only reads it.
    clock: AtomicU64,
}

impl<E: Env> Handles<E> {
    pub fn new(env: E, limit: usize, missing: Error) -> Arc<Self> {
        Arc::new(Self { env, limit: limit.max(1), missing, open: Mutex::default(), clock: AtomicU64::new(0) })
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
                Err(e) => {
                    // Pinned and deleted since the look above: the handle
                    // was opened before the file went.
                    if let Some(f) = &*lock(&h.file) {
                        return Ok(Arc::clone(f));
                    }
                    if e.kind() == std::io::ErrorKind::NotFound {
                        return Err(self.missing);
                    }
                    return Err(e.into());
                }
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

    /// Undoes [`Handles::pin`]: `h` is closed like any other once more than
    /// the limit are open.
    pub fn unpin(&self, h: &Arc<Handle<E::File>>) {
        let mut open = lock(&self.open);
        if lock(&h.file).is_some() && !open.iter().any(|o| Arc::ptr_eq(o, h)) {
            while open.len() >= self.limit {
                close_oldest(&mut open);
            }
            open.push(Arc::clone(h));
        }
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io;
    use std::path::Path;

    use talus_env::{File, SimEnv};

    use super::*;

    type Hook = Box<dyn FnOnce() + Send>;

    /// Runs `hook` once, just before a file is opened.
    #[derive(Clone)]
    struct Paused {
        env: SimEnv,
        hook: Arc<Mutex<Option<Hook>>>,
    }

    impl Env for Paused {
        type File = <SimEnv as Env>::File;
        type Lock = <SimEnv as Env>::Lock;

        fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Self::File> {
            let hook = lock(&self.hook).take();
            if let Some(hook) = hook {
                hook();
            }
            self.env.open(path, mode)
        }
        fn lock(&self, path: &Path) -> io::Result<Self::Lock> {
            self.env.lock(path)
        }
        fn remove(&self, path: &Path) -> io::Result<()> {
            self.env.remove(path)
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.env.rename(from, to)
        }
        fn create_dir_all(&self, path: &Path) -> io::Result<()> {
            self.env.create_dir_all(path)
        }
        fn sync_dir(&self, dir: &Path) -> io::Result<()> {
            self.env.sync_dir(dir)
        }
        fn list(&self, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
            self.env.list(dir, out)
        }
        fn exists(&self, path: &Path) -> bool {
            self.env.exists(path)
        }
        fn now_nanos(&self) -> u64 {
            self.env.now_nanos()
        }
    }

    #[test]
    fn a_file_deleted_while_being_opened_stays_readable() {
        let env = Paused { env: SimEnv::new(1), hook: Arc::default() };
        env.create_dir_all(Path::new("/d")).unwrap();
        let path = PathBuf::from("/d/a");
        env.open(&path, OpenMode::CreateNew).unwrap().write_all_at(b"rows", 0).unwrap();
        env.sync_dir(Path::new("/d")).unwrap();

        let handles = Handles::new(env.clone(), 1, Error::Stale);
        let h = handles.handle(path.clone());
        // A reader finds the handle closed; before it opens the file,
        // compaction replaces and deletes that file.
        let (hs, h2, e) = (Arc::clone(&handles), Arc::clone(&h), env.clone());
        *lock(&env.hook) = Some(Box::new(move || {
            hs.pin(&h2).unwrap();
            e.remove(&path).unwrap();
        }));
        let f = handles.file(&h).unwrap();
        let mut got = [0; 4];
        f.read_exact_at(&mut got, 0).unwrap();
        assert_eq!(&got, b"rows");
    }
}
