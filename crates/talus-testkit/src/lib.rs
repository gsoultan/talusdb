//! Test helpers for TalusDB.
//!
//! * [`CountingAllocator`]: a global allocator wrapper that counts
//!   allocations, used to prove hot paths allocate nothing (DESIGN.md 10).
//! * [`LogGen`]: a seeded generator of realistic log lines for tests and
//!   benchmarks.

// The allocator wrapper must implement the unsafe `GlobalAlloc` trait.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Wraps the system allocator and counts allocations while enabled.
///
/// ```ignore
/// #[global_allocator]
/// static ALLOC: CountingAllocator = CountingAllocator::new();
/// ```
#[derive(Debug)]
pub struct CountingAllocator {
    enabled: AtomicBool,
    allocs: AtomicU64,
}

impl CountingAllocator {
    /// Creates a disabled counter.
    pub const fn new() -> Self {
        Self { enabled: AtomicBool::new(false), allocs: AtomicU64::new(0) }
    }

    /// Runs `f` and returns how many allocations (including reallocations)
    /// happened while it ran, on any thread.
    pub fn count<R>(&self, f: impl FnOnce() -> R) -> (R, u64) {
        self.allocs.store(0, Ordering::SeqCst);
        self.enabled.store(true, Ordering::SeqCst);
        let r = f();
        self.enabled.store(false, Ordering::SeqCst);
        (r, self.allocs.load(Ordering::SeqCst))
    }

    fn note(&self) {
        if self.enabled.load(Ordering::Relaxed) {
            self.allocs.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Default for CountingAllocator {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: every method forwards to `System` with the caller's arguments
// unchanged, so `System`'s guarantees carry over.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.note();
        // SAFETY: forwarded unchanged; the caller upholds `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.note();
        // SAFETY: as above.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        self.note();
        // SAFETY: as above.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Small, fast, seeded PRNG (SplitMix64). Deterministic for a given seed.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// Creates a generator from a seed.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Next random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform value in `0..n` (`n > 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    /// True with probability `p` (0.0–1.0).
    pub fn chance(&mut self, p: f64) -> bool {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64 <= p
    }
}

/// One generated log record.
#[derive(Debug, Clone, Copy)]
pub struct GenRecord {
    /// Nanoseconds since the epoch.
    pub ts: u64,
    /// Source id.
    pub source: u32,
    /// Severity, 1 (trace) to 6 (fatal).
    pub severity: u8,
}

/// Generates realistic, template-shaped log lines (nginx access logs, app
/// events, errors) at a steady rate with jitter.
#[derive(Debug, Clone)]
pub struct LogGen {
    rng: Rng,
    ts: u64,
    sources: u32,
}

const PATHS: &[&str] =
    &["/api/v1/orders", "/api/v1/users", "/health", "/api/v2/search", "/login", "/static/app.js"];
const METHODS: &[&str] = &["GET", "GET", "GET", "POST", "PUT", "DELETE"];
const STATUS: &[u16] = &[200, 200, 200, 200, 201, 204, 301, 404, 500, 503];

impl LogGen {
    /// Creates a generator; `sources` distinct source ids are used.
    pub fn new(seed: u64, sources: u32) -> Self {
        Self { rng: Rng::new(seed), ts: 1_766_000_000_000_000_000, sources: sources.max(1) }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        items.get(self.rng.below(items.len() as u64) as usize)
    }

    /// Writes the next line into `out` (cleared first) and returns its record.
    pub fn next_into(&mut self, out: &mut Vec<u8>) -> GenRecord {
        use std::io::Write;
        out.clear();
        self.ts += 50_000 + self.rng.below(100_000);
        let source = self.rng.below(u64::from(self.sources)) as u32;
        let kind = self.rng.below(10);
        let severity;
        let _ = if kind < 7 {
            severity = 3;
            let m = self.pick(METHODS).copied().unwrap_or("GET");
            let p = self.pick(PATHS).copied().unwrap_or("/");
            let s = self.pick(STATUS).copied().unwrap_or(200);
            let ip = self.rng.below(256);
            let bytes = self.rng.below(50_000);
            let ms = self.rng.below(900);
            write!(out, "10.0.{}.{ip} - - \"{m} {p} HTTP/1.1\" {s} {bytes} {ms}ms", ip % 16)
        } else if kind < 9 {
            severity = 3;
            let user = self.rng.below(100_000);
            let order = self.rng.next_u64() >> 16;
            write!(
                out,
                "order {order:x} created for user {user} total={}.{:02}",
                self.rng.below(500),
                self.rng.below(100)
            )
        } else {
            severity = 5;
            let req = self.rng.next_u64();
            write!(
                out,
                "ERROR timeout after 30000ms calling payments-svc request_id={req:016x} attempt={}",
                self.rng.below(3) + 1
            )
        };
        GenRecord { ts: self.ts, source, severity }
    }
}
