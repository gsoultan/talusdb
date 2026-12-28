//! On-disk encodings for TalusDB (see `docs/DESIGN.md`, section 7).
//!
//! This crate does no I/O. Encoders append to caller-owned `Vec<u8>` buffers
//! and decoders read from byte slices into caller-owned, reusable buffers, so
//! after warm-up nothing here allocates.
//!
//! Every decoder validates lengths and offsets before use and returns
//! [`Error`] on bad input; no code path panics.

#![forbid(unsafe_code)]

pub mod bitpack;
pub mod block;
pub mod bytescol;
pub mod colmap;
pub mod cursor;
pub mod dict;
pub mod error;
pub mod fields;
pub mod file;
pub mod fuse;
pub mod intcol;
pub mod lookup;
mod runs;
pub mod summary;
pub mod tables;
pub mod template;
pub mod textindex;
pub mod tscol;
pub mod varint;

pub use block::{BlockBuilder, BlockMeta, DecodedBlock, Row};
pub use bytescol::{Codec, Codecs};
pub use error::{Error, Result};
pub use file::{FileMeta, FileReader, FileWriter, IndexEntry};
pub use tables::{FileTables, Tables};
