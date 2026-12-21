//! Shipping TalusDB logs from a node to a hub (DESIGN.md 13.5).
//!
//! A node's engine tails its own write-ahead log and sends the records,
//! byte for byte, to a hub over the protocol in [`proto`]. The hub stores
//! them and acknowledges a position per shard; the node keeps log segments
//! until they are both flushed and acknowledged, so a restart or reconnect
//! resumes exactly where it stopped.
//!
//! This crate has no engine dependency: it holds the wire format, the
//! [`Shipper`] trait the engine drives, and [`TcpShipper`]. The hub side
//! lives in `talus-hub`.

#![forbid(unsafe_code)]

mod client;
pub mod proto;

pub use client::{Shipper, TcpShipper, parse_hub_addr};
pub use proto::{ErrorCode, Frames, Message};
pub use talus_wal::Lsn;
