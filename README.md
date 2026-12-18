# TalusDB

An embedded storage engine for log data, written in Rust. It uses LSM-tree ideas
from Pebble and RocksDB, specialized for append-only, time-ordered log records
at the scale of billions of records.

Status: design phase. See [docs/DESIGN.md](docs/DESIGN.md).
