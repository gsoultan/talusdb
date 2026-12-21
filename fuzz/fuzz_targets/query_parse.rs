//! The text query language: parsing any input never panics or hangs, and
//! whatever parses gives a filter within the depth limit that every part of
//! the query API accepts.
#![no_main]

use libfuzzer_sys::fuzz_target;
use talus::{parse_query, parse_query_at};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let without_clock = parse_query(s);
    let Ok(q) = parse_query_at(s, 1_800_000_000_000_000_000) else {
        // A query that needs no clock fails the same way with one.
        assert!(without_clock.is_err(), "{s:?}");
        return;
    };
    if let Ok(q2) = &without_clock {
        assert_eq!(q2.filter, q.filter, "{s:?}");
    }
    let _ = format!("{:?}", q.query());
    if let Some(a) = q.aggregate() {
        assert_eq!(a.query, q.query());
    }
    assert_eq!(parse_query_at(s, 1_800_000_000_000_000_000).ok(), Some(q), "{s:?}");
});
