//! Name tables and origin stored in every data file, so files are
//! self-describing.
//!
//! Source, field-key and template ids are interned per database. A file
//! carries the names of every id it uses, plus the node and sequence number it
//! came from. A hub that collects files from many nodes can then adopt a file
//! as is: it maps the file's ids to its own once per file (see
//! [`build_remap`]) and applies the map when reading, without decoding or
//! re-encoding the file.
//!
//! ```text
//! version u8 (1)
//! origin:  node_len varint | node bytes | file_seq varint
//! sources, fields, templates — each:
//!          count varint | (id varint, strictly increasing | len varint | bytes)*
//! ```

use crate::cursor::Cursor;
use crate::error::{Error, Result};
use crate::varint;

const VERSION: u8 = 1;
/// Longest name allowed in a table.
pub const MAX_NAME: usize = 64 << 10;
/// Largest id [`build_remap`] accepts (bounds the remap array).
pub const MAX_REMAP_ID: u32 = 1 << 24;

/// One id-to-name table, as `(id, name)` pairs sorted by id.
pub type Names<'a> = &'a [(u32, &'a [u8])];

/// What a writer records about a file's names and origin.
#[derive(Debug, Clone, Copy, Default)]
pub struct FileTables<'a> {
    /// Id of the node that wrote the file (empty if unknown).
    pub node: &'a [u8],
    /// The node's sequence number for this file.
    pub file_seq: u64,
    /// Source ids used in the file and their names.
    pub sources: Names<'a>,
    /// Field key ids and names.
    pub fields: Names<'a>,
    /// Log template ids and their template text.
    pub templates: Names<'a>,
}

fn put_names(out: &mut Vec<u8>, names: Names<'_>) -> Result<()> {
    varint::put_u64(out, names.len() as u64);
    let mut prev: Option<u32> = None;
    for &(id, name) in names {
        if prev.is_some_and(|p| id <= p) {
            return Err(Error::Unsorted);
        }
        if name.len() > MAX_NAME {
            return Err(Error::TooLarge("name"));
        }
        prev = Some(id);
        varint::put_u64(out, u64::from(id));
        varint::put_u64(out, name.len() as u64);
        out.extend_from_slice(name);
    }
    Ok(())
}

/// Appends the encoded tables to `out`.
pub fn encode(t: &FileTables<'_>, out: &mut Vec<u8>) -> Result<()> {
    if t.node.len() > MAX_NAME {
        return Err(Error::TooLarge("node id"));
    }
    out.push(VERSION);
    varint::put_u64(out, t.node.len() as u64);
    out.extend_from_slice(t.node);
    varint::put_u64(out, t.file_seq);
    put_names(out, t.sources)?;
    put_names(out, t.fields)?;
    put_names(out, t.templates)?;
    Ok(())
}

/// One decoded table: iterate it with [`NameTable::iter`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NameTable<'a> {
    count: usize,
    bytes: &'a [u8],
}

impl<'a> NameTable<'a> {
    /// Number of entries.
    pub fn len(&self) -> usize {
        self.count
    }

    /// True when the table is empty.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// `(id, name)` pairs in increasing id order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &'a [u8])> + 'a {
        let mut c = Cursor::new(self.bytes);
        // Validated when parsed, so errors cannot occur here; stop if they do.
        (0..self.count).map_while(move |_| {
            let id = u32::try_from(c.varint().ok()?).ok()?;
            let len = c.varint_len(MAX_NAME).ok()?;
            Some((id, c.bytes(len).ok()?))
        })
    }

    /// Name of `id`. A linear scan: tables are read once per file, and hot
    /// paths use [`build_remap`] instead.
    pub fn get(&self, id: u32) -> Option<&'a [u8]> {
        self.iter().find(|&(i, _)| i == id).map(|(_, n)| n)
    }

    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let start = c.remaining();
        let count = c.varint_len(start.len())?;
        let body = c.remaining();
        let mut prev: Option<u32> = None;
        for _ in 0..count {
            let id = u32::try_from(c.varint()?).map_err(|_| Error::Corrupt("table id above u32"))?;
            if prev.is_some_and(|p| id <= p) {
                return Err(Error::Corrupt("table ids not increasing"));
            }
            prev = Some(id);
            let len = c.varint_len(MAX_NAME)?;
            c.bytes(len)?;
        }
        let used = body.len() - c.remaining().len();
        Ok(Self { count, bytes: body.get(..used).ok_or(Error::Corrupt("table"))? })
    }
}

/// Decoded tables of one file, borrowing the file's bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tables<'a> {
    /// Id of the node that wrote the file.
    pub node: &'a [u8],
    /// The node's sequence number for the file.
    pub file_seq: u64,
    /// Source names.
    pub sources: NameTable<'a>,
    /// Field key names.
    pub fields: NameTable<'a>,
    /// Template texts.
    pub templates: NameTable<'a>,
}

/// Parses and validates a tables section.
pub fn decode(bytes: &[u8]) -> Result<Tables<'_>> {
    let mut c = Cursor::new(bytes);
    let v = c.u8()?;
    if v != VERSION {
        return Err(Error::UnsupportedVersion(v));
    }
    let node_len = c.varint_len(MAX_NAME)?;
    let node = c.bytes(node_len)?;
    let file_seq = c.varint()?;
    let sources = NameTable::parse(&mut c)?;
    let fields = NameTable::parse(&mut c)?;
    let templates = NameTable::parse(&mut c)?;
    if !c.is_empty() {
        return Err(Error::Corrupt("trailing bytes in tables"));
    }
    Ok(Tables { node, file_seq, sources, fields, templates })
}

/// Marks an id that the file's table does not list.
pub const UNMAPPED: u32 = u32::MAX;

/// Builds a dense map from this file's ids to the reader's ids: `out[file_id]
/// = map(name)`. Ids the table does not list map to [`UNMAPPED`]. Done once
/// per file when a hub adopts it.
pub fn build_remap(
    table: &NameTable<'_>,
    out: &mut Vec<u32>,
    mut map: impl FnMut(&[u8]) -> Result<u32>,
) -> Result<()> {
    out.clear();
    for (id, name) in table.iter() {
        if id >= MAX_REMAP_ID {
            return Err(Error::TooLarge("id for remapping"));
        }
        let i = id as usize;
        if out.len() <= i {
            out.resize(i + 1, UNMAPPED);
        }
        if let Some(slot) = out.get_mut(i) {
            *slot = map(name)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn round_trip_and_remap() {
        let sources: &[(u32, &[u8])] = &[(0, b"api-1/nginx"), (3, b"db/postgres"), (9, b"")];
        let fields: &[(u32, &[u8])] = &[(1, b"status"), (2, b"host")];
        let t = FileTables { node: b"web-3", file_seq: 77, sources, fields, templates: &[] };
        let mut out = Vec::new();
        encode(&t, &mut out).unwrap();
        let d = decode(&out).unwrap();
        assert_eq!((d.node, d.file_seq), (&b"web-3"[..], 77));
        assert_eq!(d.sources.iter().collect::<Vec<_>>(), sources);
        assert_eq!(d.fields.get(2), Some(&b"host"[..]));
        assert!(d.templates.is_empty());

        // The hub already knows "db/postgres" as 40 and assigns new ids after.
        let mut next = 100;
        let mut remap = Vec::new();
        build_remap(&d.sources, &mut remap, |name| {
            Ok(if name == b"db/postgres" {
                40
            } else {
                next += 1;
                next
            })
        })
        .unwrap();
        assert_eq!(
            remap,
            vec![101, UNMAPPED, UNMAPPED, 40, UNMAPPED, UNMAPPED, UNMAPPED, UNMAPPED, UNMAPPED, 102]
        );
    }

    #[test]
    fn writer_rejects_unsorted_ids() {
        let sources: &[(u32, &[u8])] = &[(2, b"a"), (1, b"b")];
        let t = FileTables { sources, ..FileTables::default() };
        assert_eq!(encode(&t, &mut Vec::new()), Err(Error::Unsorted));
    }

    proptest! {
        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            if let Ok(t) = decode(&bytes) {
                let _ = t.sources.iter().count();
                let _ = build_remap(&t.sources, &mut Vec::new(), |_| Ok(1));
            }
        }
    }
}
