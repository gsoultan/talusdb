//! Finds the runs of bytes of one class (letters, say) in a text, 64 bytes
//! at a time: the text is turned into one bit per byte, and only the places
//! where a run starts or ends are looked at. Compaction splits every log
//! line into words and tokens this way.

/// Calls `f(start, end)` for each maximal run of bytes for which `class` is
/// true, in order.
#[inline]
pub(crate) fn for_each_run(text: &[u8], class: impl Fn(u8) -> bool, mut f: impl FnMut(usize, usize)) {
    let mut start = 0usize;
    let mut open = false;
    let mut base = 0usize;
    for chunk in text.chunks(64) {
        let bits = mask(chunk, &class);
        // A bit per byte whose class differs from the byte before it. After
        // a short last chunk the bits are 0, which ends a run at its end.
        let mut edges = bits ^ (bits << 1 | u64::from(open));
        while edges != 0 {
            let at = base + edges.trailing_zeros() as usize;
            edges &= edges - 1;
            if open {
                f(start, at);
            } else {
                start = at;
            }
            open = !open;
        }
        base += chunk.len();
    }
    if open {
        f(start, text.len());
    }
}

/// Bit `i` is set if `class` is true for byte `i` of `chunk` (at most 64).
#[inline]
fn mask(chunk: &[u8], class: impl Fn(u8) -> bool) -> u64 {
    let mut flags = [0u8; 64];
    if let Ok(full) = <&[u8; 64]>::try_from(chunk) {
        for (d, &b) in flags.iter_mut().zip(full) {
            *d = u8::from(class(b));
        }
    } else {
        for (d, &b) in flags.iter_mut().zip(chunk) {
            *d = u8::from(class(b));
        }
    }
    let mut bits = 0u64;
    for (i, eight) in flags.as_chunks::<8>().0.iter().enumerate() {
        // Moves the low bit of each of 8 bytes into the top byte.
        let packed = u64::from_le_bytes(*eight).wrapping_mul(0x0102_0408_1020_4080) >> 56;
        bits |= packed << (8 * i);
    }
    bits
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn slow(text: &[u8], class: impl Fn(u8) -> bool) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut start = None;
        for (i, &b) in text.iter().enumerate() {
            match (class(b), start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    out.push((s, i));
                    start = None;
                }
                _ => {}
            }
        }
        out.extend(start.map(|s| (s, text.len())));
        out
    }

    proptest! {
        #[test]
        fn finds_every_run(text in proptest::collection::vec(prop_oneof![Just(b' '), Just(b'a'), any::<u8>()], 0..300)) {
            let class = |b: u8| b.is_ascii_alphabetic() || b >= 0x80;
            let mut got = Vec::new();
            for_each_run(&text, class, |s, e| got.push((s, e)));
            prop_assert_eq!(got, slow(&text, class));
        }
    }

    #[test]
    fn runs_at_chunk_edges() {
        for n in [0, 1, 63, 64, 65, 127, 128, 129] {
            for (from, to) in [(0, n), (0, n / 2), (n / 2, n), (n.min(63), n), (n.min(64), n)] {
                let mut text = vec![b'.'; n];
                text[from..to].fill(b'x');
                let mut got = Vec::new();
                for_each_run(&text, |b| b == b'x', |s, e| got.push((s, e)));
                assert_eq!(got, slow(&text, |b| b == b'x'), "{n} {from} {to}");
            }
        }
    }
}
