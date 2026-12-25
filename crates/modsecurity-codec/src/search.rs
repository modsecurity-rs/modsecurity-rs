//! Searching byte strings: for another one, and for a byte of a small set.

/// How many bytes are read one at a time before a vector search: the
/// setup of `memchr` costs more than it saves when the byte is near, as it
/// is in a value dense with escapes or comments.
const NEAR: usize = 4;

/// The position of the first byte of `haystack` that is in `set`: what a
/// decoder spends most of its time in, looking for the next escape.
///
/// A set of one to three bytes is searched with `memchr` after the first few
/// bytes; a larger one is searched one byte at a time.
#[inline]
pub fn first_of(set: &[u8], haystack: &[u8]) -> Option<usize> {
    let near = haystack.len().min(NEAR);
    // Not `set.contains`: for bytes that is a call to a search of its own,
    // where this compares with each byte of `set` (a constant once inlined).
    let in_set = |byte: &u8| set.iter().any(|s| s == byte);
    if let Some(at) = haystack[..near].iter().position(in_set) {
        return Some(at);
    }
    let far = &haystack[near..];
    match *set {
        [a] => memchr::memchr(a, far),
        [a, b] => memchr::memchr2(a, b, far),
        [a, b, c] => memchr::memchr3(a, b, c, far),
        _ => far.iter().position(in_set),
    }
    .map(|at| near + at)
}

/// The position of the first `needle` in `haystack` at or after `from`; an
/// empty needle is found at `from`, if that is in the haystack or its end.
pub fn find_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    memchr::memmem::find(haystack.get(from..)?, needle).map(|at| at + from)
}

/// The position of the first `needle` in `haystack`.
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_from(haystack, needle, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    #[test]
    fn first_of_finds_what_a_plain_search_finds() {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..20_000 {
            let len = rng.random_range(0..80);
            // Few distinct bytes, so that the set is found near and far.
            let haystack: Vec<u8> = (0..len).map(|_| rng.random_range(b'a'..=b'z')).collect();
            let set: Vec<u8> = (0..rng.random_range(0..=5)).map(|_| rng.random_range(b'a'..=b'z')).collect();
            let expected = haystack.iter().position(|byte| set.contains(byte));
            assert_eq!(first_of(&set, &haystack), expected, "{set:?} in {haystack:?}");
        }
    }

    #[test]
    fn find_from_corner_cases() {
        assert_eq!(find(b"abcabc", b"ca"), Some(2));
        assert_eq!(find_from(b"abcabc", b"abc", 1), Some(3));
        assert_eq!(find_from(b"abc", b"", 3), Some(3));
        assert_eq!(find_from(b"abc", b"", 4), None);
        assert_eq!(find_from(b"abc", b"c", 3), None);
        assert_eq!(find(b"", b""), Some(0));
        assert_eq!(find(b"ab", b"abc"), None);
    }
}
