//! The `t:normalisePath` and `t:normalisePathWin` transformations: remove
//! self references, back references and repeated slashes from a path.

/// `t:normalisePathWin`: a backslash is a separator too.
pub fn transform_win(val: &mut Vec<u8>) {
    normalise(val, true);
}

/// `t:normalisePath`.
pub fn transform(val: &mut Vec<u8>) {
    normalise(val, false);
}

/// Normalises a path in place. The path is its segments, between `/` (and
/// `\` with `win`):
/// - an empty segment (a repeated separator) and `.` are removed;
/// - `..` removes the segment before it. In an absolute path it does not
///   go above the root and is dropped; in a relative path a `..` with
///   nothing left to remove is kept (`../a/../../b` is `../../b`). Only a
///   segment that is `..` is one: a name that ends in two dots
///   (`win.ini..`) is a name.
///
/// The result has `/` as its only separator, starts with one when the path
/// did (an absolute path that comes to its root is `/`), and ends with
/// one when the path did and a segment is left.
///
/// `val[..written]` is the result so far and `val[read..]` what is left of
/// the path; `written <= read`, as nothing is ever added.
fn normalise(val: &mut Vec<u8>, win: bool) {
    let is_separator = |byte: u8| byte == b'/' || (win && byte == b'\\');
    let (Some(&first), Some(&last)) = (val.first(), val.last()) else {
        return;
    };
    let absolute = is_separator(first);
    let trailing = is_separator(last);
    let mut written = 0;
    if absolute {
        val[0] = b'/';
        written = 1;
    }
    // Where the segments start, after the slash of the root.
    let root = written;
    let mut segments = 0;
    // The `..` a relative path starts with: they are not removed.
    let mut kept_back_references = 0;
    let mut read = 0;
    while read < val.len() {
        if is_separator(val[read]) {
            read += 1;
            continue;
        }
        let start = read;
        while read < val.len() && !is_separator(val[read]) {
            read += 1;
        }
        match &val[start..read] {
            b"." => continue,
            b".." if segments > kept_back_references => {
                // The last segment goes, with the slash before it.
                segments -= 1;
                written = root + val[root..written].iter().rposition(|&byte| byte == b'/').unwrap_or(0);
                continue;
            }
            b".." if absolute => continue,
            b".." => kept_back_references += 1,
            _ => {}
        }
        if segments > 0 {
            val[written] = b'/';
            written += 1;
        }
        val.copy_within(start..read, written);
        written += read - start;
        segments += 1;
    }
    if trailing && segments > 0 {
        val[written] = b'/';
        written += 1;
    }
    val.truncate(written);
}

#[cfg(test)]
mod tests {
    use crate::Transformation;

    fn run(input: &[u8], win: bool) -> Vec<u8> {
        if win { Transformation::NormalisePathWin } else { Transformation::NormalisePath }.of(input)
    }

    #[test]
    fn normalises() {
        assert_eq!(run(b"/foo/./bar/../baz", false), b"/foo/baz");
        assert_eq!(run(b"//a//b/", false), b"/a/b/");
        assert_eq!(run(b"../../x", false), b"../../x");
        assert_eq!(run(b"/../x", false), b"/x");
        assert_eq!(run(b"a\\b\\..\\c", true), b"a/c");
        assert_eq!(run(b".", false), b"");
    }

    #[test]
    fn self_references_are_removed() {
        assert_eq!(run(b"/a/./b", false), b"/a/b");
        assert_eq!(run(b"./a", false), b"a");
        assert_eq!(run(b"/a/.", false), b"/a");
    }

    #[test]
    fn back_references_do_not_go_above_the_root() {
        assert_eq!(run(b"/a/b/../c", false), b"/a/c");
        // An absolute path that comes to its root is the root.
        assert_eq!(run(b"/a/..", false), b"/");
        assert_eq!(run(b"/", false), b"/");
        assert_eq!(run(b"/.", false), b"/");
        assert_eq!(run(b"\\", true), b"/");
        assert_eq!(run(b"\\.", true), b"/");
        assert_eq!(run(b"\\tmp\\..", true), b"/");
        assert_eq!(run(b"/tmp\\..", true), b"/");
        assert_eq!(run(b"/admin/x/..", false), b"/admin");
        assert_eq!(run(b"/a/../", false), b"/");
        assert_eq!(run(b"/..", false), b"/");
        assert_eq!(run(b"//.", false), b"/");
        assert_eq!(run(b"/../../a", false), b"/a");
        // A relative path keeps the back references it cannot follow.
        assert_eq!(run(b"../dir/../../secret", false), b"../../secret");
        assert_eq!(run(b"a/../b/../secret", false), b"secret");
        assert_eq!(run(b"a/../b/..", false), b"");
        assert_eq!(run(b"a/../..", false), b"..");
        assert_eq!(run(b"a/..", false), b"");
        assert_eq!(run(b"../a/../..", false), b"../..");
        assert_eq!(run(b"..\\dir\\..\\..\\file", true), b"../../file");
        assert_eq!(run(b"a\\..\\b\\..\\secret\\x", true), b"secret/x");
    }

    #[test]
    fn a_trailing_slash_is_kept_only_if_there_was_one() {
        assert_eq!(run(b"/a/b/", false), b"/a/b/");
        assert_eq!(run(b"/a//", false), b"/a/");
        assert_eq!(run(b"/a/b", false), b"/a/b");
    }

    /// Only `..` is a back reference: a name that ends in two dots is a
    /// name, and does not take the segment before it.
    #[test]
    fn a_name_that_ends_in_dots_is_a_name() {
        assert_eq!(run(b"/etc/passwd..", false), b"/etc/passwd..");
        assert_eq!(run(b"x;cat /etc/passwd #..", false), b"x;cat /etc/passwd #..");
        assert_eq!(run(b"C:\\windows\\win.ini..", true), b"C:/windows/win.ini..");
        assert_eq!(run(b"/xa../b", false), b"/xa../b");
        assert_eq!(run(b"/a/.../b", false), b"/a/.../b");
        assert_eq!(run(b"/a/b./c", false), b"/a/b./c");
        assert_eq!(run(b"Thanks..", false), b"Thanks..");
        assert_eq!(run(b"a..", false), b"a..");
        assert_eq!(run(b"/a/b../../c", false), b"/a/c");
        assert_eq!(run(b"..\\..\\windows\\win.ini..", true), b"../../windows/win.ini..");
        assert_eq!(run(b"\\a\\...\\b", true), b"/a/.../b");
    }

    #[test]
    fn every_backslash_is_a_separator_on_windows() {
        assert_eq!(run(b"a\\\\b", true), b"a/b");
        // A run of separators of any length is one.
        assert_eq!(run(b"a\\\\\\b", true), b"a/b");
        assert_eq!(run(b"a//\\b", true), b"a/b");
        assert_eq!(run(b"a\\//b", true), b"a/b");
        assert_eq!(run(b"a\\\\\\\\b", true), b"a/b");
        assert_eq!(run(b"\\\\\\", true), b"/");
        assert_eq!(run(b"c:\\\\\\windows\\\\\\system32\\\\\\config\\\\\\sam", true), b"c:/windows/system32/config/sam");
        assert_eq!(run(b"..\\\\\\..\\\\\\windows", true), b"../../windows");
        assert_eq!(run(b"\\a\\\\\\b\\..\\c", true), b"/a/c");
    }

    #[test]
    fn backslashes_are_separators_on_windows_only() {
        assert_eq!(run(b"\\a\\.\\b", true), b"/a/b");
        assert_eq!(run(b"a\\\\b", true), b"a/b");
        assert_eq!(run(b"a\\..\\b", false), b"a\\..\\b");
        assert_eq!(run(b"", true), b"");
    }

    /// The path made of the list of its segments: what the function, which
    /// works in place, is to give.
    fn by_segments(path: &[u8], win: bool) -> Vec<u8> {
        let is_separator = |byte: &u8| *byte == b'/' || (win && *byte == b'\\');
        let absolute = path.first().is_some_and(is_separator);
        let mut segments: Vec<&[u8]> = Vec::new();
        let mut kept = 0;
        for segment in path.split(is_separator) {
            match segment {
                b"" | b"." => {}
                b".." if segments.len() > kept => drop(segments.pop()),
                b".." if absolute => {}
                b".." => {
                    kept += 1;
                    segments.push(segment);
                }
                _ => segments.push(segment),
            }
        }
        let mut out = if absolute { b"/".to_vec() } else { Vec::new() };
        out.extend(segments.join(&b'/'));
        if path.last().is_some_and(is_separator) && !segments.is_empty() {
            out.push(b'/');
        }
        out
    }

    #[test]
    fn in_place_is_the_path_of_its_segments() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let pieces: [&[u8]; 10] = [b"/", b"\\", b".", b"..", b"a", b"bc", b"/", b".", b"x..", b"..."];
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..200_000 {
            let mut path = Vec::new();
            for _ in 0..rng.random_range(0..12) {
                path.extend_from_slice(pieces[rng.random_range(0..pieces.len())]);
            }
            for win in [false, true] {
                let normalised = run(&path, win);
                assert_eq!(normalised, by_segments(&path, win), "{:?} {win}", String::from_utf8_lossy(&path));
                // Normalising again changes nothing.
                assert_eq!(run(&normalised, win), normalised, "{:?} {win}", String::from_utf8_lossy(&path));
            }
        }
    }
}
