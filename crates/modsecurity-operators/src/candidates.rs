//! The candidates of the operators that verify a number (`@verifyCC`,
//! `@verifySSN`, `@verifyCPF`, `@verifySVNR`): the parts of a value that
//! their regular expression matches, each of which may or may not be a
//! valid number.

use std::num::NonZeroU32;

use crate::Param;
use modsecurity_native::regex::{Case, Lines, MatchError, Regex, Subject};

/// The regular expression of the parameter (case sensitive, multi-line);
/// a pattern that does not compile fails with the message of `@rx`.
pub(crate) fn compile(param: &Param) -> Result<Regex, String> {
    Regex::compile(&param.literal, Case::Sensitive, Lines::Multi)
        .map_err(|_| format!("Invalid regular expression: {}", String::from_utf8_lossy(&param.literal)))
}

/// The first match of `re` in `input` that `verify` accepts, with where it
/// starts. Matches may overlap: after a match that is not accepted, the
/// search goes on one byte after its start. Each search has `match_limit`
/// (`SecPcreMatchLimit`); a search that fails ends the scan with its error.
pub(crate) fn first_verified<'a>(
    re: &Regex,
    input: &'a [u8],
    match_limit: Option<NonZeroU32>,
    verify: impl Fn(&[u8]) -> bool,
) -> Result<Option<(usize, &'a [u8])>, MatchError> {
    let subject = Subject::new(input);
    let mut from = 0;
    while from < input.len() {
        let Some((start, end)) = re.find_at(&subject, from, match_limit)? else { break };
        let Some(candidate) = input.get(start..end) else { break };
        if verify(candidate) {
            return Ok(Some((start, candidate)));
        }
        from = start + 1;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    /// What `@verifyCC` did: the first match from every offset.
    fn any_from_any_offset(re: &Regex, input: &[u8], verify: impl Fn(&[u8]) -> bool) -> bool {
        let subject = Subject::new(input);
        (0..input.len())
            .map_while(|offset| re.find_at(&subject, offset, None).unwrap())
            .any(|(start, end)| input.get(start..end).is_some_and(&verify))
    }

    /// The scanner finds a valid number exactly when the scan of
    /// `@verifyCC` it replaces did, on generated values.
    #[test]
    fn same_answers_as_the_scans_it_replaces() {
        let digits_sum_to_multiple_of_five =
            |m: &[u8]| m.iter().filter(|c| c.is_ascii_digit()).map(|c| usize::from(c - b'0')).sum::<usize>() % 5 == 0;
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        const PIECES: &[&[u8]] = &[b"0", b"1", b"2", b"3", b"7", b"9", b"-", b".", b" ", b"x", b"12", b"345", b"\n"];
        let mut found = 0;
        for pattern in
            [r"\d{3}-?\d{2}-?\d{4}", r"[0-9]{3}\.?[0-9]{3}", r"\d{4,6}", r"^\d{3}", r"\d\d$", r"(\d{2})\.(\d{2})"]
        {
            let re = Regex::new(pattern).unwrap();
            for _ in 0..20_000 {
                let input: Vec<u8> = (0..rng.random_range(0..14))
                    .flat_map(|_| PIECES[rng.random_range(0..PIECES.len())].to_vec())
                    .collect();
                let new = first_verified(&re, &input, None, digits_sum_to_multiple_of_five).unwrap().is_some();
                found += usize::from(new);
                assert_eq!(
                    new,
                    any_from_any_offset(&re, &input, digits_sum_to_multiple_of_five),
                    "{pattern} {input:?}"
                );
            }
        }
        assert!(found > 5_000, "{found}");
    }

    #[test]
    fn where_the_candidate_is() {
        let re = Regex::new(r"\d{3}").unwrap();
        let ends_in_nine = |m: &[u8]| m.ends_with(b"9");
        // 123 and 234 are not accepted; 349 overlaps both.
        assert_eq!(first_verified(&re, b"a12349", None, ends_in_nine), Ok(Some((3, &b"349"[..]))));
        assert_eq!(first_verified(&re, b"a1234", None, ends_in_nine), Ok(None));
        assert_eq!(first_verified(&re, b"", None, ends_in_nine), Ok(None));
    }

    /// A search that hits the match limit ends the scan with the error.
    #[test]
    fn the_match_limit() {
        let re = Regex::new(r"(w+)+$").unwrap();
        let input = b"wwwwwwwwwwwwwwwwwwwwwowwwwwwwwwww";
        assert_eq!(first_verified(&re, input, NonZeroU32::new(2), |_| true), Err(MatchError::MatchLimit));
        assert_eq!(first_verified(&re, input, None, |_| true), Ok(Some((22, &b"wwwwwwwwwww"[..]))));
    }
}
