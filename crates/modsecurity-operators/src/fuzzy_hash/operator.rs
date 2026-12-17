//! The operator, with ssdeep.

use super::ssdeep;
use crate::{Context, Operator, Param, Resources};
use modsecurity_codec::chars::getline_split;

#[derive(Debug)]
pub struct FuzzyHash {
    param: Param,
    threshold: i32,
    /// The hashes of the file, one per line (each up to its first NUL
    /// byte, as the C string libfuzzy read).
    chunks: Vec<Vec<u8>>,
}

impl FuzzyHash {
    /// Reads the hashes of the file `param` names (`file threshold`);
    /// `config_file` is the configuration file of the rule.
    pub fn new(param: Param, config_file: &str, resources: &dyn Resources) -> Result<Self, String> {
        let Some(pos) = param.literal.iter().rposition(|&c| c == b' ') else {
            return Err("Please use @fuzzyHash with filename and value".to_string());
        };
        let digit = &param.literal[pos + 1..];
        let file = String::from_utf8_lossy(&param.literal[..pos]).into_owned();
        let threshold = std::str::from_utf8(digit).ok().filter(|d| d.bytes().all(|c| c.is_ascii_digit()));
        let Some(threshold) = threshold.and_then(|d| d.parse().ok()) else {
            return Err(format!("Expecting a digit, got: {}", String::from_utf8_lossy(digit)));
        };

        let lookup = resources.find(&file, config_file);
        // A file that cannot be read completely is not used at all.
        let Ok(content) = std::fs::read(lookup.path.unwrap_or_default()) else {
            return Err(format!(
                "Failed to open file: {}. {}",
                String::from_utf8_lossy(&param.literal),
                lookup.looked_at
            ));
        };

        // A hash is the line up to its first NUL byte (a C string for
        // libfuzzy, whose answers the Rust ssdeep gives).
        let chunks =
            getline_split(&content, b'\n').map(|line| modsecurity_codec::chars::c_str(line).to_vec()).collect();

        Ok(FuzzyHash { param, threshold, chunks })
    }
}

impl Operator for FuzzyHash {
    fn name(&self) -> &'static str {
        "FuzzyHash"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let result = ssdeep::hash(input);
        for chunk in &self.chunks {
            let i = ssdeep::compare(chunk, &result);
            if i >= self.threshold {
                crate::ms_dbg!(cx, 4, "Fuzzy hash: matched with score: {}.", i);
                return true;
            }
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{LocalFiles, eval};

    #[test]
    fn param_errors() {
        assert_eq!(
            FuzzyHash::new(Param::from_text("nospace"), "", &LocalFiles).unwrap_err(),
            "Please use @fuzzyHash with filename and value"
        );
        assert_eq!(
            FuzzyHash::new(Param::from_text("file x"), "", &LocalFiles).unwrap_err(),
            "Expecting a digit, got: x"
        );
    }

    #[test]
    fn matches_similar_data() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let body = std::fs::read(format!("{}/modsecurity.conf-recommended", root)).unwrap();
        let param = Param::from_text(&format!("{}/test/test-cases/data/ssdeep.txt 1", root));
        let op = FuzzyHash::new(param, "", &LocalFiles).unwrap();
        assert!(eval(&op, &body));
        let param = Param::from_text(&format!("{}/test/test-cases/data/ssdeep.txt 100", root));
        let op = FuzzyHash::new(param, "", &LocalFiles).unwrap();
        assert!(!eval(&op, &body));
    }
}
