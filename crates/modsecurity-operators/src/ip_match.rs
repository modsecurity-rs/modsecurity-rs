//! The `@ipMatch` operator: matches when the input is one of the listed IP
//! addresses or in one of the listed networks. `@ipMatchFromFile`
//! (`@ipMatchF`) is the same with the entries read from a local file or
//! an `https://` resource.

use crate::ip_set::IpSet;
use crate::{Context, Operator, Param, Resources, ms_dbg};
use modsecurity_codec::errno::io_reason;

#[derive(Debug)]
pub struct IpMatch {
    name: &'static str,
    param: Param,
    tree: IpSet,
}

impl IpMatch {
    pub fn new(param: Param) -> Result<Self, String> {
        let mut tree = IpSet::default();
        tree.add_from_buffer(&param.literal)?;
        Ok(IpMatch { name: "IpMatch", param, tree })
    }

    /// `@ipMatchFromFile`: reads the entries of the file or URL `param`
    /// names; `file` is the configuration file of the rule.
    pub fn from_file(param: Param, file: &str, resources: &dyn Resources) -> Result<Self, String> {
        let name = param.literal_lossy();
        let mut tree = IpSet::default();

        if name.starts_with("https://") {
            let content = resources.download(&name)?;
            tree.add_from_buffer(&content)?;
        } else {
            let lookup = resources.find(&name, file);
            let Some(path) = lookup.path else {
                return Err(lookup.looked_at);
            };
            // A file that cannot be read completely is not used at all.
            let content =
                resources.read(path.as_ref()).map_err(|e| format!("Failed to open file: {path}: {}", io_reason(&e)))?;
            tree.add_from_buffer(&content)?;
        }

        Ok(IpMatch { name: "IpMatchFromFile", param, tree })
    }
}

impl Operator for IpMatch {
    fn name(&self) -> &'static str {
        self.name
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    /// A value with a NUL byte is not an address, but an application that
    /// reads it as a C string sees the address before the NUL: that part
    /// is looked up, so a list of refused addresses still refuses
    /// `10.0.0.1\0x` (the unit tests of `operator-ipmatch-nul.json`
    /// expect it).
    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        match input.iter().position(|&byte| byte == 0) {
            Some(nul) => {
                ms_dbg!(
                    cx,
                    1,
                    "{}: value with a NUL byte is not an address; looking up the part before the NUL",
                    self.name
                );
                self.tree.contains(&input[..nul])
            }
            None => self.tree.contains(input),
        }
    }

    /// A negated rule (`!@ipMatch`, a list of allowed addresses) matches
    /// every value with a NUL byte, whatever is before the NUL: such a
    /// value is not an address, so it is not one of those allowed.
    fn evaluate_negatable(&self, negated: bool, cx: &mut dyn Context, input: &[u8]) -> bool {
        if negated && input.contains(&0) {
            ms_dbg!(cx, 1, "{}: value with a NUL byte is not an address; the negated rule matches", self.name);
            return true;
        }
        self.evaluate(cx, input) != negated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestContext, eval};

    #[test]
    fn ip_match() {
        let op = IpMatch::new(Param::from_text("127.0.0.1,192.168.0.0/24,::1")).unwrap();
        assert!(eval(&op, b"127.0.0.1"));
        assert!(eval(&op, b"192.168.0.77"));
        assert!(!eval(&op, b"192.168.1.77"));
        assert!(eval(&op, b"::1"));
        assert!(!eval(&op, b"localhost"));
        assert_eq!(
            IpMatch::new(Param::from_text("300.1.1.1")).unwrap_err(),
            "IPmatch: could not add entry \"300.1.1.1\" from: 300.1.1.1"
        );
        assert_eq!(
            IpMatch::new(Param::from_text("1.2.3.4, 10.0.0.0/33 ,x")).unwrap_err(),
            "IPmatch: could not add entry \"10.0.0.0/33\" from: 1.2.3.4, 10.0.0.0/33 ,x"
        );
    }

    /// The part before a NUL byte is looked up; a negated rule matches the
    /// value whatever that part is.
    #[test]
    fn a_value_with_a_nul_byte() {
        let op = IpMatch::new(Param::from_text("10.0.0.0/8,2001:db8::/32")).unwrap();
        let negated = |input: &[u8]| op.evaluate_negatable(true, &mut TestContext::default(), input);
        for (input, listed) in [
            (&b"10.0.0.1\0x"[..], true),
            (b"10.0.0.1\0", true),
            (b"2001:db8::1\0", true),
            (b"192.0.2.1\0x", false),
            (b"\0", false),
            (b"\x0010.0.0.1", false),
            (b"10.0.0.1 \0", false),
        ] {
            assert_eq!(eval(&op, input), listed, "{input:?}");
            assert!(negated(input), "{input:?}");
        }
        // Without a NUL byte a negated rule is the opposite of the lookup.
        assert!(!negated(b"10.0.0.1"));
        assert!(negated(b"192.0.2.1"));
        assert!(negated(b"unknown"));
    }

    /// A file that cannot be read is an error, not an empty list: a missing
    /// one, and one that can be opened only (a directory, here).
    #[test]
    fn a_file_that_cannot_be_read() {
        let error =
            |name: &str| IpMatch::from_file(Param::from_text(name), "", &crate::test_support::LocalFiles).unwrap_err();
        assert!(error("/nonexistent/ips.txt").starts_with("Looking at: "));
        let directory = std::env::temp_dir().display().to_string();
        assert!(error(&directory).starts_with(&format!("Failed to open file: {directory}: ")));
    }

    #[test]
    fn from_file() {
        let config = format!("{}/test/test-cases/regression/x.json", concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let op = IpMatch::from_file(
            Param::from_text("../data/ipMatchFromFile.txt"),
            &config,
            &crate::test_support::LocalFiles,
        )
        .unwrap();
        assert!(eval(&op, b"200.249.12.31"));
        assert!(eval(&op, b"::1"));
        assert!(!eval(&op, b"200.249.12.32"));

        // A missing file fails with the places the resources looked at.
        let param = Param::from_text("file-not-found.txt");
        let error =
            IpMatch::from_file(param, "operator-ipMatchFromFile.json", &crate::test_support::LocalFiles).unwrap_err();
        assert!(error.starts_with("Looking at: 'file-not-found.txt'"), "{error}");
    }
}
