//! The `@inspectFile` operator: checks the value with a script or an
//! external program.
//!
//! The parameter is either a Lua script (run through `lua::Lua`) or
//! an external program, the approver, that receives the value as its only
//! argument. The first byte of what the approver prints is its verdict: `1`
//! approves the value, and anything else is a match. A value the approver
//! gave no verdict on is not approved: that is a match too.

use crate::lua::Script;
use crate::transaction::Transaction;
use crate::utils::os::run_program;
use crate::utils::system::find_resource;
use modsecurity_operators::Param;

#[derive(Debug)]
pub struct InspectFile {
    param: Param,
    check: Check,
}

/// What is asked about a value.
#[derive(Debug)]
enum Check {
    /// A Lua script (a `.lua` file).
    Script(Script),
    /// The path of a program.
    Program(String),
}

impl InspectFile {
    /// Finds the program or script `param` names; `config_file` is the
    /// configuration file of the rule.
    pub fn new(param: Param, config_file: &str) -> Result<Self, String> {
        let name = param.literal_lossy();

        let lookup = find_resource(&name, config_file);
        let file = lookup.path.unwrap_or_default();
        if std::fs::File::open(&file).is_err() {
            return Err(format!("Failed to open file: {}. {}", name, lookup.looked_at));
        }

        // A `.lua` file is a script: one that does not load (it does not
        // compile, or Lua support is not built in) is an error, not a
        // program to run.
        let check =
            if file.ends_with(".lua") { Check::Script(Script::from_lua_file(&file)?) } else { Check::Program(file) };
        Ok(InspectFile { param, check })
    }

    pub fn param(&self) -> &Param {
        &self.param
    }

    /// Whether the script or program reports a match for `input` (a file
    /// name).
    #[inline(never)] // See `verify_challenge`.
    pub fn evaluate(&self, t: &mut Transaction<'_>, input: &[u8]) -> bool {
        match &self.check {
            // An empty value is no argument for `main`.
            Check::Script(script) => script.run(t, Some(input).filter(|input| !input.is_empty())),
            Check::Program(program) => {
                // A program argument ends at its first NUL byte: the
                // approver would judge only the part before it.
                if input.contains(&0) {
                    crate::debug_log!(
                        t,
                        4,
                        "InspectFile: the value contains a NUL byte and cannot be passed whole to the approver; \
                         treating it as rejected."
                    );
                    return true;
                }
                let no_verdict = match run_program(program, input, &t.env) {
                    Ok(output) => match output.first() {
                        Some(verdict) => return *verdict != b'1',
                        None => "no output".to_string(),
                    },
                    Err(e) => e.to_string(),
                };
                crate::debug_log!(
                    t,
                    4,
                    "InspectFile: the approver gave no verdict ({}); treating the value as rejected.",
                    no_verdict
                );
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operators::Operator;
    use crate::operators::test_support::eval;

    /// The operator of the program `file`, without asking the Lua engine
    /// whether the file is a script.
    fn op(file: &str) -> Operator {
        Operator::InspectFile(InspectFile { param: Param::from_text(file), check: Check::Program(file.to_string()) })
    }

    /// Without a verdict the value is not approved: an approver that
    /// prints nothing (or only to stderr), one that cannot be started,
    /// and a value that cannot be handed over whole.
    /// (The verdicts are in `regression/operator-inspectFile-verdict.json`.)
    #[test]
    fn no_verdict_is_a_match() {
        let data = format!("{}/../../test/test-cases/data", env!("CARGO_MANIFEST_DIR"));
        assert!(eval(&op(&format!("{data}/inspectfile-verdict-helper.sh")), b"no-output"));
        let helper = op(&format!("{data}/inspectfile-posix-helper.sh"));
        assert!(eval(&helper, b"stderr-only"));
        assert!(eval(&helper, b"other"));
        assert!(eval(&op(&format!("{data}/inspectfile-not-executable.txt")), b"approve"));
        // The part before the NUL byte alone would be approved.
        assert!(!eval(&helper, b"nomatch"));
        assert!(eval(&helper, b"nomatch\0x"));
        // Spaces and shell characters are passed as a single argument:
        // the helper does not know it, and prints nothing.
        assert!(eval(&helper, b"nomatch; echo 1"));
    }

    /// A `.lua` file that does not load refuses the rule. (It used to be
    /// run as a program.)
    #[test]
    fn a_lua_script_that_does_not_load_is_an_error() {
        let dir = std::env::temp_dir().join(format!("msrs-inspectfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("broken.lua");
        std::fs::write(&script, "function main( return 1 end\n").unwrap();
        let e = InspectFile::new(Param::from_text(script.to_str().unwrap()), "/etc/x.conf").unwrap_err();
        if cfg!(feature = "lua") {
            assert!(e.starts_with("Problems load script: Failed to compile script '"), "{}", e);
        } else {
            assert_eq!(e, "Lua support was not enabled.");
        }
        let mut rules = crate::RulesBuilder::new();
        let conf = format!("SecRule FILES_TMPNAMES \"@inspectFile {}\" \"id:1,phase:2,deny\"", script.display());
        assert!(rules.load(&conf).unwrap_err().message().contains(&e));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_file() {
        let e = InspectFile::new(Param::from_text("/nonexistent/prog"), "/etc/x.conf").unwrap_err();
        assert!(e.starts_with("Failed to open file: /nonexistent/prog. Looking at: "), "{}", e);
    }
}
