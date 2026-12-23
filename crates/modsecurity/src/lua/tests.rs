use super::Lua;

/// Writes `code` to a temporary `.lua` file.
fn temp_script(name: &str, code: &str) -> String {
    let dir = std::env::temp_dir().join(format!("msrs-lua-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, code).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn is_compatible_errors() {
    assert_eq!(Lua::from_script("script.txt").unwrap_err(), "Expecting a Lua script: script.txt");

    assert_eq!(
        Lua::from_script("/nonexistent/x.lua").unwrap_err(),
        "Problems load script: Failed to compile script '/nonexistent/x.lua': cannot open /nonexistent/x.lua: No such file or directory."
    );

    let p = temp_script("syntax.lua", "function main()\n  return (\nend\n");
    assert_eq!(
        Lua::from_script(&p).unwrap_err(),
        format!("Problems load script: Failed to compile script '{p}': {p}:3: unexpected symbol near 'end'.")
    );
}

mod transformation {
    use super::temp_script;
    use crate::rules_set::RulesBuilder;
    use crate::test_support::{rules_with_log, status_under as status};

    fn load_error(conf: &str) -> String {
        RulesBuilder::new().load(conf).unwrap_err().message().to_string()
    }

    #[test]
    fn a_rule_sees_what_the_script_returns() {
        let unquote = temp_script("t-unquote.lua", r#"function main(value) return (value:gsub("['\\^\"]", "")) end"#);
        // Nothing returned: the value stays. Bytes that are not text pass.
        let zeros = temp_script(
            "t-zeros.lua",
            "function main(value) if value:find('\\0', 1, true) then return (value:gsub('%z', '')) end end",
        );
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                r#"
                SecRuleEngine On
                SecRule ARGS "@pm /etc/passwd" "id:1,phase:1,deny,status:403,t:none,t:urlDecodeUni,t:lua:{unquote},t:lowercase"
                SecRule ARGS "@rx ^a\xffb$" "id:2,phase:1,deny,status:406,t:none,t:LUA:{zeros}"
                SecRule ARGS "@streq plain" "id:3,phase:1,deny,status:409,t:none"
                SecRuleUpdateActionById 3 "t:lua:{unquote}"
                "#
            ))
            .unwrap_or_else(|e| panic!("{}", e.message()));
        let rules = rules.build();
        assert_eq!(status(&rules, "/?a=/E'tc/pa%5csswd"), Some(403));
        assert_eq!(status(&rules, "/?a=/etc/group"), None);
        assert_eq!(status(&rules, "/?a=a%00%ff%00b"), Some(406));
        assert_eq!(status(&rules, "/?a=a%ffb"), Some(406));
        assert_eq!(status(&rules, "/?a=p'lain"), Some(409));
        // On the other threads too, each with its own Lua state, and
        // again on this one.
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..50 {
                        assert_eq!(status(&rules, "/?a=/e^tc/passwd"), Some(403));
                        assert_eq!(status(&rules, "/?a=x"), None);
                    }
                });
            }
        });
        assert_eq!(status(&rules, "/?a=%22/etc/passwd"), Some(403));
    }

    /// The name in the debug log is the action as written, and a script
    /// that fails leaves the value as it was.
    #[test]
    fn a_script_that_fails_leaves_the_value() {
        let script = temp_script(
            "t-fails.lua",
            r#"
            function main(value)
                if value == "raise" then error("no luck") end
                if value == "number" then return 7 end
                if value == "table" then return {} end
                return value:upper()
            end
            "#,
        );
        let (mut rules, log) = rules_with_log();
        rules
            .load(&format!(
                "SecRuleEngine On\nSecDebugLogLevel 9\n\
                 SecRule ARGS \"@rx ^(?:OK|raise|number|table)$\" \"id:1,phase:1,deny,status:403,t:none,t:lua:{script}\""
            ))
            .unwrap();
        let rules = rules.build();
        assert_eq!(status(&rules, "/?a=ok"), Some(403));
        assert_eq!(status(&rules, "/?a=other"), None);
        assert!(log.text().contains(&format!("T (0) t:lua:{script}: \"OK\"")), "{}", log.text());
        for value in ["raise", "number", "table"] {
            assert_eq!(status(&rules, format!("/?a={value}")), Some(403));
        }
        let text = log.text();
        assert!(text.contains(&format!("[2] Failed to execute lua script: {script}: ")), "{text}");
        assert!(text.contains("no luck"), "{text}");
        assert!(text.contains("main returned a integer (a string, or nil, is expected)"), "{text}");
        assert!(text.contains("main returned a table"), "{text}");
    }

    #[test]
    fn a_script_that_is_refused() {
        assert!(load_error("SecRule ARGS \"@rx a\" \"id:1,t:lua:/nonexistent/msrs.lua\"").contains("Script not found"));
        let no_main = temp_script("t-no-main.lua", "x = 1");
        assert!(load_error(&format!("SecRule ARGS \"@rx a\" \"id:1,t:lua:{no_main}\"")).contains("function `main`"));
        let raises = temp_script("t-raises.lua", "error('at load')");
        assert!(load_error(&format!("SecRule ARGS \"@rx a\" \"id:1,t:lua:{raises}\"")).contains("at load"));
        let syntax = temp_script("t-syntax.lua", "function main(");
        assert!(load_error(&format!("SecRule ARGS \"@rx a\" \"id:1,t:lua:{syntax}\"")).contains("Failed to compile"));
        let other = temp_script("t-other.txt", "function main() end");
        assert!(
            load_error(&format!("SecRule ARGS \"@rx a\" \"id:1,t:lua:{other}\"")).contains("Expecting a Lua script")
        );
        assert!(load_error("SecRule ARGS \"@rx a\" \"id:1,t:lua:\"").contains("Script not found"));
    }

    /// A rule with a script is given the plain values, and is not decided
    /// when the rules are loaded: only the script knows what it does.
    #[test]
    fn a_rule_with_a_script_is_not_specialized() {
        let script = temp_script("t-brackets.lua", "function main(value) return '<' .. value .. '>' end");
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,setvar:tx.v=abc\"\n\
                 SecRule ARGS \"@rx <abc>\" \"id:2,phase:1,deny,status:403,t:none,t:lua:{script}\"\n\
                 SecRule TX:v \"@streq <abc>\" \"id:3,phase:1,deny,status:406,t:none,t:lua:{script}\""
            ))
            .unwrap();
        let rules = rules.build();
        assert_eq!(status(&rules, "/?a=abc"), Some(403));
        assert_eq!(status(&rules, "/?a=x"), Some(406));
    }

    /// The states of rules that are gone leave when another script
    /// starts on the thread.
    #[test]
    fn the_state_of_dropped_rules_is_let_go() {
        use crate::lua::LuaTransformation;
        let script = temp_script("t-state.lua", "n = 0\nfunction main(value) n = n + 1 return value .. n end");
        let run = |transformation: &LuaTransformation| {
            let mut value = b"v".to_vec();
            transformation.apply(&mut value).unwrap();
            String::from_utf8(value).unwrap()
        };
        let first = LuaTransformation::load(&script).unwrap();
        assert_eq!([run(&first), run(&first)], ["v1", "v2"]);
        // The same script loaded again is another transformation, with
        // its own state.
        let second = LuaTransformation::load(&script).unwrap();
        assert_eq!([run(&second), run(&first.clone())], ["v1", "v3"]);
        drop(first);
        for _ in 0..100 {
            assert_eq!(run(&LuaTransformation::load(&script).unwrap()), "v1");
        }
        assert_eq!(run(&second), "v2");
    }
}
