//! Lua scripts run by rules.

use crate::collection::Persistent;
use crate::instance::ModSecurity;
use crate::lua::Lua;
use crate::test_support::rules_with_log;
use crate::transaction::Transaction;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data");

fn loaded(name: &str) -> Lua {
    let path = format!("{}/{}", DATA, name);
    let l = Lua::from_script(&path).unwrap();
    assert_eq!(l.name(), path);
    l
}

/// Writes `code` to a temporary `.lua` file.
fn temp_script(name: &str, code: &str) -> String {
    let dir = std::env::temp_dir().join(format!("msrs-lua-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, code).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn finalizers_can_reenter_transaction_callbacks() {
    let ms = ModSecurity::new();
    let (rules, log) = rules_with_log();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    for i in 0..200 {
        t.collections.tx.set(format!("entry-{i}").as_bytes(), b"value");
        t.vars.args.set(format!("arg-{i}").as_bytes(), b"value", 0);
    }
    let path = temp_script(
        "reentrant-finalizers.lua",
        r#"
        function main()
            collectgarbage('collect')
            collectgarbage('stop')
            local active, reentered, finalized = false, false, 0
            local function finalize()
                assert(m.getvar('TX.entry-0') == 'value')
                finalized = finalized + 1
                m.setvar('Tx.finalized', finalized)
                if active then reentered = true end
            end
            for i = 1, 1000 do
                local garbage = setmetatable({}, {__gc = finalize})
            end
            collectgarbage('incremental', 0, 200, 1)
            collectgarbage('restart')
            for i = 1, 30 do
                active = true
                local values = m.getvars('ARGS')
                active = false
                assert(#values >= 200)
            end
            collectgarbage('collect')
            assert(finalized == 1000, 'finalizers failed')
            assert(reentered, 'no finalizer ran inside a callback')
            assert(m.getvar('TX.finalized') == '1000')
            local ok = pcall(m.getvar, {})
            assert(not ok)
            m.setvar('tx.after_error', 'still usable')
            return 'ok'
        end
    "#,
    );
    let script = Lua::from_script(&path).unwrap();
    assert!(script.run(&mut t, None), "{}", log.text());
    assert_eq!(t.collections.tx.get(b"finalized"), Some(&b"1000"[..]));
    assert_eq!(t.collections.tx.get(b"after_error"), Some(&b"still usable"[..]));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn run_returns_main_result() {
    let ms = ModSecurity::new();
    let (rules, log) = rules_with_log();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);

    assert!(loaded("match.lua").run(&mut t, None));
    assert!(log.text().contains("Returning from lua script: Lua script matched."));

    assert!(!loaded("test.lua").run(&mut t, None));
    assert!(
        log.text()
            .contains(&format!("Failed to execute lua script: {DATA}/test.lua (main) - attempt to call a nil value"))
    );

    assert!(loaded("match-log.lua").run(&mut t, None));
    assert!(log.text().contains("[9] echo 123\n"));

    // A shebang line is skipped and the argument reaches main.
    let p = temp_script("arg.lua", "#!/usr/bin/lua\nfunction main(a)\n  return a .. '!'\nend\n");
    let l = Lua::compile(&p).unwrap();
    assert!(l.run(&mut t, Some(b"hello")));
    assert!(log.text().contains("[9] hello\n"));
    assert!(log.text().contains("Returning from lua script: hello!"));

    // Numbers are returned as their string form.
    let p = temp_script("num.lua", "function main()\n  return 0\nend\n");
    let l = Lua::compile(&p).unwrap();
    assert!(l.run(&mut t, None));
    assert!(log.text().contains("Returning from lua script: 0\n"));

    // Errors.
    let p = temp_script("err.lua", "function main()\n  error('boom')\nend\n");
    let l = Lua::compile(&p).unwrap();
    assert!(!l.run(&mut t, None));
    assert!(log.text().contains(&format!("[2] Failed to execute lua script: {p} (main) - {p}:2: boom\n")));
    let p = temp_script("err2.lua", "error({})\n");
    let l = Lua::compile(&p).unwrap();
    assert!(!l.run(&mut t, None));
    assert!(log.text().contains(&format!("[2] Failed to execute lua script: {p} (before main)\n")));
    let p = temp_script("err3.lua", "function main()\n  m.log()\nend\n");
    let l = Lua::compile(&p).unwrap();
    assert!(!l.run(&mut t, None));
    assert!(log.text().contains(&format!(
        "[2] Failed to execute lua script: {p} (main) - {p}:2: bad argument #1 to 'log' (number expected, got no value)\n"
    )));
    // `modsec` is the "luaL_msc" metatable.
    let p = temp_script("modsec.lua", "function main()\n  return getmetatable == nil and '' or modsec.__name\nend\n");
    let l = Lua::compile(&p).unwrap();
    assert!(l.run(&mut t, None));
    assert!(log.text().contains("Returning from lua script: luaL_msc\n"));
}

#[test]
fn setvar_and_getvar() {
    let ms = ModSecurity::new();
    let (mut rules, log) = rules_with_log();
    rules.properties.settings.web_app_id = Some("app".to_string());
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    // The persistent collections may live on disk (LMDB).
    let ip_key = format!("lua-test-{}", std::process::id());
    t.collections.persistent_mut(Persistent::Ip).set_key(ip_key.as_bytes().to_vec());

    assert!(!loaded("setvar.lua").run(&mut t, None));
    assert_eq!(t.collections.tx.get(b"lua_set_var"), Some(&b"2"[..]));
    assert_eq!(
        ms.collection(Persistent::Ip).get(format!("{}::app::lua_set_var", ip_key).as_bytes()),
        Ok(Some(b"2".to_vec()))
    );

    assert!(loaded("match-set.lua").run(&mut t, None));
    assert_eq!(t.collections.tx.get(b"test"), Some(&b"whee"[..]));

    t.collections.tx.set(b"test", b"FELIPE");
    assert!(loaded("match-getvar-transformation.lua").run(&mut t, None));
    assert!(log.text().contains("Just fine."));
    assert!(loaded("match-getvar-multi-transformations.lua").run(&mut t, None));
    assert!(log.text().contains("Whee. Working like a charm. That is what we have: FELIPE"));

    t.collections.tx.set(b"test", b"2");
    assert!(loaded("match-getvar.lua").run(&mut t, None));
    assert!(log.text().contains("Number is bigger than one."));

    // Unknown variables.
    assert!(!loaded("lua-getvar-unknown.lua").run(&mut t, None));
    assert!(log.text().contains("[2] Lua: m.getvar(): unknown variable: UNKNOWN_VARIABLE.\n"));
    assert!(log.text().contains("UNKNOWN_VARIABLE is not available from Lua."));
    assert!(!loaded("lua-getvars-rule.lua").run(&mut t, None));
    assert!(log.text().contains("[2] Lua: m.getvars(): unknown variable: RULE.\n"));
    assert!(log.text().contains("RULE from Lua: 0 value(s)."));

    // setvar argument checks.
    let p = temp_script("setvar-args.lua", "function main()\n  m.setvar('x')\n  m.setvar('novalue', 'v')\nend\n");
    let l = Lua::compile(&p).unwrap();
    assert!(!l.run(&mut t, None));
    assert!(log.text().contains("[8] m.setvar: Failed m.setvar function must have 2 arguments\n"));
    assert!(
        log.text()
            .contains("[8] m.setvar: Must specify a collection using dot character - ie m.setvar(tx.myvar,mydata)\n")
    );

    // Bad transformation parameter type.
    let p = temp_script("tfn.lua", "function main()\n  m.getvar('tx.test', true)\nend\n");
    let l = Lua::compile(&p).unwrap();
    l.run(&mut t, None);
    assert!(log.text().contains(
        "[8] SecRuleScript: Transformation parameter must be a transformation name or array of transformation names, but found userdata (type 1)\n"
    ));
}

/// The expected lines are the debug log of libmodsecurity 3.0.17 for
/// the same script, but for `m.setvar`, which logs its mistakes as the
/// library does after 3.0.17 (a value that is not a string was a Lua
/// error, an unknown collection was silent), and for `m.getvar`, which
/// gives nil for a variable without a value since 3.0.19 (it gave no
/// result).
#[test]
fn callback_errors_match_cpp() {
    let ms = ModSecurity::new();
    let (rules, log) = rules_with_log();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    let p = temp_script(
        "probe.lua",
        r#"function main()
  m.log(1, "count=" .. select('#', m.getvar('tx.nothere')) .. " modsec=" .. tostring(modsec.__name))
  m.setvar('x')
  m.setvar('tx.a', {})
  m.setvar('nosuch.a', 'x')
  ok, e = pcall(m.getvar, 'tx.a', {{}})
  m.log(1, "E2:" .. tostring(e))
  ok, e = pcall(m.log, "abc", "x")
  m.log(1, "E3:" .. tostring(e))
  local f = m.log
  ok, e = pcall(function() f() end)
  m.log(1, "E4:" .. tostring(e))
  m.log("2", 12.0)
  return 1.5
end
"#,
    );
    let l = Lua::compile(&p).unwrap();
    let ret = l.run(&mut t, None);
    let got = log.text().clone();
    assert!(ret, "{}", got);
    let expected = format!(
        "[1] count=1 modsec=luaL_msc
[8] m.setvar: Failed m.setvar function must have 2 arguments
[8] m.setvar: Failed m.setvar arguments must be strings
[8] m.setvar: Unknown collection: nosuch.
[1] E2:bad argument #-1 to '?' (string expected, got table)
[1] E3:bad argument #1 to '?' (number expected, got string)
[1] E4:{p}:11: bad argument #1 to 'f' (number expected, got no value)
[2] 12.0
[9] Returning from lua script: 1.5
"
    );
    assert!(got.contains(&expected), "{}", got);
}

/// The strings of a script are taken with their length: a value is
/// stored with its NUL bytes, a name with one is refused (and not stored
/// under the name that ends there), and a returned string that starts
/// with one is a match. A variable without a value is nil.
#[test]
fn strings_with_a_nul_byte_and_no_value() {
    let ms = ModSecurity::new();
    let (rules, log) = rules_with_log();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    let p = temp_script(
        "nul.lua",
        r#"function main()
  m.setvar('tx.whole', 'x <script')
  m.setvar('tx.nul name', 'x')
  m.log(1, "absent: " .. type(m.getvar('tx.nothere')) .. ", " .. tostring(tonumber(m.getvar('tx.nothere')) or 0))
  return ' attack'
end
"#,
    );
    assert!(Lua::compile(&p).unwrap().run(&mut t, None), "{}", log.text());
    assert_eq!(t.collections.tx.get(b"whole"), Some(&b"x\0<script"[..]));
    assert_eq!((t.collections.tx.get(b"nul"), t.collections.tx.get(b"nul\0name")), (None, None));
    let log = log.text();
    assert!(log.contains("[8] m.setvar: The variable name contains a NUL byte: tx.nul\\x00name.\n"), "{log}");
    assert!(log.contains("[1] absent: nil, 0\n"), "{log}");
    assert!(log.contains("[9] Returning from lua script: \\x00attack\n"), "{log}");
}

#[test]
fn getvars_lists_values() {
    let ms = ModSecurity::new();
    let (rules, log) = rules_with_log();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/?a=1&b=2", b"GET", b"1.1");
    assert!(!loaded("match-getvars-args.lua").run(&mut t, None));
    assert!(log.text().contains("ARGS count read =2"));
    assert!(!loaded("match-getvars.lua").run(&mut t, None));
    let s = log.text().clone();
    assert!(s.contains("[\"name\"] = QUERY_STRING,") && s.contains("[\"value\"] = a=1&b=2,"), "{}", s);
}

/// A matching `SecRuleScript` writes its message (`msg`, `logdata`) as a
/// matching `SecRule` does; one that does not match writes none. (A
/// script rule wrote no message at all.)
#[test]
fn a_matching_script_rule_writes_its_message() {
    let ms = ModSecurity::new();
    let mut rules = crate::rules_set::RulesBuilder::new();
    let no_match = temp_script("no-match.lua", "function main()\n    return nil\nend\n");
    rules
        .load(&format!(
            "SecRuleEngine On\n\
             SecRuleScript {DATA}/match.lua \"id:1,phase:1,pass,log,msg:'script matched',logdata:'some data'\"\n\
             SecRuleScript {no_match} \"id:2,phase:1,pass,log,msg:'not matched'\"\n"
        ))
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    let messages: Vec<_> = t.rule_messages().iter().map(|m| (m.rule_id(), m.message().to_vec())).collect();
    assert_eq!(messages, [(Some(1), b"script matched".to_vec())]);
    assert_eq!(t.rule_messages()[0].data(), b"some data");
}

/// `%{RULE.id}` in an action of a `SecRuleScript` is the rule's id, as in a
/// `SecRule`. (It was empty, as in C++: owasp-modsecurity/ModSecurity#3733.)
#[test]
fn rule_macros_in_a_script_rule() {
    let ms = ModSecurity::new();
    let mut rules = crate::rules_set::RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine On\n\
             SecRuleScript {DATA}/match.lua \"id:107,phase:1,pass,setvar:tx.rule_id=%{{RULE.id}}\"\n"
        ))
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    assert_eq!(t.collections.tx.get(b"rule_id"), Some(&b"107"[..]));
}

/// A `SecRuleScript` is a rule of a chain as a `SecRule` is: after a rule
/// with `chain` it continues that chain, and with `chain` it starts one.
/// Its id is checked as a `SecRule`'s. (It was added as a rule of its own:
/// the script ran whatever the rule before it found, that rule was left
/// waiting for a continuation and never matched, and a script could reuse
/// an id.)
#[test]
fn a_script_in_a_chain() {
    let script = temp_script("chain.lua", "function main() m.setvar('tx.ran', '1') return 'matched' end");
    let ms = ModSecurity::new();
    let load = |text: &str| {
        let mut rules = crate::RulesBuilder::new();
        rules.load(&format!("SecRuleEngine On\n{text}")).map(|_| rules)
    };
    let run = |text: &str, a: &str| {
        let rules = load(text).unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(format!("/?a={a}").as_bytes(), b"GET", b"1.1");
        t.process_request_headers();
        (t.intervention().map(|it| it.status), t.collections.tx.get(b"ran").is_some())
    };
    let after = format!(
        "SecRule ARGS:a \"@streq x\" \"id:1,phase:1,deny,status:403,chain\"\nSecRuleScript {script} \"t:none\"\n"
    );
    assert_eq!(run(&after, "x"), (Some(403), true));
    assert_eq!(run(&after, "y"), (None, false), "the script does not run");
    let before = format!(
        "SecRuleScript {script} \"id:1,phase:1,deny,status:403,chain\"\nSecRule ARGS:a \"@streq x\" \"t:none\"\n"
    );
    assert_eq!(run(&before, "x"), (Some(403), true));
    assert_eq!(run(&before, "y"), (None, true), "the script runs, the chain does not match");

    let duplicate =
        format!("SecRule ARGS \"@rx x\" \"id:1,phase:1,pass\"\nSecRuleScript {script} \"id:1,phase:1,pass\"\n");
    assert!(load(&duplicate).err().unwrap().to_string().contains("Rule id: 1 is duplicated"));
    let duplicate =
        format!("SecRuleScript {script} \"id:1,phase:1,pass\"\nSecRule ARGS \"@rx x\" \"id:1,phase:1,pass\"\n");
    assert!(load(&duplicate).err().unwrap().to_string().contains("Rule id: 1 is duplicated"));
    let without_id = format!("SecRuleScript {script} \"phase:1,pass\"\n");
    assert!(load(&without_id).err().unwrap().to_string().contains("Rules must have an ID"));
}

/// The `setvar`s of a `SecRuleScript` run when its script matches, as a
/// `SecRule`'s run when its operator matches. (They ran before the
/// script, whatever it returned.)
#[test]
fn the_setvars_of_a_script_run_when_it_matches() {
    let ms = ModSecurity::new();
    let set = |name: &str, returns: &str| {
        let script = temp_script(&format!("returns-{name}.lua"), &format!("function main() return {returns} end"));
        let mut rules = crate::RulesBuilder::new();
        rules
            .load(&format!("SecRuleEngine On\nSecRuleScript {script} \"id:1,phase:1,pass,setvar:tx.score=+5\"\n"))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.collections.tx.get(b"score").map(<[u8]>::to_vec)
    };
    assert_eq!(set("match", "'matched'"), Some(b"5".to_vec()));
    assert_eq!(set("nil", "nil"), None);
}

/// A transformation is named as in a rule: in any case, and by its whole
/// name. A name that is not one changes nothing and is logged.
#[test]
fn transformation_names() {
    let ms = ModSecurity::new();
    let (rules, log) = rules_with_log();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.collections.tx.set(b"v", b"aB");
    let path = temp_script(
        "transformation-names.lua",
        r#"
        function main()
            m.setvar("tx.upper", m.getvar("tx.v", "UPPERCASE"))
            m.setvar("tx.longer", m.getvar("tx.v", "uppercaseX"))
            m.setvar("tx.list", m.getvar("tx.v", {"nosuch", "lowercase"}))
            return nil
        end
        "#,
    );
    Lua::from_script(&path).unwrap().run(&mut t, None);
    assert_eq!(t.collections.tx.get(b"upper"), Some(&b"AB"[..]));
    assert_eq!(t.collections.tx.get(b"longer"), Some(&b"aB"[..]));
    assert_eq!(t.collections.tx.get(b"list"), Some(&b"ab"[..]));
    let log = log.text();
    assert!(log.contains("[2] Lua: m.getvar(): unknown transformation: uppercaseX.\n"), "{log}");
    assert!(log.contains("[2] Lua: m.getvar(): unknown transformation: nosuch.\n"), "{log}");
}

/// `none` in a list of transformations drops the ones before it, as
/// `t:none` does in a rule, and `m.getvars` transforms each value as
/// `m.getvar` does.
#[test]
fn none_resets_and_getvars_transforms() {
    let ms = ModSecurity::new();
    let (rules, log) = rules_with_log();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.collections.tx.set(b"v", b" aB ");
    t.vars.args.set(b"one", b" aB ", 0);
    t.vars.args.set(b"two", b"Cd", 0);
    let path = temp_script(
        "none-and-getvars.lua",
        r#"
        function main()
            m.setvar("tx.reset", m.getvar("tx.v", {"lowercase", "none", "trim"}))
            m.setvar("tx.reset_any_case", m.getvar("tx.v", {"lowercase", "NONE", "trim"}))
            m.setvar("tx.last_none", m.getvar("tx.v", {"lowercase", "trim", "none"}))
            m.setvar("tx.only_none", m.getvar("tx.v", "none"))
            m.setvar("tx.two_nones", m.getvar("tx.v", {"trim", "none", "uppercase", "none", "lowercase"}))

            local joined = function(list)
                local out = ""
                for _, entry in ipairs(list) do
                    out = out .. entry.name .. "=[" .. entry.value .. "]"
                end
                return out
            end
            m.setvar("tx.plain", joined(m.getvars("ARGS")))
            m.setvar("tx.one", joined(m.getvars("ARGS", "uppercase")))
            m.setvar("tx.list", joined(m.getvars("ARGS", {"uppercase", "none", "trim", "lowercase", "nosuch"})))
            return nil
        end
        "#,
    );
    Lua::from_script(&path).unwrap().run(&mut t, None);
    let tx = |name: &[u8]| t.collections.tx.get(name).map(|v| String::from_utf8_lossy(v).into_owned());
    assert_eq!(tx(b"reset").as_deref(), Some("aB"));
    assert_eq!(tx(b"reset_any_case").as_deref(), Some("aB"));
    assert_eq!(tx(b"last_none").as_deref(), Some(" aB "));
    assert_eq!(tx(b"only_none").as_deref(), Some(" aB "));
    assert_eq!(tx(b"two_nones").as_deref(), Some(" ab "));
    assert_eq!(tx(b"plain").as_deref(), Some("ARGS:one=[ aB ]ARGS:two=[Cd]"));
    assert_eq!(tx(b"one").as_deref(), Some("ARGS:one=[ AB ]ARGS:two=[CD]"));
    assert_eq!(tx(b"list").as_deref(), Some("ARGS:one=[ab]ARGS:two=[cd]"));
    let log = log.text();
    assert!(log.contains("[2] Lua: m.getvars(): unknown transformation: nosuch.\n"), "{log}");
}
