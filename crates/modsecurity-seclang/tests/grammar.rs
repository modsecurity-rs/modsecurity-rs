//! The grammar, one form or quirk at a time: the syntax tree of each
//! input, inline (`common::render`, which also checks that reading the
//! input at once and statement by statement agree). The quirks are those
//! the comments of `src/seclang.pest` describe.

mod common;

use common::render;
use insta::assert_snapshot;

/// Blank lines, white space and comments: no statement.
#[test]
fn blank_lines_and_comments_only() {
    assert_snapshot!(render(b"\n  \t\n# a comment\n\r\n"), @"");
}

/// A directive cut short by the end of its line.
#[test]
fn an_error_at_the_end_of_a_line() {
    assert_snapshot!(render(b"SecAction \"id:1\"\nSecRule ARGS \n"), @r#"
        @0 Action
          @11 id "id:1"
        error @30: Unexpected end of line.
    "#);
}

/// A character where the grammar takes none.
#[test]
fn an_error_on_a_character() {
    assert_snapshot!(render(b"SecAction \"id:1\"\nSecRule ARGS \"@rx a\" \"id:2\" x\n"), @r#"
        @0 Action
          @11 id "id:1"
        error @45: Invalid input: x
    "#);
}

/// A backslash at the end of a line continues the directive (`cont`), also inside a quoted action list.
#[test]
fn line_continuation() {
    assert_snapshot!(render(b"SecRule ARGS \\\n    \"@rx a\" \\\n    \"id:1,\\\n    pass\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx a" (quoted) param ["a"]
          @34 id "id:1"
          @45 pass "pass"
    "#);
}

/// A carriage return before the line feed is part of the line end, also at the end of a setting (`line_end`).
#[test]
fn crlf_line_ends() {
    assert_snapshot!(render(b"SecRuleEngine On\r\nSecAction \"id:1,pass\"\r\nSecFoo bar\r\r\n"), @r#"
        @0 Setting SecRuleEngine rest " On"
        @18 Action
          @29 id "id:1"
          @34 pass "pass"
        @41 Setting SecFoo rest " bar"
    "#);
}

/// `# SecRule ... \` comments out the lines it continues on, up to the first line that does not end with a backslash (`comment`).
#[test]
fn a_commented_out_rule_comments_out_its_continuation_lines() {
    assert_snapshot!(render(b"# SecRule ARGS \"@rx a\" \\\n  \"id:1,\\\n  pass\"\nSecAction \"id:2\"\n"), @r#"
        @43 Action
          @54 id "id:2"
    "#);
}

/// The line feeds after the first line of a commented out rule are part of it (`comment_gap`): the next line is commented out too.
#[test]
fn a_commented_out_rule_with_blank_lines_after_it() {
    assert_snapshot!(render(b"#SecRule ARGS \"@rx a\" \\\n\n  \"id:1,pass\"\nSecAction \"id:2\"\n"), @r#"
        @39 Action
          @50 id "id:2"
    "#);
}

#[test]
fn a_commented_out_action() {
    assert_snapshot!(render(b"# SecAction \\\n  \"id:1,pass\"\nSecAction \"id:2\"\n"), @r#"
        @28 Action
          @39 id "id:2"
    "#);
}

/// A comment that is not a `SecRule` or `SecAction` ends at its line, backslash or not.
#[test]
fn another_comment_ends_at_its_line() {
    assert_snapshot!(render(b"# a note \\\nSecAction \"id:2\"\n"), @r#"
        @11 Action
          @22 id "id:2"
    "#);
}

/// After a rule without actions on its line, the next line may hold its actions (`rule_end`)...
#[test]
fn actions_on_the_next_line() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\n  \"id:1,pass\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx a" (quoted) param ["a"]
          @24 id "id:1"
          @29 pass "pass"
    "#);
}

/// ... unless it is a directive or a comment.
#[test]
fn a_directive_or_comment_on_the_next_line_is_not_actions() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\nSecAction \"id:2\"\nSecRule ARGS \"@rx b\"\n# id:3\nSecRule ARGS \"@rx c\"\nInclude x.conf\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx a" (quoted) param ["a"]
          (no actions)
        @21 Action
          @32 id "id:2"
        @38 Rule
          target ARGS
          operator @rx raw "@rx b" (quoted) param ["b"]
          (no actions)
        @66 Rule
          target ARGS
          operator @rx raw "@rx c" (quoted) param ["c"]
          (no actions)
        @87 Setting Include rest " x.conf"
    "#);
}

#[test]
fn actions_right_after_the_operator() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\"id:1\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx a" (quoted) param ["a"]
          @21 id "id:1"
    "#);
}

/// No actions, and an empty action list, are told apart.
#[test]
fn a_rule_without_actions() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\nSecRule ARGS \"@rx b\" \"\"\nSecAction \"\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx a" (quoted) param ["a"]
          (no actions)
        @21 Rule
          target ARGS
          operator @rx raw "@rx b" (quoted) param ["b"]
          (empty action list)
        @45 Action
          (empty action list)
    "#);
}

#[test]
fn keywords_in_any_case() {
    assert_snapshot!(render(b"secrule ARGS a \"id:1\"\nSECACTION \"id:2\"\nsecruleengine On\n"), @r#"
        @0 Rule
          target ARGS
          operator (no name) raw "a" param ["a"]
          @16 id "id:1"
        @22 Action
          @33 id "id:2"
        @39 Setting secruleengine rest " On"
    "#);
}

/// `SecRuleScript` takes a path, plain or quoted (`value`), with optional actions.
#[test]
fn sec_rule_script() {
    assert_snapshot!(render(b"SecRuleScript a.lua\nSecRuleScript \"b c.lua\" \"id:1\"\nSecRuleScript \"\'d e.lua\'\" \"id:2\"\n"), @r#"
        @0 Script "a.lua"
          (no actions)
        @20 Script "b c.lua" (quoted)
          @45 id "id:1"
        @51 Script "d e.lua" (quoted)
          @78 id "id:2"
    "#);
}

/// `SecRuleUpdateTargetBy{Id,Tag,Msg}`: the selector is a word, a quoted value or a word in single quotes (`update_value`).
/// A word in single quotes holds no white space: see `a_selector_in_single_quotes_is_one_word`.
#[test]
fn update_target() {
    assert_snapshot!(render(b"SecRuleUpdateTargetById 1 !ARGS:x\nSecRuleUpdateTargetByTag \'a\' ARGS\nSecRuleUpdateTargetByMsg \"a msg\" \"ARGS|!ARGS:y\"\nsecruleupdatetargetbyid 2-3 ARGS\n"), @r#"
        @0 UpdateTarget by Id "1"
          target !ARGS key "x"
        @34 UpdateTarget by Tag "a"
          target ARGS
        @68 UpdateTarget by Msg "a msg" (quoted)
          target ARGS
          target !ARGS key "y"
        @116 UpdateTarget by Id "2-3"
          target ARGS
    "#);
}

#[test]
fn a_selector_in_single_quotes_is_one_word() {
    assert_snapshot!(render(b"SecRuleUpdateTargetByTag \'a b\' ARGS\n"), @r#"
        error @29: Invalid input: ' ARGS
    "#);
}

/// A longer keyword is a setting.
#[test]
fn update_by_needs_white_space_after_it() {
    assert_snapshot!(render(b"SecRuleUpdateTargetByIdx 1 ARGS\n"), @r#"
        @0 Setting SecRuleUpdateTargetByIdx rest " 1 ARGS"
    "#);
}

#[test]
fn update_action() {
    assert_snapshot!(render(b"SecRuleUpdateActionById 1 \"t:none,pass\"\nSecRuleUpdateActionById 2:3 deny\n"), @r#"
        @0 UpdateAction "1"
          @27 t "t:none"
          @34 pass "pass"
        @40 UpdateAction "2:3"
          @68 deny "deny"
    "#);
}

/// Every other directive is a keyword and the rest of its line (`setting`).
#[test]
fn settings() {
    assert_snapshot!(render(b"SecRuleEngine On\nSecAuditLogParts ABIJDEFHZ\nSecResponseBodyMimeTypesClear\nInclude rules/*.conf\nSecMarker \"END\"\nSecUnknown  a \"b\" \\ c  \n"), @r#"
        @0 Setting SecRuleEngine rest " On"
        @17 Setting SecAuditLogParts rest " ABIJDEFHZ"
        @44 Setting SecResponseBodyMimeTypesClear rest ""
        @74 Setting Include rest " rules/*.conf"
        @95 Setting SecMarker rest " \"END\""
        @111 Setting SecUnknown rest "  a \"b\" \\ c  "
    "#);
}

/// A directive with a grammar of its own that does not parse is an error where it stops (`structured`); a longer keyword is a setting.
#[test]
fn a_structured_directive_that_does_not_parse_is_not_a_setting() {
    assert_snapshot!(render(b"SecRuleFoo bar\nSecActionX y\nSecAction\n"), @r#"
        @0 Setting SecRuleFoo rest " bar"
        @15 Setting SecActionX rest " y"
        error @28: Invalid input: SecAction
    "#);
}

/// Variables: `|` or `,` between them, `!` and `&`, `:` or `.` before a selector, in quotes or not.
#[test]
fn variables() {
    assert_snapshot!(render(b"SecRule ARGS|!ARGS:a,&TX:b|TX.c x \"id:1\"\nSecRule \"REQUEST_HEADERS:User-Agent|ARGS\" x \"id:2\"\n"), @r#"
        @0 Rule
          target ARGS
          target !ARGS key "a"
          target &TX key "b"
          target TX key "c"
          operator (no name) raw "x" param ["x"]
          @35 id "id:1"
        @41 Rule
          target REQUEST_HEADERS key "User-Agent"
          target ARGS
          operator (no name) raw "x" param ["x"]
          @86 id "id:2"
    "#);
}

/// A key may hold an escaped quote; in single quotes it may hold spaces, `,` and `|` (`key_quoted`); a regular expression is between slashes, also in single quotes.
#[test]
fn selectors() {
    assert_snapshot!(render(b"SecRule ARGS:a\\\"b x \"id:1\"\nSecRule ARGS:\'a b,c|d\' x \"id:2\"\nSecRule ARGS:/^a/|ARGS:\'/^b/\' x \"id:3\"\n"), @r#"
        @0 Rule
          target ARGS key "a\\\"b"
          operator (no name) raw "x" param ["x"]
          @21 id "id:1"
        @27 Rule
          target ARGS key "a b,c|d"
          operator (no name) raw "x" param ["x"]
          @53 id "id:2"
        @59 Rule
          target ARGS regex "^a"
          target ARGS regex "^b"
          operator (no name) raw "x" param ["x"]
          @92 id "id:3"
    "#);
}

/// Text in the form of a regular expression is not a key, also when it is not a valid one (`'/a b/'`).
#[test]
fn a_regular_expression_in_single_quotes_is_not_a_key() {
    assert_snapshot!(render(b"SecRule ARGS:\'/a b/\' x \"id:1\"\n"), @r#"
        error @23: Invalid input: "id:1"
    "#);
}

/// An operator is `@name` and a parameter, or a parameter alone (a regular expression); `!` negates it.
/// Unquoted, `@name` takes what follows the space as its parameter: `@detectSQLi "id:3"` has the parameter `"id:3"`, and no actions.
#[test]
fn operators() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a b\" \"id:1\"\nSecRule ARGS \"!@streq x\" \"id:2\"\nSecRule ARGS @detectSQLi \"id:3\"\nSecRule ARGS !@eq 1\nSecRule ARGS ^a$ \"id:4\"\nSecRule ARGS \"@unconditionalMatch \" \"id:5\"\nSecRule ARGS \"\" \"id:6\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx a b" (quoted) param ["a b"]
          @24 id "id:1"
        @30 Rule
          target ARGS
          operator ! @streq raw "@streq x" (quoted) param ["x"]
          @56 id "id:2"
        @62 Rule
          target ARGS
          operator @detectSQLi raw "@detectSQLi \"id:3\"" param ["\"id:3\""]
          (no actions)
        @94 Rule
          target ARGS
          operator ! @eq raw "@eq 1" param ["1"]
          (no actions)
        @114 Rule
          target ARGS
          operator (no name) raw "^a$" param ["^a$"]
          @132 id "id:4"
        @138 Rule
          target ARGS
          operator @unconditionalMatch raw "@unconditionalMatch " (quoted) param []
          @175 id "id:5"
        @181 Rule
          target ARGS
          operator (no name) raw "" (quoted) param []
          @198 id "id:6"
    "#);
}

/// `@word` followed by something else than white space, a quote or the line end starts a parameter (`op_name`).
#[test]
fn an_at_word_not_followed_by_white_space_is_a_parameter() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx(a)\" \"id:1\"\nSecRule ARGS @rx(a) \"id:2\"\n"), @r#"
        @0 Rule
          target ARGS
          operator (no name) raw "@rx(a)" (quoted) param ["@rx(a)"]
          @23 id "id:1"
        @29 Rule
          target ARGS
          operator (no name) raw "@rx(a)" param ["@rx(a)"]
          @50 id "id:2"
    "#);
}

/// The texts between macros keep their escapes, backslash included; a `%` that does not start a macro is text.
#[test]
fn operator_parameter_escapes() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\\\"b\\\\c\\%{d} 100%\" \"id:1\"\nSecRule ARGS a\\ b \"id:2\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx a\\\"b\\\\c\\%{d} 100%" (quoted) param ["a\\\"b\\\\c\\%{d} 100%"]
          @38 id "id:1"
        @44 Rule
          target ARGS
          operator (no name) raw "a\\ b" param ["a\\ b"]
          @63 id "id:2"
    "#);
}

/// `%{VAR}`, `%{VAR.key}`, `%{VAR:/re/}`, and a `%` right after a macro is part of it (`macro_ref`).
#[test]
fn macros() {
    assert_snapshot!(render(b"SecRule ARGS \"@streq %{TX.a}x%{MATCHED_VAR}%%{ARGS:/^b/}\" \"id:1\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @streq raw "@streq %{TX.a}x%{MATCHED_VAR}%%{ARGS:/^b/}" (quoted) param [%{TX key "a"} "x" %{MATCHED_VAR} %{ARGS regex "^b"}]
          @59 id "id:1"
    "#);
}

/// As in libmodsecurity: a list missing its closing quote ends at the end of the line (`actions`).
#[test]
fn an_action_list_without_its_closing_quote_ends_at_the_line_end() {
    assert_snapshot!(render(b"SecAction \"id:1,pass\nSecAction \"id:2\"\n"), @r#"
        @0 Action
          @11 id "id:1"
          @16 pass "pass"
        @21 Action
          @32 id "id:2"
    "#);
}

/// White space and continuations around the commas; none before the closing quote.
#[test]
fn white_space_in_action_lists() {
    assert_snapshot!(render(b"SecAction \" id:1 , pass\"\nSecAction \"id:2,pass \"\n"), @r#"
        @0 Action
          @12 id "id:1"
          @19 pass "pass"
        error @46: Invalid input: "
    "#);
}

/// `setvar`: set, add, subtract, unset, in single quotes, with `.` or `:`, and a key with a single quote in it (`setvar`).
#[test]
fn setvar() {
    assert_snapshot!(render(b"SecAction \"id:1,setvar:tx.a=1,setvar:tx.b=+%{tx.c},setvar:tx.d=-1,setvar:!tx.e,setvar:\'tx.f=a b\',setvar:\'!tx.g\',setvar:tx.h\'i=1,setvar:TX:j,SETVAR:tx.k\"\n"), @r#"
        @0 Action
          @11 id "id:1"
          @16 setvar tx . ["a"] = ["1"]
          @30 setvar tx . ["b"] =+ [%{tx key "c"}]
          @51 setvar tx . ["d"] =- ["1"]
          @66 setvar !tx . ["e"]
          @79 setvar tx . ["f"] = ["a b"]
          @97 setvar !tx . ["g"]
          @112 setvar tx . ["h'i"] = ["1"]
          @128 setvar TX . ["j"]
          @140 setvar tx . ["k"]
    "#);
}

#[test]
fn initcol() {
    assert_snapshot!(render(b"SecAction \"id:1,initcol:ip=%{REMOTE_ADDR}_%{tx.ua_hash},INITCOL:global=global\"\n"), @r#"
        @0 Action
          @11 id "id:1"
          @16 initcol ip = [%{REMOTE_ADDR} "_" %{tx key "ua_hash"}]
          @56 initcol global = ["global"]
    "#);
}

/// The actions whose value may hold macros, in single or double quotes or none (`macro_action`).
#[test]
fn actions_with_macros() {
    assert_snapshot!(render(b"SecAction \"id:1,msg:\'a %{TX.b} c\',MSG:x,logdata:\'%{MATCHED_VAR}\',tag:\'a,b\',setenv:x=%{tx.a},expirevar:tx.a=60,redirect:http://a/b,setuid:%{ARGS.u},setsid:s,setrsc:r\"\n"), @r#"
        @0 Action
          @11 id "id:1"
          @16 msg: ["a " %{TX key "b"} " c"]
          @34 MSG: ["x"]
          @40 logdata: [%{MATCHED_VAR}]
          @65 tag: ["a,b"]
          @75 setenv: ["x=" %{tx key "a"}]
          @92 expirevar: ["tx.a=60"]
          @110 redirect: ["http://a/b"]
          @130 setuid: [%{ARGS key "u"}]
          @147 setsid: ["s"]
          @156 setrsc: ["r"]
    "#);
}

/// Every other action keeps its whole text, quotes included (`plain_action`).
#[test]
fn plain_actions_keep_their_text() {
    assert_snapshot!(render(b"SecAction \"id:1,phase:2,t:lowercase,severity:\'CRITICAL\',ctl:ruleRemoveTargetById=1;ARGS:x,deny,ver:\'OWASP_CRS/4\',chain\"\n"), @r#"
        @0 Action
          @11 id "id:1"
          @16 phase "phase:2"
          @24 t "t:lowercase"
          @36 severity "severity:'CRITICAL'"
          @56 ctl "ctl:ruleRemoveTargetById=1;ARGS:x"
          @90 deny "deny"
          @95 ver "ver:'OWASP_CRS/4'"
          @113 chain "chain"
    "#);
}

/// A byte of the file above 0x7f is one character of the text the grammar reads (Latin-1), and its
/// own byte in the tree; offsets are offsets in the bytes of the file.
#[test]
fn bytes_beyond_ascii() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx \xe9\xff\" \"id:1,msg:\'\xe0\'\"\nSecAction \"id:2\"\n"), @r#"
        @0 Rule
          target ARGS
          operator @rx raw "@rx \xe9\xff" (quoted) param ["\xe9\xff"]
          @23 id "id:1"
          @28 msg: ["\xe0"]
        @37 Action
          @48 id "id:2"
    "#);
}
