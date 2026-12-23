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
        @0..16 Action
          @11..15 Id(1)
        error @30: Unexpected end of line.
    "#);
}

/// A character where the grammar takes none.
#[test]
fn an_error_on_a_character() {
    assert_snapshot!(render(b"SecAction \"id:1\"\nSecRule ARGS \"@rx a\" \"id:2\" x\n"), @r#"
        @0..16 Action
          @11..15 Id(1)
        error @45: Invalid input: x
    "#);
}

/// A backslash at the end of a line continues the directive (`cont`), also inside a quoted action list.
#[test]
fn line_continuation() {
    assert_snapshot!(render(b"SecRule ARGS \\\n    \"@rx a\" \\\n    \"id:1,\\\n    pass\"\n"), @r#"
        @0..50 Rule
          @8..12 target ARGS
          @19..26 operator @rx ["a"]
          @34..38 Id(1)
          @45..49 Pass
    "#);
}

/// A carriage return before the line feed is part of the line end, also at the end of a setting (`line_end`).
#[test]
fn crlf_line_ends() {
    assert_snapshot!(render(b"SecRuleEngine On\r\nSecAction \"id:1,pass\"\r\nSecMarker bar\r\r\n"), @r#"
        @0..16 Setting SecRuleEngine "On"
        @18..39 Action
          @29..33 Id(1)
          @34..38 Pass
        @41..54 Setting SecMarker "bar"
    "#);
}

/// `# SecRule ... \` comments out the lines it continues on, up to the first line that does not end with a backslash (`comment`).
#[test]
fn a_commented_out_rule_comments_out_its_continuation_lines() {
    assert_snapshot!(render(b"# SecRule ARGS \"@rx a\" \\\n  \"id:1,\\\n  pass\"\nSecAction \"id:2\"\n"), @r#"
        @43..59 Action
          @54..58 Id(2)
    "#);
}

/// The line feeds after the first line of a commented out rule are part of it (`comment_gap`): the next line is commented out too.
#[test]
fn a_commented_out_rule_with_blank_lines_after_it() {
    assert_snapshot!(render(b"#SecRule ARGS \"@rx a\" \\\n\n  \"id:1,pass\"\nSecAction \"id:2\"\n"), @r#"
        @39..55 Action
          @50..54 Id(2)
    "#);
}

#[test]
fn a_commented_out_action() {
    assert_snapshot!(render(b"# SecAction \\\n  \"id:1,pass\"\nSecAction \"id:2\"\n"), @r#"
        @28..44 Action
          @39..43 Id(2)
    "#);
}

/// A comment that is not a `SecRule` or `SecAction` ends at its line, backslash or not.
#[test]
fn another_comment_ends_at_its_line() {
    assert_snapshot!(render(b"# a note \\\nSecAction \"id:2\"\n"), @r#"
        @11..27 Action
          @22..26 Id(2)
    "#);
}

/// After a rule without actions on its line, the next line may hold its actions (`rule_end`)...
#[test]
fn actions_on_the_next_line() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\n  \"id:1,pass\"\n"), @r#"
        @0..34 Rule
          @8..12 target ARGS
          @13..20 operator @rx ["a"]
          @24..28 Id(1)
          @29..33 Pass
    "#);
}

/// ... unless it is a directive or a comment.
#[test]
fn a_directive_or_comment_on_the_next_line_is_not_actions() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\nSecAction \"id:2\"\nSecRule ARGS \"@rx b\"\n# id:3\nSecRule ARGS \"@rx c\"\nInclude x.conf\n"), @r#"
        @0..20 Rule
          @8..12 target ARGS
          @13..20 operator @rx ["a"]
        @21..37 Action
          @32..36 Id(2)
        @38..58 Rule
          @46..50 target ARGS
          @51..58 operator @rx ["b"]
        @66..86 Rule
          @74..78 target ARGS
          @79..86 operator @rx ["c"]
        @87..101 Setting Include "x.conf"
    "#);
}

#[test]
fn actions_right_after_the_operator() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\"id:1\"\n"), @r#"
        @0..26 Rule
          @8..12 target ARGS
          @13..20 operator @rx ["a"]
          @21..25 Id(1)
    "#);
}

/// No actions, or an empty list of them.
#[test]
fn a_rule_without_actions() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\nSecRule ARGS \"@rx b\" \"\"\nSecAction \"\"\n"), @r#"
        @0..20 Rule
          @8..12 target ARGS
          @13..20 operator @rx ["a"]
        @21..44 Rule
          @29..33 target ARGS
          @34..41 operator @rx ["b"]
        @45..57 Action
    "#);
}

#[test]
fn keywords_in_any_case() {
    assert_snapshot!(render(b"secrule ARGS a \"id:1\"\nSECACTION \"id:2\"\nsecruleengine On\n"), @r#"
        @0..21 Rule
          @8..12 target ARGS
          @13..14 operator @rx ["a"]
          @16..20 Id(1)
        @22..38 Action
          @33..37 Id(2)
        @39..55 Setting SecRuleEngine "On"
    "#);
}

/// `SecRuleScript` takes a path, plain or quoted (`value`), with actions.
#[test]
fn sec_rule_script() {
    assert_snapshot!(render(b"SecRuleScript a.lua \"id:3\"\nSecRuleScript \"b c.lua\" \"id:1\"\nSecRuleScript \"\'d e.lua\'\" \"id:2\"\n"), @r#"
        @0..26 Script "a.lua"
          @21..25 Id(3)
        @27..57 Script "b c.lua"
          @52..56 Id(1)
        @58..90 Script "d e.lua"
          @85..89 Id(2)
    "#);
}

/// `SecRuleUpdateTargetBy{Id,Tag,Msg}`: the selector is a word, a quoted value or a word in single quotes (`update_value`).
/// A word in single quotes holds no white space: see `a_selector_in_single_quotes_is_one_word`.
#[test]
fn update_target() {
    assert_snapshot!(render(b"SecRuleUpdateTargetById 1 !ARGS:x\nSecRuleUpdateTargetByTag \'a\' ARGS\nSecRuleUpdateTargetByMsg \"a msg\" \"ARGS|!ARGS:y\"\nsecruleupdatetargetbyid 2 ARGS\n"), @r#"
        @0..33 UpdateTarget Id(1)
          @26..33 target !ARGS key "x"
        @34..67 UpdateTarget Tag("a")
          @63..67 target ARGS
        @68..115 UpdateTarget Msg("a msg")
          @102..106 target ARGS
          @107..114 target !ARGS key "y"
        @116..146 UpdateTarget Id(2)
          @142..146 target ARGS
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
        error @0: Invalid input: SecRuleUpdateTargetByIdx 1 ARGS
    "#);
}

#[test]
fn update_action() {
    assert_snapshot!(render(b"SecRuleUpdateActionById 1 \"t:none,pass\"\nSecRuleUpdateActionById '2' deny\n"), @r#"
        @0..39 UpdateAction 1
          @27..33 Transformation(None, "t:none")
          @34..38 Pass
        @40..72 UpdateAction 2
          @68..72 Deny
    "#);
}

/// Every other directive is a keyword and the rest of its line (`setting`).
#[test]
fn settings() {
    assert_snapshot!(render(b"SecRuleEngine On\nSecAuditLogParts ABIJDEFHZ\nSecResponseBodyMimeTypesClear\nInclude rules/*.conf\nSecMarker \"END\"\nSecUnknown  a \"b\" \\ c  \n"), @r#"
        @0..16 Setting SecRuleEngine "On"
        @17..43 Setting SecAuditLogParts "ABIJDEFHZ"
        @44..73 Setting SecResponseBodyMimeTypesClear ""
        @74..94 Setting Include "rules/*.conf"
        @95..110 Setting SecMarker "END"
        error @111: Invalid input: SecUnknown  a "b" \ c
    "#);
}

/// A directive with a grammar of its own that does not parse is an error where it stops (`structured`)...
#[test]
fn a_structured_directive_that_does_not_parse_is_not_a_setting() {
    assert_snapshot!(render(b"SecAction\n"), @r#"
        error @0: Invalid input: SecAction
    "#);
}

/// ... a longer keyword is a setting, which SecLang does not have.
#[test]
fn a_keyword_that_starts_as_another() {
    assert_snapshot!(render(b"SecRuleFoo bar\n"), @r#"
        error @0: Invalid input: SecRuleFoo bar
    "#);
    assert_snapshot!(render(b"SecActionX y\n"), @r#"
        error @0: Invalid input: SecActionX y
    "#);
}

/// Variables: `|` or `,` between them, `!` and `&`, `:` or `.` before a selector, in quotes or not.
#[test]
fn variables() {
    assert_snapshot!(render(b"SecRule ARGS|!ARGS:a,&TX:b|TX.c x \"id:1\"\nSecRule \"REQUEST_HEADERS:User-Agent|ARGS\" x \"id:2\"\n"), @r#"
        @0..40 Rule
          @8..12 target ARGS
          @13..20 target !ARGS key "a"
          @21..26 target &TX key "b"
          @27..31 target TX key "c"
          @32..33 operator @rx ["x"]
          @35..39 Id(1)
        @41..91 Rule
          @50..76 target REQUEST_HEADERS key "User-Agent"
          @77..81 target ARGS
          @83..84 operator @rx ["x"]
          @86..90 Id(2)
    "#);
}

/// A key may hold an escaped quote; in single quotes it may hold spaces, `,` and `|` (`key_quoted`); a regular expression is between slashes, also in single quotes.
#[test]
fn selectors() {
    assert_snapshot!(render(b"SecRule ARGS:a\\\"b x \"id:1\"\nSecRule ARGS:\'a b,c|d\' x \"id:2\"\nSecRule ARGS:/^a/|ARGS:\'/^b/\' x \"id:3\"\n"), @r#"
        @0..26 Rule
          @8..17 target ARGS key "a\\\"b"
          @18..19 operator @rx ["x"]
          @21..25 Id(1)
        @27..58 Rule
          @35..49 target ARGS key "a b,c|d"
          @50..51 operator @rx ["x"]
          @53..57 Id(2)
        @59..97 Rule
          @67..76 target ARGS regex "^a"
          @77..88 target ARGS regex "^b"
          @89..90 operator @rx ["x"]
          @92..96 Id(3)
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
/// Unquoted, `@name` takes what follows the space as its parameter: `@contains "id:3"` has the parameter `"id:3"`, and no actions.
#[test]
fn operators() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a b\" \"id:1\"\nSecRule ARGS \"!@streq x\" \"id:2\"\nSecRule ARGS @contains \"id:3\"\nSecRule ARGS !@eq 1\nSecRule ARGS ^a$ \"id:4\"\nSecRule ARGS \"@unconditionalMatch \" \"id:5\"\n"), @r#"
        @0..29 Rule
          @8..12 target ARGS
          @13..22 operator @rx ["a b"]
          @24..28 Id(1)
        @30..61 Rule
          @38..42 target ARGS
          @43..54 operator !@streq ["x"]
          @56..60 Id(2)
        @62..91 Rule
          @70..74 target ARGS
          @75..91 operator @contains ["\"id:3\""]
        @92..111 Rule
          @100..104 target ARGS
          @105..111 operator !@eq ["1"]
        @112..135 Rule
          @120..124 target ARGS
          @125..128 operator @rx ["^a$"]
          @130..134 Id(4)
        @136..178 Rule
          @144..148 target ARGS
          @149..171 operator @unconditionalMatch []
          @173..177 Id(5)
    "#);
}

/// `@word` followed by something else than white space, a quote or the line end is not the name of an operator (`op_name`), nor a regular expression.
#[test]
fn an_at_word_not_followed_by_white_space() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx(a)\" \"id:1\"\n"), @r#"
        error @13: Unknown operator: @rx(a)
    "#);
    assert_snapshot!(render(b"SecRule ARGS @rx(a) \"id:2\"\n"), @r#"
        error @13: Unknown operator: @rx(a)
    "#);
    assert_snapshot!(render(b"SecRule ARGS \"\" \"id:3\"\n"), @r#"
        error @13: Expecting an operator or a regular expression.
    "#);
}

/// The texts between macros keep their escapes, backslash included; a `%` that does not start a macro is text.
#[test]
fn operator_parameter_escapes() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\\\"b\\\\c\\%{d} 100%\" \"id:1\"\nSecRule ARGS a\\ b \"id:2\"\n"), @r#"
        @0..43 Rule
          @8..12 target ARGS
          @13..36 operator @rx ["a\\\"b\\\\c\\%{d} 100%"]
          @38..42 Id(1)
        @44..68 Rule
          @52..56 target ARGS
          @57..61 operator @rx ["a\\ b"]
          @63..67 Id(2)
    "#);
}

/// `%{VAR}`, `%{VAR.key}`, `%{VAR:/re/}`, and a `%` right after a macro is part of it (`macro_ref`).
#[test]
fn macros() {
    assert_snapshot!(render(b"SecRule ARGS \"@streq %{TX.a}x%{MATCHED_VAR}%%{ARGS:/^b/}\" \"id:1\"\n"), @r#"
        @0..64 Rule
          @8..12 target ARGS
          @13..57 operator @streq [%{TX key "a"}@21..28 "x" %{MATCHED_VAR}@29..44 %{ARGS regex "^b"}@44..56]
          @59..63 Id(1)
    "#);
}

/// As in libmodsecurity: a list missing its closing quote ends at the end of the line (`actions`).
#[test]
fn an_action_list_without_its_closing_quote_ends_at_the_line_end() {
    assert_snapshot!(render(b"SecAction \"id:1,pass\nSecAction \"id:2\"\n"), @r#"
        @0..20 Action
          @11..15 Id(1)
          @16..20 Pass
        @21..37 Action
          @32..36 Id(2)
    "#);
}

/// White space and continuations around the commas; none before the closing quote.
#[test]
fn white_space_in_action_lists() {
    assert_snapshot!(render(b"SecAction \" id:1 , pass\"\nSecAction \"id:2,pass \"\n"), @r#"
        @0..24 Action
          @12..16 Id(1)
          @19..23 Pass
        error @46: Invalid input: "
    "#);
}

/// `setvar`: set, add, subtract, unset, in single quotes, with `.` or `:`, and a key with a single quote in it (`setvar`).
#[test]
fn setvar() {
    assert_snapshot!(render(b"SecAction \"id:1,setvar:tx.a=1,setvar:tx.b=+%{tx.c},setvar:tx.d=-1,setvar:!tx.e,setvar:\'tx.f=a b\',setvar:\'!tx.g\',setvar:tx.h\'i=1,setvar:TX:j,SETVAR:tx.k\"\n"), @r#"
        @0..152 Action
          @11..15 Id(1)
          @16..29 SetVar Tx ["a"] = ["1"]
          @30..50 SetVar Tx ["b"] += [%{TX key "c"}@43..50]
          @51..65 SetVar Tx ["d"] -= ["1"]
          @66..78 SetVar Tx ["e"] unset
          @79..96 SetVar Tx ["f"] = ["a b"]
          @97..111 SetVar Tx ["g"] unset
          @112..127 SetVar Tx ["h'i"] = ["1"]
          @128..139 SetVar Tx ["j"] = 1
          @140..151 SetVar Tx ["k"] = 1
    "#);
}

#[test]
fn initcol() {
    assert_snapshot!(render(b"SecAction \"id:1,initcol:ip=%{REMOTE_ADDR}_%{tx.ua_hash},INITCOL:global=global\"\n"), @r#"
        @0..78 Action
          @11..15 Id(1)
          @16..55 InitCol Ip [%{REMOTE_ADDR}@27..41 "_" %{TX key "ua_hash"}@42..55]
          @56..77 InitCol Global ["global"]
    "#);
}

/// The actions whose value may hold macros, in single or double quotes or none (`macro_action`).
#[test]
fn actions_with_macros() {
    assert_snapshot!(render(b"SecAction \"id:1,msg:\'a %{TX.b} c\',MSG:x,logdata:\'%{MATCHED_VAR}\',tag:\'a,b\',setenv:x=%{tx.a},expirevar:tx.a=60,redirect:http://a/b,setuid:%{ARGS.u},setsid:s,setrsc:r\"\n"), @r#"
        @0..165 Action
          @11..15 Id(1)
          @16..33 Msg ["a " %{TX key "b"}@23..30 " c"]
          @34..39 Msg ["x"]
          @40..64 LogData [%{MATCHED_VAR}@49..63]
          @65..74 Tag ["a,b"]
          @75..91 SetEnv ["x=" %{TX key "a"}@84..91]
          @92..109 ExpireVar ["tx.a=60"]
          @110..129 Redirect ["http://a/b"]
          @130..146 SetUid [%{ARGS key "u"}@137..146]
          @147..155 SetSid ["s"]
          @156..164 SetRsc ["r"]
    "#);
}

/// The value of every other action is read whole (`plain_action`).
#[test]
fn plain_actions() {
    assert_snapshot!(render(b"SecAction \"id:1,phase:2,t:lowercase,severity:\'CRITICAL\',ctl:ruleRemoveTargetById=1;ARGS:x,deny,ver:\'OWASP_CRS/4\',chain\"\n"), @r#"
        @0..119 Action
          @11..15 Id(1)
          @16..23 Phase(RequestBody)
          @24..35 Transformation(LowerCase, "t:lowercase")
          @36..55 Severity(2)
          @56..89 Ctl(RemoveTargetById(1, "ARGS:x"))
          @90..94 Deny
          @95..112 Ver("OWASP_CRS/4")
          @113..118 Chain
    "#);
}

/// A byte of the file above 0x7f is one character of the text the grammar reads (Latin-1), and its
/// own byte in the tree; offsets are offsets in the bytes of the file.
#[test]
fn bytes_beyond_ascii() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx \xe9\xff\" \"id:1,msg:\'\xe0\'\"\nSecAction \"id:2\"\n"), @r#"
        @0..36 Rule
          @8..12 target ARGS
          @13..21 operator @rx ["\xe9\xff"]
          @23..27 Id(1)
          @28..35 Msg ["\xe0"]
        @37..53 Action
          @48..52 Id(2)
    "#);
}

/// A setting's value is read in the form of its directive (`setting::SETTINGS`): a word, or a value in one of its forms.
#[test]
fn setting_values() {
    assert_snapshot!(render(b"secruleengine on\nSecArgumentSeparator \"&\"\nSecArgumentSeparator & ;\nSecMarker 'END'\nSecRuleRemoveByMsg \"'caf\xc3\xa9 \xff'\"\n"), @r#"
        @0..16 Setting SecRuleEngine "On"
        @17..41 Setting SecArgumentSeparator "&"
        @42..66 Setting SecArgumentSeparator "& ;"
        @67..82 Setting SecMarker "END"
        @83..113 Setting SecRuleRemoveByMsg "café �"
    "#);
}

/// The ones that are not in the form of the directive (a path is ASCII).
#[test]
fn setting_values_that_are_refused() {
    let refused = |line: &[u8]| {
        let error = render(line);
        error.strip_prefix("error @0: ").unwrap_or_else(|| panic!("{error}")).trim_end().to_string()
    };
    assert_eq!(refused(b"SecRuleEngine Maybe\n"), "Invalid value for SecRuleEngine: Maybe");
    assert_eq!(refused(b"SecRequestBodyLimit 12x\n"), "Invalid input: x");
    let path = refused(b"SecUploadDir \"/tmp/\xe9 \xff\"\n");
    assert_eq!(path, "Invalid value for SecUploadDir: \"/tmp/\u{fffd} \u{fffd}\"");
    assert_eq!(refused(b"SecHashKey x\n"), "Invalid input:  x");
}
