//! The values directives get: what is left of the text after a directive's
//! keyword once the white space and the quotes around the value are taken
//! away, for the setting directives (in their forms, `setting::SETTINGS`)
//! and for the directives with a grammar of their own (`SecRuleUpdate...`,
//! `SecRuleScript`).

use modsecurity_seclang::{Directive, Rules, Setting, Source, SyntaxErrorKind, statements};

/// Directives whose values are written in each of the forms of the
/// setting directives the tests read.
#[derive(Debug, Clone, Copy)]
enum Form {
    /// A path, plain or quoted.
    Path,
    /// A path, plain or quoted, of a file that is written.
    LogPath,
    /// A number.
    Number,
    /// Text up to the end of the line, single quotes included.
    Text,
    /// Text up to the end of the line, plain or quoted, in double or
    /// single quotes.
    CleanText,
    IdList,
    Marker,
    Include,
    QuotedText,
    WebAppId,
}

impl Form {
    /// A directive whose value is written in this form.
    fn directive(self) -> &'static str {
        match self {
            Form::Path => "SecUploadDir",
            Form::LogPath => "SecAuditLog",
            Form::Number => "SecRequestBodyLimit",
            Form::Text => "SecHttpBlKey",
            Form::CleanText => "SecRuleRemoveByTag",
            Form::IdList => "SecRuleRemoveById",
            Form::Marker => "SecMarker",
            Form::Include => "Include",
            Form::QuotedText => "SecComponentSignature",
            Form::WebAppId => "SecWebAppId",
        }
    }
}

/// The value of the setting written as `form`, with `rest` after its
/// keyword, or why it is refused.
fn setting(form: Form, rest: &str) -> Result<String, String> {
    let line = format!("{}{rest}\n", form.directive());
    let source = Source::new(line.as_bytes());
    match statements(&source).next() {
        Some(Ok(s)) => match s.directive {
            Directive::Setting { value, .. } => Ok(value),
            d => panic!("{line:?} is not a setting: {d:?}"),
        },
        Some(Err(e)) => match e.kind {
            SyntaxErrorKind::Refused(message) => Err(message.replace(&format!(" for {}", form.directive()), "")),
            kind => panic!("{line:?}: {kind:?}"),
        },
        None => panic!("{line:?} is no directive"),
    }
}

/// The selector of a `SecRuleUpdateTargetBy...` or the id of a
/// `SecRuleUpdateActionById`, or the path of a `SecRuleScript`, in `line`;
/// or why it is refused.
fn directive_value(line: &str) -> Result<String, String> {
    let source = Source::new(line.as_bytes());
    Ok(match statements(&source).next().unwrap() {
        Ok(s) => match s.directive {
            Directive::UpdateTarget { rules: Rules::Id(id), .. } | Directive::UpdateAction { id, .. } => id.to_string(),
            Directive::UpdateTarget { rules: Rules::Tag(text) | Rules::Msg(text), .. } => text,
            Directive::Script { path, .. } => path,
            d => panic!("not a directive with a value: {d:?}"),
        },
        Err(e) => match e.kind {
            SyntaxErrorKind::Refused(message) => return Err(message),
            kind => panic!("{line:?}: {kind:?}"),
        },
    })
}

fn ok(s: &str) -> Result<String, String> {
    Ok(s.to_string())
}

#[test]
fn white_space_around_a_value() {
    // The white space before a value separates it from the keyword, and
    // the white space after it is not part of it either.
    for (rest, value) in [
        (" /a", "/a"),
        ("  /a", "/a"),
        ("\t/a", "/a"),
        ("\t\t/a", "/a"),
        (" \t/a", "/a"),
        ("  \t /a", "/a"),
        (" /a  ", "/a"),
        (" /a \t", "/a"),
        (" /a \r", "/a"),
        ("   /a b  ", "/a b"),
        (" /a b # c", "/a b"),
    ] {
        assert_eq!(setting(Form::Path, rest), ok(value), "{rest:?}");
        assert_eq!(setting(Form::LogPath, rest), ok(value), "{rest:?}");
    }
    for (rest, value) in [
        (" 'a b'", "a b"),
        (" a b  ", "a b"),
        ("\ta\tb\t", "a\tb"),
        (" \t a ", "a"),
        (" ' a ' ", " a "),
        (" \t'a'", "a"),
    ] {
        assert_eq!(setting(Form::CleanText, rest), ok(value), "{rest:?}");
    }
    for (rest, value) in [(" 12", "12"), ("\t12", "12"), ("  12", "12"), (" \t12 ", "12")] {
        assert_eq!(setting(Form::Number, rest), ok(value), "{rest:?}");
    }
    for (rest, value) in [(" 'a b' ", "'a b'"), ("\t a\tb", "a\tb")] {
        assert_eq!(setting(Form::Text, rest), ok(value), "{rest:?}");
    }
}

#[test]
fn trailing_comments() {
    // A `#` after a free text value is part of it (the configuration has
    // comment lines, not comments at the end of a line); after a value
    // that cannot have one, it starts a comment.
    assert_eq!(setting(Form::Text, " a # c"), ok("a # c"));
    assert_eq!(setting(Form::CleanText, " a # c"), ok("a # c"));
    assert_eq!(setting(Form::IdList, " 1 2 # c"), ok("1 2 # c"));
    assert_eq!(setting(Form::Number, " 12 # c"), ok("12"));
    assert_eq!(setting(Form::Path, " /a # c"), ok("/a"));
    assert_eq!(setting(Form::Marker, " END # c"), ok("END"));
    assert_eq!(setting(Form::CleanText, " \"a\" # c"), ok("a"));
}

#[test]
fn quoted_values() {
    for (form, rest, value) in [
        (Form::Path, " \"/a b\"", "/a b"),
        (Form::Path, "  \"/a b\" ", "/a b"),
        (Form::Path, "\t\"/a\"", "/a"),
        (Form::Path, " \t\"/a\"", "/a"),
        (Form::LogPath, " \"/a b\"", "/a b"),
        // The white space inside the quotes is part of the value.
        (Form::Path, " \" /a b \"", " /a b "),
        (Form::CleanText, " \"\ta\tb\t\"", "\ta\tb\t"),
        (Form::CleanText, " \" a b \"", " a b "),
        (Form::CleanText, " \"'a'\"", "a"),
        (Form::CleanText, " \"' a '\"", " a "),
        (Form::CleanText, " \"'\"", "'"),
    ] {
        assert_eq!(setting(form, rest), ok(value), "{form:?} {rest:?}");
    }
    assert_eq!(setting(Form::Path, " \"/a"), Err("Invalid value: \"/a".to_string()));
    assert_eq!(setting(Form::CleanText, " \"a\" b"), Err("Invalid input:  b".to_string()));
    assert_eq!(setting(Form::CleanText, " \"\""), Err("Invalid value: \"\"".to_string()));
}

#[test]
fn values_of_white_space_only() {
    // White space only is no value.
    for form in [Form::Path, Form::CleanText, Form::IdList, Form::Text, Form::Number, Form::Marker] {
        for rest in ["", " ", "  ", " \t ", "\t"] {
            assert_eq!(setting(form, rest), Err("Invalid value: ".to_string()), "{form:?} {rest:?}");
        }
    }
}

#[test]
fn markers() {
    for (rest, marker) in [
        (" END", "END"),
        ("\tEND", "END"),
        ("  END", "END"),
        (" \t'END' ", "END"),
        (" \"END\"", "END"),
        ("  \"END\"", "END"),
        (" 'END'", "END"),
        (" \"'END'\"", "END"),
        (" \"END\"  # comment", "END"),
        (" 'END", "'END"),
        (" '", "'"),
        (" ''", ""),
    ] {
        assert_eq!(setting(Form::Marker, rest), ok(marker), "{rest:?}");
    }
    assert_eq!(setting(Form::Marker, " END x"), Err("Invalid input:  x".to_string()));
    assert_eq!(setting(Form::Marker, " \"END"), Err("Invalid value: \"END".to_string()));
}

#[test]
fn included_files() {
    for (rest, file) in [
        (" /a.conf", "/a.conf"),
        ("  /a.conf", "/a.conf"),
        (" \t /a.conf", "/a.conf"),
        (" \"/a b.conf\"", "/a b.conf"),
        ("\t\"/a.conf\"  # comment", "/a.conf"),
        (" /a.conf  ", "/a.conf"),
        (" /a b.conf", "/a b.conf"),
    ] {
        assert_eq!(setting(Form::Include, rest), ok(file), "{rest:?}");
    }
}

#[test]
fn id_lists() {
    for (rest, list) in [
        (" 1 2  3-5", "1 2  3-5"),
        ("  1 2  3-5  ", "1 2  3-5"),
        (" \t1 2\t", "1 2"),
        (" '1 2  3-5'", "1 2  3-5"),
        (" '1' '2'", "1' '2"),
        (" 1\t2", "1\t2"),
    ] {
        assert_eq!(setting(Form::IdList, rest), ok(list), "{rest:?}");
    }
    // A double quote ends the text: a quoted list is not a value.
    assert_eq!(setting(Form::IdList, " \"1 2  3-5\""), Err("Invalid value: \"1 2  3-5\"".to_string()));
    assert_eq!(setting(Form::IdList, " 1 \"2\""), Err("Invalid input:  \"2\"".to_string()));
}

#[test]
fn quoted_text() {
    // The value is between the quotes, both of them.
    for (rest, value) in [
        (" \"OWASP_CRS/4.0\"", "OWASP_CRS/4.0"),
        (" \"a b\"", "a b"),
        (" \" a b \"", " a b "),
        (" \"a\\\"b\"", "a\\\"b"),
        ("\t\"a b\"", "a b"),
    ] {
        assert_eq!(setting(Form::QuotedText, rest), ok(value), "{rest:?}");
    }
    for (rest, value) in [
        (" \"my app\"", "my app"),
        (" \" my app\"", " my app"),
        (" \"'my app'\"", "my app"),
        (" my app ", "my app"),
        (" 'my app'", "my app"),
        ("\t\"a \\\"b\"", "a \\\"b"),
    ] {
        assert_eq!(setting(Form::WebAppId, rest), ok(value), "{rest:?}");
    }
    // A quote that is not closed is not a value.
    assert_eq!(setting(Form::QuotedText, " \"abc"), Err("Invalid value: \"abc".to_string()));
    assert_eq!(setting(Form::WebAppId, " \"abc"), Err("Invalid value: \"abc".to_string()));
    assert_eq!(setting(Form::WebAppId, " abc\""), Err("Invalid input: \"".to_string()));
}

#[test]
fn update_selectors() {
    for (line, value) in [
        ("SecRuleUpdateTargetById 1 ARGS", "1"),
        ("SecRuleUpdateTargetById  1 ARGS", "1"),
        ("SecRuleUpdateTargetById\t1 ARGS", "1"),
        ("SecRuleUpdateTargetById \t 1 ARGS", "1"),
        ("SecRuleUpdateTargetById \"1\" ARGS", "1"),
        ("SecRuleUpdateTargetById  \"1\"\tARGS", "1"),
        ("SecRuleUpdateTargetById '1' ARGS", "1"),
        ("SecRuleUpdateTargetById \"'1'\" ARGS", "1"),
        ("SecRuleUpdateTargetByTag \"a b\" ARGS", "a b"),
        ("SecRuleUpdateTargetByTag \" a b \" ARGS", " a b "),
        ("SecRuleUpdateTargetByTag \"' a '\" ARGS", " a "),
        ("SecRuleUpdateTargetByTag 'a'b' ARGS", "a'b"),
        ("SecRuleUpdateTargetByTag 'a ARGS", "'a"),
        ("SecRuleUpdateTargetByTag ' ARGS", "'"),
        ("SecRuleUpdateTargetByTag '' ARGS", ""),
        ("SecRuleUpdateTargetByTag \"\" ARGS", ""),
        ("SecRuleUpdateTargetByTag \"'\" ARGS", "'"),
        ("SecRuleUpdateTargetByTag \"''\" ARGS", ""),
        ("SecRuleUpdateTargetByMsg  \t\"a b\" ARGS", "a b"),
        ("SecRuleUpdateTargetByMsg \t'a' ARGS", "a"),
        ("SecRuleUpdateTargetByMsg\t\t'a' ARGS", "a"),
        ("SecRuleUpdateActionById 1 \"pass\"", "1"),
        ("SecRuleUpdateActionById   \"1\" \"pass\"", "1"),
        ("SecRuleUpdateActionById '1' pass", "1"),
        ("SecRuleUpdateActionById\t \t1 pass", "1"),
    ] {
        assert_eq!(directive_value(line), ok(value), "{line:?}");
    }
    // One id, not a range.
    let error = "SecRuleUpdateTargetById: failed to load:The input \"1-5\" does not seems to be a valid rule id.. ";
    assert_eq!(directive_value("SecRuleUpdateTargetById \"1-5\" ARGS"), Err(error.to_string()));
}

#[test]
fn script_paths() {
    for (line, path) in [
        ("SecRuleScript a.lua \"id:1\"", "a.lua"),
        ("SecRuleScript  a.lua \"id:1\"", "a.lua"),
        ("SecRuleScript \"a.lua\" \"id:1\"", "a.lua"),
        ("SecRuleScript \" a b.lua \" \"id:1\"", " a b.lua "),
        ("SecRuleScript \"'a.lua'\" \"id:1\"", "a.lua"),
        ("SecRuleScript \"''\" \"id:1\"", ""),
        ("SecRuleScript \"'\" \"id:1\"", "'"),
        ("SecRuleScript \"'a\" \"id:1\"", "'a"),
    ] {
        assert_eq!(directive_value(line), ok(path), "{line:?}");
    }
    // An unquoted path is as written, and a path has no quotes.
    assert_eq!(directive_value("SecRuleScript 'a.lua' \"id:1\""), Err("Invalid input: 'a.lua'".to_string()));
    assert_eq!(directive_value("SecRuleScript a.lua"), Err("SecRuleScript needs actions.".to_string()));
}

#[test]
fn crlf_line_ends() {
    // The carriage return of a CRLF line end is not part of the rest of a
    // setting's line.
    let value = |text: &str| match statements(&Source::new(text.as_bytes())).next().unwrap().unwrap().directive {
        Directive::Setting { setting: Setting::SecRuleRemoveByTag, value } => value,
        d => panic!("another directive: {d:?}"),
    };
    for text in ["SecRuleRemoveByTag a b\r\n", "SecRuleRemoveByTag a b\r", "SecRuleRemoveByTag a b\r\r\n"] {
        assert_eq!(value(text), "a b", "{text:?}");
    }
    // One inside the line is.
    assert_eq!(value("SecRuleRemoveByTag a\rb\r\n"), "a\rb");
    assert_eq!(directive_value("SecRuleUpdateTargetByTag a ARGS\r\n"), ok("a"));
}
