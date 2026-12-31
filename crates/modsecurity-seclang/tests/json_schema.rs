//! The JSON Schema of the configurations in JSON
//! (`docs/json-configuration.schema.json`) is made here, of the names the
//! language has. After a change of them, write the file anew:
//!
//! ```sh
//! UPDATE_SCHEMA=1 cargo test -p modsecurity-seclang --test json_schema
//! ```
//!
//! It is of draft 7, the one that editors know best. A part that depends on
//! a name (the fields of a directive, the value of an action) is an `if`
//! with its `then`, not one of many alternatives: the error is then about
//! that part, and not that no alternative fits.
//!
//! `tests/json.rs` checks the configurations of the repository with it.

mod common;

use common::repo;
use modsecurity_seclang::setting::{Class, Form, Pattern, SETTINGS};
use modsecurity_seclang::values::Persistent;
use modsecurity_seclang::{OperatorName, Source, TransformationName, VariableName, json, variable};
use serde_json::{Value, json};

const SCHEMA: &str = "docs/json-configuration.schema.json";

/// `then`, where the field `field` is one of `names`.
fn when(field: &str, names: &[&str], then: Value) -> Value {
    json!({"if": {"properties": {field: {"enum": names}}, "required": [field]}, "then": then})
}

/// An object that has the `required` fields, maybe the `optional` ones, and
/// no other.
fn fields(required: &[&str], optional: &[&str], properties: Value) -> Value {
    let names = [required, optional].concat();
    json!({"propertyNames": {"enum": names}, "required": required, "properties": properties})
}

/// What a directive with a value takes as its value.
fn setting(form: Form) -> Value {
    match form {
        Form::Words([]) => fields(&["directive"], &[], json!({})),
        Form::Words(words) => fields(&["directive", "value"], &[], json!({"value": {"enum": words}})),
        Form::Value(forms) => {
            let number = |(pattern, _): &(Pattern, _)| {
                matches!(pattern, Pattern::Plain(Class::Number) | Pattern::Quoted(Class::Number))
            };
            let value = if forms.iter().all(number) { "wholeNumber" } else { "plain" };
            fields(&["directive", "value"], &[], json!({"value": definition(value)}))
        }
    }
}

fn definition(name: &str) -> Value {
    json!({"$ref": format!("#/definitions/{name}")})
}

fn directive() -> Value {
    let has_id = json!({
        "contains": {"type": "object", "properties": {"name": {"const": "id"}}, "required": ["name"]}
    });
    let rules_by = |names: &[&str], value: &str| {
        let properties = json!({"value": definition(value)});
        when("directive", names, fields(&["directive", "value", "variables"], &[], properties))
    };
    let mut cases = vec![
        when(
            "directive",
            &["SecRule"],
            fields(&["directive", "variables", "operator", "actions"], &["chain"], json!({"actions": has_id})),
        ),
        when("directive", &["SecAction", "SecDefaultAction"], fields(&["directive", "actions"], &[], json!({}))),
        when(
            "directive",
            &["SecRuleScript"],
            fields(&["directive", "value", "actions"], &[], json!({"value": definition("plain")})),
        ),
        rules_by(&["SecRuleUpdateTargetById"], "wholeNumber"),
        rules_by(&["SecRuleUpdateTargetByTag", "SecRuleUpdateTargetByMsg"], "plain"),
        when(
            "directive",
            &["SecRuleUpdateActionById"],
            fields(&["directive", "value", "actions"], &[], json!({"value": definition("wholeNumber")})),
        ),
        when(
            "directive",
            &["SecJwt"],
            fields(
                &["directive", "value", "options"],
                &[],
                json!({"value": {"type": "string", "pattern": "^[A-Za-z0-9_-]+$"}}),
            ),
        ),
    ];
    // One case for all the settings that take the same.
    let mut settings: Vec<(Value, Vec<&str>)> = Vec::new();
    for (name, form) in SETTINGS.iter().map(|(name, form)| (name.name(), setting(*form))) {
        match settings.iter_mut().find(|(same, _)| *same == form) {
            Some((_, names)) => names.push(name),
            None => settings.push((form, vec![name])),
        }
    }
    cases.extend(settings.into_iter().map(|(form, names)| when("directive", &names, form)));
    let names: Vec<_> =
        cases.iter().flat_map(|case| case["if"]["properties"]["directive"]["enum"].as_array().unwrap()).collect();
    json!({
        "type": "object",
        "required": ["directive"],
        "properties": {
            "directive": {"enum": names, "description": "The directive, by its SecLang name."},
            "value": {"description": "The value of the directive, without quotes around it."},
            "variables": definition("targets"),
            "operator": definition("operator"),
            "actions": definition("actions"),
            "chain": definition("chain"),
            "options": definition("jwtOptions"),
        },
        "allOf": cases,
    })
}

fn variables() -> Value {
    let (keyed, single): (Vec<&VariableName>, Vec<&VariableName>) =
        VariableName::ALL.iter().partition(|v| v.has_keys());
    let mut single: Vec<_> = single.iter().map(|v| v.name()).collect();
    single.extend(variable::ALIASES.iter().filter(|(_, v)| !v.has_keys()).map(|(alias, _)| *alias));
    let names: Vec<_> = keyed.iter().map(|v| v.name()).chain(single.iter().copied()).collect();
    let name = json!({"enum": names, "description": "The variable or collection."});
    let key = json!({"type": "string", "description": "One entry of the collection, by its name."});
    let regex = json!({"type": "string", "description": "The entries whose name matches this regular expression."});
    let one_of_key_and_regex = json!({"if": {"required": ["key"]}, "then": {"properties": {"regex": false}}});
    let without_keys = when("name", &single, json!({"properties": {"key": false, "regex": false}}));
    json!({
        "variable": {
            "description": "A variable whose value takes this place in the text when the rule runs.",
            "type": "object",
            "required": ["name"],
            "additionalProperties": false,
            "properties": {"name": name, "key": key, "regex": regex},
            "allOf": [one_of_key_and_regex, without_keys],
        },
        "target": {
            "type": "object",
            "required": ["name"],
            "additionalProperties": false,
            "properties": {
                "name": name,
                "key": key,
                "regex": regex,
                "exclude": {"type": "boolean", "description": "Not this one."},
                "count": {"type": "boolean", "description": "How many there are, not their values."},
            },
            "allOf": [
                one_of_key_and_regex,
                without_keys,
                {
                    "if": {"properties": {"exclude": {"const": true}}, "required": ["exclude"]},
                    "then": {"properties": {"count": {"const": false}}},
                },
            ],
        },
        "targets": {
            "description": "What the rule inspects.",
            "type": "array",
            "items": definition("target"),
        },
    })
}

fn operator() -> Value {
    let (some, none): (Vec<&OperatorName>, Vec<&OperatorName>) =
        OperatorName::ALL.iter().partition(|o| o.takes_parameter());
    let names = |operators: Vec<&OperatorName>| operators.iter().flat_map(|o| o.names()).copied().collect::<Vec<_>>();
    let (some, none) = (names(some), names(none));
    let all = [some.as_slice(), &none].concat();
    json!({
        "description": "How the values are inspected.",
        "type": "object",
        "required": ["name"],
        "additionalProperties": false,
        "properties": {
            "name": {"enum": all, "description": "The operator, without its `@`."},
            "value": {"allOf": [definition("text")], "description": "The parameter of the operator."},
            "negated": {"type": "boolean", "description": "The rule matches when the operator does not."},
        },
        "allOf": [
            when("name", &some, json!({"required": ["value"], "properties": {"value": {"minLength": 1, "minItems": 1}}})),
            when("name", &none, json!({"properties": {"value": false}})),
        ],
    })
}

/// Every action with what it takes; `chain` is not one in JSON. The names
/// that are not a table of the language: [`the_names_are_those_of_the_reader`]
/// reads each.
fn action() -> Value {
    let with = |value: Value| fields(&["name", "value"], &[], json!({"value": value}));
    let maybe = |value: Value| fields(&["name"], &["value"], json!({"value": value}));
    let transformations: Vec<_> = TransformationName::ALL.iter().flat_map(|t| t.names()).collect();
    let persistent = Persistent::ALL.map(|c| c.name().to_ascii_lowercase());
    let collections: Vec<_> = ["tx"].into_iter().chain(persistent.iter().map(String::as_str)).collect();
    let severities = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"];
    let cases: Vec<(&[&str], Value)> = vec![
        (
            &[
                "auditlog",
                "block",
                "capture",
                "deny",
                "drop",
                "log",
                "multiMatch",
                "noauditlog",
                "nolog",
                "pass",
                "sanitizeMatched",
                "sanitiseMatched",
            ],
            fields(&["name"], &[], json!({})),
        ),
        (&["id", "status", "skip", "accuracy", "maturity"], with(definition("wholeNumber"))),
        (
            &["phase"],
            with(json!({"enum": [0, 1, 2, 3, 4, 5, "0", "1", "2", "3", "4", "5", "request", "response", "logging"]})),
        ),
        (
            &["severity"],
            with(json!({
                "if": definition("wholeNumber"),
                "else": {"enum": severities.iter().map(|s| s.to_string()).chain(severities.map(str::to_lowercase)).collect::<Vec<_>>()},
            })),
        ),
        (&["allow"], maybe(json!({"enum": ["phase", "request"]}))),
        (&["challenge"], maybe(json!({"enum": ["pow", "interactive"]}))),
        (&["t"], with(json!({"if": {"type": "string", "pattern": "^lua:."}, "else": {"enum": transformations}}))),
        (
            &["ctl"],
            with(json!({
                "type": "string",
                "pattern": "^(auditEngine|auditLogParts|forceRequestBodyVariable|parseXmlIntoArgs|removeScoreById|\
                    requestBodyAccess|requestBodyProcessor|ruleEngine|ruleRemoveById|ruleRemoveByTag|\
                    ruleRemoveTargetById|ruleRemoveTargetByTag)=.",
            })),
        ),
        (&["xmlns"], with(json!({"type": "string", "pattern": "^[^=]+='?[A-Za-z][A-Za-z0-9+.-]*:."}))),
        (
            &["sanitizeMatchedBytes", "sanitiseMatchedBytes"],
            maybe(json!({"type": "string", "pattern": "^[0-9]+/[0-9]+$"})),
        ),
        (
            &[
                "exec",
                "rev",
                "sanitizeArg",
                "sanitiseArg",
                "sanitizeRequestHeader",
                "sanitiseRequestHeader",
                "sanitizeResponseHeader",
                "sanitiseResponseHeader",
                "skipAfter",
                "ver",
            ],
            with(definition("plain")),
        ),
        (
            &["expirevar", "logdata", "msg", "redirect", "setenv", "setrsc", "setsid", "setuid", "tag"],
            with(definition("text")),
        ),
        (
            &["initcol"],
            fields(
                &["name", "collection", "value"],
                &[],
                json!({"collection": {"enum": ["ip", "global", "resource"]}, "value": definition("text")}),
            ),
        ),
        (&["setvar"], {
            let mut setvar = fields(
                &["name", "collection", "key"],
                &["op", "value"],
                json!({"collection": {"enum": collections}, "value": definition("text")}),
            );
            setvar["allOf"] = json!([
                when("op", &["set", "add", "subtract"], json!({"required": ["value"]})),
                when("op", &["unset"], json!({"properties": {"value": false}})),
            ]);
            setvar
        }),
    ];
    let names: Vec<_> = cases.iter().flat_map(|(names, _)| names.iter()).collect();
    json!({
        "type": "object",
        "required": ["name"],
        "properties": {
            "name": {"enum": names, "description": "The action, by its SecLang name."},
            "value": {"description": "What SecLang writes after the `:`, without quotes around it."},
            "collection": {"description": "The collection of the variable (setvar), or the one to open (initcol)."},
            "key": {"allOf": [definition("text")], "description": "The variable that setvar changes."},
            "op": {
                "enum": ["set", "add", "subtract", "unset"],
                "description": "What setvar does with the variable: `set` when not given.",
            },
        },
        "allOf": cases.iter().map(|(names, then)| when("name", names, then.clone())).collect::<Vec<_>>(),
    })
}

fn schema() -> Value {
    let strings = json!({"type": "array", "items": {"type": "string", "minLength": 1}});
    let source = json!({
        "type": "object",
        "required": ["name", "key"],
        "additionalProperties": false,
        "properties": {
            "name": {"enum": ["REQUEST_HEADERS", "REQUEST_COOKIES", "ARGS_GET"]},
            "key": {"type": "string", "minLength": 1},
        },
    });
    let mut definitions = json!({
        "directive": directive(),
        "chain": {
            "description": "The rule that continues this one.",
            "type": "object",
            "required": ["variables", "operator"],
            "additionalProperties": false,
            "properties": {
                "variables": definition("targets"),
                "operator": definition("operator"),
                "actions": {
                    "allOf": [definition("actions")],
                    "description": "Not the disruptive one, which is the first rule's.",
                    "items": {"properties": {"name": {"not": {"enum": [
                        "allow", "challenge", "deny", "drop", "pass", "redirect",
                    ]}}}},
                },
                "chain": definition("chain"),
            },
        },
        "operator": operator(),
        "actions": {
            "description": "What is done when the rule matches, and what the rule says of itself.",
            "type": "array",
            "items": definition("action"),
        },
        "action": action(),
        "text": {
            "description": "A text: a string, or a list of strings and of variables whose value takes their place.",
            "type": ["string", "integer", "array"],
            "items": {"if": {"type": "object"}, "then": definition("variable"), "else": {"type": "string"}},
        },
        "plain": {
            "description": "A string without variables. A whole number may be written as a number.",
            "type": ["string", "integer"],
            "minLength": 1,
        },
        "wholeNumber": {
            "description": "A whole number, as a number or in a string.",
            "type": ["integer", "string"],
            "minimum": 0,
            "pattern": "^[0-9]+$",
        },
        "jwtOptions": {
            "description": "The options of the check of a JSON Web Token.",
            "type": "object",
            "required": ["keys"],
            "additionalProperties": false,
            "properties": {
                "keys": {"type": "string", "minLength": 1, "description": "The file of the keys, a JWK set."},
                "issuer": {"allOf": [strings], "description": "The issuers accepted; any when not given."},
                "audience": {"allOf": [strings], "description": "The audiences accepted; any when not given."},
                "from": {
                    "description": "Where the token is; the Authorization header when not given.",
                    "type": "array",
                    "items": source,
                },
                "leeway": {"type": "integer", "minimum": 0, "maximum": u32::MAX, "description": "In seconds."},
                "exp": {"enum": ["required", "optional"], "description": "Whether a token must have an expiry."},
            },
        },
    });
    definitions.as_object_mut().unwrap().extend(variables().as_object().unwrap().clone());
    json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "A ModSecurity configuration written in JSON",
        "type": "object",
        "required": ["directives"],
        "additionalProperties": false,
        "properties": {
            "$schema": {"type": "string", "description": "The place of this schema, for editors."},
            "directives": {
                "description": "The directives of the configuration, applied in order.",
                "type": "array",
                "items": definition("directive"),
            },
        },
        "definitions": definitions,
    })
}

#[test]
fn the_file_is_the_schema() {
    let path = repo().join(SCHEMA);
    if std::env::var_os("UPDATE_SCHEMA").is_some() {
        std::fs::write(&path, format!("{:#}\n", schema())).unwrap();
    }
    let file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(file == schema(), "{SCHEMA} is not up to date: write it with UPDATE_SCHEMA=1");
}

/// The error of the reader, if any.
fn read(document: &Value) -> Result<(), String> {
    let text = document.to_string();
    json::directives(&Source::new(text.as_bytes())).try_for_each(|d| d.map(drop)).map_err(|e| format!("{e:?}"))
}

/// The names the schema has for `kind` (a definition), in the field `field`.
fn names(schema: &Value, kind: &str, field: &str) -> Vec<String> {
    let names = schema["definitions"][kind]["properties"][field]["enum"].as_array().unwrap();
    names.iter().map(|n| n.as_str().unwrap().to_string()).collect()
}

/// Every name of the schema, in a document that it takes, is one that the
/// reader takes too.
#[test]
fn the_names_are_those_of_the_reader() {
    let schema = schema();
    let validator = jsonschema::draft7::new(&schema).unwrap();
    let both = |directive: Value| {
        let document = json!({"directives": [directive]});
        let errors: Vec<_> = validator.iter_errors(&document).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{document}: {errors:?}");
        assert_eq!(read(&document), Ok(()), "{document}");
    };
    let action = |action: Value| both(json!({"directive": "SecAction", "actions": [action]}));
    for name in names(&schema, "action", "name") {
        let values = match name.as_str() {
            "setvar" => {
                for collection in ["tx", "ip", "global", "resource", "session", "user"] {
                    let set = json!({"name": "setvar", "collection": collection, "key": "k"});
                    action(set.clone());
                    for (op, value) in [("set", "1"), ("add", "1"), ("subtract", "1"), ("unset", "")] {
                        let mut set = set.clone();
                        set["op"] = op.into();
                        if !value.is_empty() {
                            set["value"] = value.into();
                        }
                        action(set);
                    }
                }
                continue;
            }
            "initcol" => {
                for collection in ["ip", "global", "resource"] {
                    action(json!({"name": "initcol", "collection": collection, "value": "k"}));
                }
                continue;
            }
            "id" | "status" | "skip" | "accuracy" | "maturity" => vec![json!(7), json!("7")],
            "phase" => vec![json!(0), json!(5), json!("request"), json!("response"), json!("logging")],
            "severity" => {
                ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG", "debug", "7"]
                    .map(Value::from)
                    .to_vec()
            }
            "allow" => vec![Value::Null, json!("phase"), json!("request")],
            "challenge" => vec![Value::Null, json!("pow"), json!("interactive")],
            "t" => TransformationName::ALL
                .iter()
                .flat_map(|t| t.names())
                .chain(&["lua:a.lua"])
                .map(|&t| t.into())
                .collect(),
            "ctl" => [
                "auditEngine=On",
                "auditLogParts=+E",
                "forceRequestBodyVariable=On",
                "parseXmlIntoArgs=On",
                "removeScoreById=1;2-3",
                "requestBodyAccess=On",
                "requestBodyProcessor=JSON",
                "ruleEngine=Off",
                "ruleRemoveById=1",
                "ruleRemoveByTag=a",
                "ruleRemoveTargetById=1;ARGS:a",
                "ruleRemoveTargetByTag=a;ARGS",
            ]
            .map(Value::from)
            .to_vec(),
            "xmlns" => vec![json!("soap=http://example.com/ns"), json!("a='urn:b'")],
            "sanitizeMatchedBytes" | "sanitiseMatchedBytes" => vec![Value::Null, json!("1/2")],
            _ if validator
                .is_valid(&json!({"directives": [{"directive": "SecAction", "actions": [{"name": name}]}]})) =>
            {
                vec![Value::Null]
            }
            _ => vec![json!("text")],
        };
        for value in values {
            action(if value.is_null() { json!({"name": name}) } else { json!({"name": name, "value": value}) });
        }
    }
    let rule = |variable: Value, operator: Value| {
        both(json!({
            "directive": "SecRule", "variables": [variable], "operator": operator, "actions": [{"name": "id", "value": 1}],
        }))
    };
    for name in names(&schema, "target", "name") {
        rule(json!({"name": name}), json!({"name": "streq", "value": "a"}));
        if VariableName::from_name(&name).unwrap().has_keys() {
            rule(json!({"name": name, "key": "k", "exclude": true}), json!({"name": "streq", "value": "a"}));
            rule(json!({"name": name, "regex": "k", "count": true}), json!({"name": "streq", "value": "a"}));
        }
    }
    for name in names(&schema, "operator", "name") {
        let mut operator = json!({"name": name, "negated": true});
        if OperatorName::from_name(&name).unwrap().takes_parameter() {
            operator["value"] = "a".into();
        }
        rule(json!({"name": "ARGS"}), operator);
    }
    for (name, form) in SETTINGS {
        let words = match form {
            Form::Words([]) => {
                both(json!({"directive": name.name()}));
                continue;
            }
            Form::Words(words) => *words,
            Form::Value(_) => &["7"],
        };
        for word in words {
            both(json!({"directive": name.name(), "value": word}));
        }
    }
}

/// Mistakes are found, and each at its place in the document.
#[test]
fn mistakes_are_found() {
    let schema = schema();
    let validator = jsonschema::draft7::new(&schema).unwrap();
    let rule = |part: &str, value: Value| {
        let mut rule = json!({
            "directive": "SecRule",
            "variables": [{"name": "ARGS"}],
            "operator": {"name": "contains", "value": "a"},
            "actions": [{"name": "id", "value": 1}, {"name": "deny"}],
        });
        if value.is_null() {
            rule.as_object_mut().unwrap().remove(part);
        } else {
            rule[part] = value;
        }
        rule
    };
    let variable = |v: Value| rule("variables", json!([v]));
    let operator = |o: Value| rule("operator", o);
    let action = |a: Value| rule("actions", json!([{"name": "id", "value": 1}, a]));
    let cases = [
        (json!({"directive": "SecRuleEngin", "value": "On"}), "/directive"),
        (json!({"value": "On"}), ""),
        (json!({"directive": "SecRuleEngine", "value": "Yes"}), "/value"),
        (json!({"directive": "SecRuleEngine"}), ""),
        (json!({"directive": "SecRuleEngine", "value": "On", "actions": []}), ""),
        (json!({"directive": "SecRequestBodyLimit", "value": "1 MB"}), "/value"),
        (json!({"directive": "SecRequestBodyLimit", "value": -1}), "/value"),
        (json!({"directive": "SecResponseBodyMimeTypesClear", "value": "x"}), ""),
        (json!({"directive": "SecAuditLog", "value": ""}), "/value"),
        (json!({"directive": "SecJwt", "value": "a.b", "options": {"keys": "k"}}), "/value"),
        (json!({"directive": "SecJwt", "value": "a", "options": {}}), "/options"),
        (json!({"directive": "SecJwt", "value": "a", "options": {"keys": "k", "exp": "never"}}), "/options/exp"),
        (rule("operator", Value::Null), ""),
        (rule("variable", json!([])), ""),
        (rule("chain", json!({"directive": "SecRule", "variables": [], "operator": {"name": "detectXSS"}})), "/chain"),
        (rule("chain", json!({"variables": []})), "/chain"),
        (variable(json!({"name": "ARG"})), "/variables/0/name"),
        (variable(json!({"name": "REQUEST_URI", "key": "a"})), "/variables/0/key"),
        (variable(json!({"name": "ARGS", "key": "a", "regex": "b"})), "/variables/0/regex"),
        (variable(json!({"name": "ARGS", "count": true, "exclude": true})), "/variables/0/count"),
        (operator(json!({"name": "contain", "value": "a"})), "/operator/name"),
        (operator(json!({"name": "contains"})), "/operator"),
        (operator(json!({"name": "contains", "value": ""})), "/operator/value"),
        (operator(json!({"name": "detectSQLi", "value": "a"})), "/operator/value"),
        (action(json!({"name": "denny"})), "/actions/1/name"),
        (action(json!({"name": "deny", "value": 1})), "/actions/1"),
        (action(json!({"name": "status", "value": "forbidden"})), "/actions/1/value"),
        (action(json!({"name": "phase", "value": 6})), "/actions/1/value"),
        (action(json!({"name": "severity", "value": "HIGH"})), "/actions/1/value"),
        (action(json!({"name": "t", "value": "lowerCases"})), "/actions/1/value"),
        (action(json!({"name": "ctl", "value": "ruleEngin=Off"})), "/actions/1/value"),
        (action(json!({"name": "msg", "value": ["a", {"name": "NOPE"}]})), "/actions/1/value/1/name"),
        (action(json!({"name": "msg", "value": ["a", {"name": "ARGS", "count": true}]})), "/actions/1/value/1"),
        (action(json!({"name": "msg", "key": "a", "value": "b"})), "/actions/1"),
        (action(json!({"name": "setvar", "collection": "tx"})), "/actions/1"),
        (action(json!({"name": "setvar", "collection": "t", "key": "a"})), "/actions/1/collection"),
        (action(json!({"name": "setvar", "collection": "tx", "key": "a", "op": "add"})), "/actions/1"),
        (
            action(json!({"name": "setvar", "collection": "tx", "key": "a", "op": "unset", "value": 1})),
            "/actions/1/value",
        ),
        (action(json!({"name": "initcol", "collection": "session", "value": "a"})), "/actions/1/collection"),
        (action(json!({"name": "chain"})), "/actions/1/name"),
        // The engine finds these when it adds the rule.
        (rule("actions", json!([{"name": "deny"}])), "/actions"),
        (
            rule("chain", json!({"variables": [], "operator": {"name": "detectXSS"}, "actions": [{"name": "deny"}]})),
            "/chain/actions/0/name",
        ),
    ];
    for (directive, place) in cases {
        let document = json!({"directives": [directive]});
        let places: Vec<_> = validator.iter_errors(&document).map(|e| e.instance_path().to_string()).collect();
        assert!(!places.is_empty(), "{document} is valid");
        // (An error of `additionalProperties` or `propertyNames` is of the
        // object. One mistake is one error, or two when it is a field.)
        assert!(places.len() <= 2, "{document}: {places:?}");
        for found in &places {
            assert_eq!(found, &format!("/directives/0{place}"), "{document}");
        }
    }
    for document in [json!([]), json!({}), json!({"directive": []}), json!({"directives": [], "rules": []})] {
        assert!(!validator.is_valid(&document), "{document} is valid");
        assert!(read(&document).is_err(), "{document}");
    }
}

/// The examples of `docs/json-configuration.md` are valid.
#[test]
fn the_examples_of_the_document() {
    let schema = schema();
    let validator = jsonschema::draft7::new(&schema).unwrap();
    let text = std::fs::read_to_string(repo().join("docs/json-configuration.md")).unwrap();
    let mut valid = 0;
    for block in text.split("```json\n").skip(1).map(|rest| rest.split("```").next().unwrap()) {
        for value in serde_json::Deserializer::from_str(block).into_iter::<Value>() {
            let value = value.unwrap();
            let document = match (value.get("directives"), value.get("directive")) {
                (Some(_), _) => value,
                (None, Some(_)) => json!({"directives": [value]}),
                // An action.
                (None, None) => json!({"directives": [{"directive": "SecAction", "actions": [value]}]}),
            };
            let errors: Vec<_> = validator.iter_errors(&document).map(|e| e.to_string()).collect();
            assert!(errors.is_empty(), "{document}: {errors:?}");
            assert_eq!(read(&document), Ok(()));
            valid += 1;
        }
    }
    assert!(valid > 8, "{valid} examples");
}
