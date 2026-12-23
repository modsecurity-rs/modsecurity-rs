//! The evaluation of a `SecRule`: its targets are resolved, transformed
//! and passed to its operator.

use std::borrow::Cow;

use modsecurity_transformations::Classes;

use super::rule::RuleRun;
use crate::DebugSink;
use crate::actions::transformation::Transformation;
use crate::rule::LogPoint;
use crate::rule::message::Matched;
use crate::rule::sec_rule::SecRule;
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;
use modsecurity_codec::chars::{limit_to, to_hex_limited};

/// The kinds of bytes of the value `v`. They are kept with it: hundreds of
/// rules look at a value of the request.
fn classes(v: &VariableValue) -> Classes {
    Classes::from_bits(v.byte_summary(|bytes| Classes::of(bytes).bits()))
}

impl<'a> RuleRun<'_, 'a> {
    /// Evaluates a `SecRule`: gives the values of its targets to
    /// [`Self::inspect`], and when one matched evaluates the rest of the
    /// chain and runs the actions. Returns whether the rule (with its
    /// chain) matched.
    pub(super) fn sec_rule(&mut self, sec_rule: &'a SecRule) -> bool {
        self.log_operator(sec_rule);
        let (rule, link) = (self.rule, self.link);
        if link.keeps_matched_bytes {
            if !rule.continues_chain() {
                self.t.eval.matched_bytes.clear();
            }
            self.t.eval.match_ranges = Some(Vec::new());
        }

        let mut matched = false;
        for variable in link.targets.iter().map(|&i| &sec_rule.variables[i]) {
            // A transaction only removes targets the rule was written with.
            if !self.t.ctl.removes_target(rule, variable.full_name().as_bytes(), self.t) {
                matched |= self.inspect_target(sec_rule, variable);
            }
        }
        for variable in &link.added_targets {
            matched |= self.inspect_target(sec_rule, variable);
        }

        self.t.eval.match_ranges = None;
        if !matched {
            crate::ms_dbg!(self.t, 4, "Rule returned 0.");
            return false;
        }
        crate::ms_dbg!(self.t, 4, "Rule returned 1.");

        if !self.run_chained() {
            return false;
        }

        self.run_actions_on_chain_match();
        // The chain matched from this rule on. Only its first rule logs the
        // message (see `log`).
        self.log(LogPoint::RuleEnd);
        true
    }

    /// Inspects the values of `variable`, but those a rule or the
    /// transaction excludes (`ARGS:name`); whether one matched.
    fn inspect_target(&mut self, sec_rule: &'a SecRule, variable: &Variable) -> bool {
        let mut values = std::mem::take(&mut self.t.eval.values);
        variable.evaluate(self.t, self.rule, &mut values);
        let mut matched = false;
        // The debug log has a line for every value at level 9.
        let skips_plain = self.link.skips_plain && !self.t.debug_enabled(9);
        for v in &values {
            if skips_plain && classes(v).is_plain() {
                continue;
            }
            if !self.link.excludes_value(v) && !self.t.ctl.removes_target(self.rule, v.key_with_collection(), self.t) {
                matched |= self.inspect(sec_rule, v);
            }
        }
        values.clear();
        self.t.eval.values = values;
        matched
    }

    /// Transforms the value `v` and tests it; whether it matched. With
    /// `multiMatch` the value is tested as it is and after every
    /// transformation that changed it.
    fn inspect(&mut self, sec_rule: &'a SecRule, v: &VariableValue) -> bool {
        let link = self.link;
        let multi_match = self.rule.has_multi_match();
        // The kinds of bytes of the value say which transformations would
        // give it back unchanged: those do not run.
        let mut classes = Some(classes(v));
        let mut value = Cow::Borrowed(v.value());
        let mut matched = multi_match && self.test(sec_rule, v, &value, "");
        let mut changes = 0;
        for transformation in &link.transformations {
            let mut changed = false;
            if !transformation.leaves_unchanged(*classes.get_or_insert_with(|| Classes::of(&value))) {
                let before = multi_match.then(|| value.to_vec());
                self.transform(transformation, &mut value);
                classes = None;
                changed = before.is_some_and(|before| before != *value);
                changes += usize::from(changed);
            }
            crate::ms_dbg!(
                self.t,
                9,
                " T ({}) {}: \"{}\"",
                changes,
                transformation.name(),
                String::from_utf8_lossy(&limit_to(80, &value))
            );
            if changed {
                matched |= self.test(sec_rule, v, &value, transformation.name());
            }
        }
        if !multi_match {
            matched = self.test(sec_rule, v, &value, &link.transformation_path);
        }
        if let Cow::Owned(buffer) = value {
            self.t.eval.value = buffer;
        }
        matched
    }

    /// Applies `transformation` to `value`, which is copied to the buffer of
    /// the transaction before it is changed for the first time.
    fn transform(&mut self, transformation: &Transformation, value: &mut Cow<'_, [u8]>) {
        if let Cow::Borrowed(unchanged) = *value {
            let mut buffer = std::mem::take(&mut self.t.eval.value);
            buffer.clear();
            buffer.extend_from_slice(unchanged);
            *value = Cow::Owned(buffer);
        }
        let mut buffers = std::mem::take(&mut self.t.eval.buffers);
        transformation.apply(value.to_mut(), &mut buffers, &Transformation::context(self.t), Some(self.t));
        self.t.eval.buffers = buffers;
    }

    /// Gives `value` (of the variable `v`, after the transformations
    /// `path`) to the operator, and on a match runs what runs for each
    /// match of the rule.
    fn test(&mut self, sec_rule: &'a SecRule, v: &VariableValue, value: &[u8], path: &str) -> bool {
        let key = v.key_with_collection();
        crate::ms_dbg!(
            self.t,
            9,
            "Target value: \"{}\" (Variable: {})",
            to_hex_limited(80, value, false),
            String::from_utf8_lossy(key)
        );
        if let Some(ranges) = &mut self.t.eval.match_ranges {
            ranges.clear();
        }
        if !sec_rule.operator.evaluate(self.t, self.rule, value, self.rm) {
            return false;
        }
        self.describe_match(sec_rule, v, path);
        crate::ms_dbg!(self.t, 9, "Matched vars updated.");
        self.t.vars.record_match(key, value);
        self.keep_matched_bytes(key, value);
        self.run_actions_on_match();
        self.log(LogPoint::EachMatch);
        true
    }

    /// Writes to the message what matched and where: the value `v`, with
    /// the operator, and the transformations it went through.
    fn describe_match(&mut self, sec_rule: &'a SecRule, v: &VariableValue, path: &str) {
        let operator = &sec_rule.operator.op;
        let param = sec_rule.operator.message_param(self.t, self.rule);
        self.rm.matched = Some(Matched { operator, param, value: v.clone() });
        for &origin in v.origin() {
            self.rm.push_origin(origin);
        }
        self.rm.push_reference(path.as_bytes());
    }

    /// Keeps the bytes of `value` (of the variable `key`) the operator
    /// matched, for `sanitizeMatchedBytes`.
    fn keep_matched_bytes(&mut self, key: &[u8], value: &[u8]) {
        let eval = &mut self.t.eval;
        if let Some(ranges) = &eval.match_ranges {
            let matched = ranges.iter().filter_map(|r| value.get(r.clone()));
            eval.matched_bytes.extend(matched.map(|bytes| (key.to_vec(), bytes.to_vec())));
        }
    }

    /// Writes the operator, its parameter and the targets to the debug log.
    fn log_operator(&self, sec_rule: &SecRule) {
        let (t, rule) = (&*self.t, self.rule);
        // Only needed for the debug log, so it is built on demand.
        let vars_str = || sec_rule.variables.iter().map(Variable::full_name).collect::<Vec<_>>().join("|");
        if let Some(s) = &sec_rule.operator.param {
            if crate::DebugSink::debug_enabled(t, 4) {
                // `"expanded"`, and `Was: "as written"` after it for a
                // parameter with macros.
                let mut eparam = [&b"\""[..], &s.expand_in_rule(t, rule), b"\""].concat();
                if s.contains_macro() {
                    eparam.extend_from_slice(b" Was: \"");
                    eparam.extend_from_slice(&s.text());
                    eparam.push(b'"');
                }
                crate::ms_dbg!(
                    t,
                    4,
                    "(Rule: {}) Executing operator \"{}\" with param {} against {}.",
                    rule.logged_id(),
                    sec_rule.operator_name(),
                    String::from_utf8_lossy(&eparam),
                    vars_str()
                );
            }
        } else {
            crate::ms_dbg!(
                t,
                4,
                "(Rule: {}) Executing operator \"{} against {}.",
                rule.logged_id(),
                sec_rule.operator_name(),
                vars_str()
            );
        }
    }
}
