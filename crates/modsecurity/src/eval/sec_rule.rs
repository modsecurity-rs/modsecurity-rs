//! The evaluation of a `SecRule`: its targets are resolved, transformed
//! and passed to its operator.

use modsecurity_transformations::Classes;

use super::EvalScratch;
use super::rule::RuleRun;
use crate::rule::message::Matched;
use crate::rule::sec_rule::SecRule;
use crate::rule::{LogPoint, TransformationPath};
use crate::utils::string::to_hex_limited;
use crate::variables::variable::{Variable, variables_to_string};

impl<'a> RuleRun<'_, 'a> {
    /// Evaluates a `SecRule`: runs the operator on every transformed
    /// target value, then the chained rule and the actions. Returns whether
    /// the rule (with its chain) matched.
    pub(super) fn sec_rule(&mut self, sec_rule: &'a SecRule) -> bool {
        let rule = self.rule;
        let link = self.link;
        let mut matched = false;

        self.log_operator(sec_rule);

        // The transaction's buffers, reused by every rule (a chained rule
        // evaluated below gets fresh ones); given back after the loop.
        let EvalScratch { mut vars, mut values, mut transformed } = std::mem::take(&mut self.t.eval.scratch);
        vars.clear();
        self.targets(sec_rule, &mut vars);
        // Only the rules of a chain with `sanitizeMatchedBytes` keep what
        // their operators match: the others do nothing more per value.
        let keeps_matched_bytes = link.keeps_matched_bytes;
        // At level 9 the debug log has a line for every value.
        let skips_plain = link.skips_plain && !modsecurity_types::DebugSink::debug_enabled(&*self.t, 9);
        if keeps_matched_bytes {
            if !rule.continues_chain() {
                self.t.eval.matched_bytes.clear();
            }
            self.t.eval.match_ranges = Some(Vec::new());
        }

        for &var in &vars {
            values.clear();
            var.evaluate(self.t, Some(rule), &mut values);
            for v in values.drain(..) {
                let value = v.value();
                let key = v.key_with_collection();

                // A plain value the rule cannot match (`Link::skips_plain`).
                if skips_plain && Classes::of(value).is_plain() {
                    continue;
                }

                // A value is removed like a target (`ARGS:name`).
                if link.excludes_value(&v) || self.t.ctl.removes_target(rule, key, self.t) {
                    continue;
                }

                self.transform(&link.transformations, value, &mut transformed);

                for (value_after_trans, path) in &transformed {
                    crate::ms_dbg!(
                        self.t,
                        9,
                        "Target value: \"{}\" (Variable: {})",
                        to_hex_limited(80, value_after_trans, false),
                        String::from_utf8_lossy(key)
                    );
                    if keeps_matched_bytes && let Some(ranges) = &mut self.t.eval.match_ranges {
                        ranges.clear();
                    }
                    if sec_rule.operator.evaluate(self.t, rule, value_after_trans, self.rm) {
                        let operator = &sec_rule.operator.op;
                        let param = sec_rule.operator.message_param(self.t, rule);
                        self.rm.matched = Some(Matched { operator, param, value: v.clone() });
                        for i in v.origin() {
                            self.rm.push_reference(i.to_text().as_bytes());
                        }
                        match path {
                            TransformationPath::Step(p) => self.rm.push_reference(p.as_bytes()),
                            TransformationPath::Full => self.rm.push_reference(link.transformation_path.as_bytes()),
                        }
                        crate::ms_dbg!(self.t, 9, "Matched vars updated.");
                        self.t.vars.record_match(key, value_after_trans);
                        if keeps_matched_bytes {
                            self.keep_matched_bytes(key, value_after_trans);
                        }
                        self.run_actions_on_match();
                        self.log(LogPoint::EachMatch);
                        matched = true;
                    }
                }
            }
        }
        vars.clear();
        self.t.eval.scratch = EvalScratch { vars, values, transformed };
        if keeps_matched_bytes {
            self.t.eval.match_ranges = None;
        }

        if !matched {
            crate::ms_dbg!(self.t, 4, "Rule returned 0.");
            return false;
        }
        crate::ms_dbg!(self.t, 4, "Rule returned 1.");

        // What `run_chained` does, written out: called from here, the
        // compiler keeps it out of line, which cost 0.4% of the
        // instructions of a request (callgrind, upstream scenario).
        if rule.has_chain_action() {
            let Some(child) = rule.next_in_chain() else {
                // A rule marked as chained without a rule after it does not match.
                crate::ms_dbg!(self.t, 4, "Rule is marked as chained but there isn't a subsequent rule.");
                return false;
            };
            crate::ms_dbg!(self.t, 4, "Executing chained rule.");
            self.t.eval.chained_rule_parents.push(rule);
            let chain_matched = RuleRun::new(child, self.chained, self.t, self.rm).run();
            self.t.eval.chained_rule_parents.pop();
            if !chain_matched {
                return false;
            }
        }

        self.run_actions_on_chain_match();
        // The chain matched from this rule on. Only its first rule logs the
        // message (see `log`).
        self.log(LogPoint::RuleEnd);
        true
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
        let vars_str = || variables_to_string(&sec_rule.variables);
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

    /// The targets to inspect: the ones of the rule's plan, minus the
    /// ones the transaction removed (`ctl:ruleRemoveTargetById` and
    /// `...ByTag`, which only remove targets the rule was written with).
    fn targets(&self, sec_rule: &'a SecRule, vars: &mut Vec<&'a Variable>) {
        let (t, rule, link) = (&*self.t, self.rule, self.link);
        for variable in link.targets.iter().map(|&i| &sec_rule.variables[i]) {
            if !t.ctl.removes_target(rule, variable.full_name().as_bytes(), t) {
                vars.push(variable);
            }
        }
        vars.extend(link.added_targets.iter().map(|v| v.as_ref()));
    }
}
