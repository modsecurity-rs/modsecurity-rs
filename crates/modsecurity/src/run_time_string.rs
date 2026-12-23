//! A string with `%{VAR}` macros, expanded per transaction.

use std::borrow::Cow;
use std::ops::Range;

use crate::rule::Rule;
use crate::transaction::Transaction;
use crate::variables::variable::Variable;

/// A piece of the string. The variable is boxed so that an element stays
/// small.
#[derive(Debug)]
enum Element {
    Text(Vec<u8>),
    Variable(Box<Variable>),
}

/// The pieces in order. Two texts are never neighbours, so a string
/// without a macro is no piece, or one text.
#[derive(Debug, Default)]
pub struct RunTimeString {
    elements: Vec<Element>,
}

impl RunTimeString {
    pub fn new() -> Self {
        Self::default()
    }

    /// A string made of a single literal.
    pub fn from_text(text: &str) -> Self {
        let mut r = Self::new();
        r.append_bytes(text.as_bytes());
        r
    }

    /// Appends literal bytes.
    pub fn append_bytes(&mut self, text: &[u8]) {
        match self.elements.last_mut() {
            Some(Element::Text(literal)) => literal.extend_from_slice(text),
            _ => self.elements.push(Element::Text(text.to_vec())),
        }
    }

    /// Appends a macro: the variable is expanded at evaluation.
    pub fn append_var(&mut self, var: Variable) {
        self.elements.push(Element::Variable(Box::new(var)));
    }

    /// The text of a string without a macro.
    fn literal(&self) -> Option<&[u8]> {
        match self.elements.as_slice() {
            [] => Some(b""),
            [Element::Text(text)] => Some(text),
            _ => None,
        }
    }

    pub fn contains_macro(&self) -> bool {
        self.literal().is_none()
    }

    /// The string in the transaction `t`: the literal text and, for each
    /// macro, the first value of its variable (nothing when it has none).
    /// A string without a macro is borrowed. It is a string of `rule` (an
    /// action's argument, a target's key, the operator's parameter): the
    /// macros of `RULE` (`%{rule.id}`, ...) give its properties, whatever
    /// kind of rule it is.
    pub fn expand_in_rule(&self, t: &Transaction<'_>, rule: &Rule) -> Cow<'_, [u8]> {
        self.expand_with(t, rule, None)
    }

    /// [`Self::expand_in_rule`], with where in the result the values of
    /// its macros are added to `expanded`: the parts that come from the
    /// transaction, which a text log escapes and an encrypted audit log
    /// masks.
    pub fn expand_marked(&self, t: &Transaction<'_>, rule: &Rule, expanded: &mut Vec<Range<usize>>) -> Vec<u8> {
        self.expand_with(t, rule, Some(expanded)).into_owned()
    }

    fn expand_with(
        &self,
        t: &Transaction<'_>,
        rule: &Rule,
        mut expanded: Option<&mut Vec<Range<usize>>>,
    ) -> Cow<'_, [u8]> {
        if let Some(text) = self.literal() {
            return Cow::Borrowed(text);
        }
        let mut s = Vec::new();
        let mut values = Vec::new();
        for element in &self.elements {
            match element {
                Element::Text(text) => s.extend_from_slice(text),
                Element::Variable(variable) => {
                    values.clear();
                    variable.evaluate(t, rule, &mut values);
                    if let Some(first) = values.first() {
                        let start = s.len();
                        s.extend_from_slice(first.value());
                        if let Some(expanded) = expanded.as_deref_mut() {
                            expanded.push(start..s.len());
                        }
                    }
                }
            }
        }
        Cow::Owned(s)
    }

    /// The string without a transaction: the literal text, the macros give
    /// nothing. What a rule set reads of a string by itself (a tag as
    /// written, a configuration value).
    pub fn text(&self) -> Cow<'_, [u8]> {
        if let Some(text) = self.literal() {
            return Cow::Borrowed(text);
        }
        let texts = self.elements.iter().filter_map(|e| match e {
            Element::Text(text) => Some(text.as_slice()),
            Element::Variable(_) => None,
        });
        Cow::Owned(texts.flatten().copied().collect())
    }
}
