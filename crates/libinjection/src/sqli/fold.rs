//! Token folding: collapses a token stream into the few tokens that carry
//! its SQL structure, so that `1 + 2 + 3` and `1` fingerprint the same.
//!
//! The rules and their order are libinjection's; the fingerprint database
//! was learned against exactly this folding, so changing a rule means
//! regenerating the database.

use std::ops::{Deref, DerefMut};

use super::token::{Kind, Text, Token};
use super::tokenizer::{Tokenizer, lookup};

/// Fingerprints use at most this many tokens.
pub const MAX_TOKENS: usize = 5;

/// The tokens that folding keeps: those of a fingerprint and, while it
/// folds, the few it has read ahead. They are kept in place, so that
/// folding a value allocates nothing.
#[derive(Clone, Copy)]
pub struct Folded {
    len: usize,
    tokens: [Token; Folded::CAPACITY],
}

impl Folded {
    /// `fetch` stops at one token more than a fingerprint has.
    const CAPACITY: usize = MAX_TOKENS + 1;

    fn new() -> Self {
        Folded { len: 0, tokens: [Token::new(Kind::Unknown, 0, b""); Folded::CAPACITY] }
    }

    pub(super) fn push(&mut self, token: Token) {
        self.tokens[self.len] = token;
        self.len += 1;
    }

    fn pop(&mut self) {
        self.len -= 1;
    }

    fn drop_last(&mut self, count: usize) {
        self.len -= count;
    }

    pub(super) fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

impl Deref for Folded {
    type Target = [Token];

    fn deref(&self) -> &[Token] {
        &self.tokens[..self.len]
    }
}

impl DerefMut for Folded {
    fn deref_mut(&mut self) -> &mut [Token] {
        &mut self.tokens[..self.len]
    }
}

/// Folds the rest of `tokenizer`.
pub fn fold(tokenizer: &mut Tokenizer<'_>) -> Folded {
    let mut tokens = Folded::new();
    let Some(first) =
        tokenizer.find(|t| !(matches!(t.kind, Kind::Comment | Kind::LeftParens | Kind::SqlType) || t.is_unary_op()))
    else {
        return tokens;
    };
    tokens.push(first);

    let mut rest = Rest { tokenizer, more: true, last_comment: None };
    // The rules look at the tokens from here on: the ones before are folded.
    let mut left = 0;
    loop {
        if tokens.len() >= MAX_TOKENS && is_arithmetic_noise(&tokens[..MAX_TOKENS]) {
            if tokens.len() > MAX_TOKENS {
                tokens[1] = tokens[MAX_TOKENS];
                tokens.truncate(2);
            } else {
                tokens.truncate(1);
            }
            left = 0;
        }
        if !rest.more || left >= MAX_TOKENS {
            break;
        }

        rest.fetch(&mut tokens, left, 2);
        if tokens.len() - left < 2 {
            left = tokens.len();
            continue;
        }
        match fold_two(&mut tokens, left) {
            Step::Again(from) => {
                left = from;
                continue;
            }
            Step::Three(from) => left = from,
            Step::Evil => return tokens,
        }

        rest.fetch(&mut tokens, left, 3);
        if tokens.len() - left < 3 {
            left = tokens.len();
            continue;
        }
        left = fold_three(&mut tokens, left);
    }

    if tokens.len() < MAX_TOKENS
        && let Some(comment) = rest.last_comment
    {
        tokens.push(comment);
    }
    tokens.truncate(MAX_TOKENS);
    tokens
}

/// What comes after the rules of two tokens.
enum Step {
    /// The same rules, from this token on.
    Again(usize),
    /// The rules of three tokens, from this token on.
    Three(usize),
    /// Nothing: the last token is [`Kind::Evil`], which is all that counts.
    Evil,
}

/// The rules for the two tokens at `left`: the first that applies is
/// applied.
///
/// A rule that drops tokens drops the last ones read. Where `left` went
/// back, those are not always the ones it looked at; libinjection does the
/// same, and the fingerprints were learned with it.
fn fold_two(tokens: &mut Folded, left: usize) -> Step {
    let (a, b) = (tokens[left], tokens[left + 1]);
    let same = |kind: Kind| a.kind == kind && b.kind == kind;
    if same(Kind::String) || same(Kind::Semicolon) {
        tokens.pop();
        Step::Again(left)
    } else if matches!(a.kind, Kind::Operator | Kind::LogicOperator) && (b.is_unary_op() || b.kind == Kind::SqlType) {
        tokens.pop();
        Step::Again(0)
    } else if a.kind == Kind::LeftParens && b.is_unary_op() {
        tokens.pop();
        Step::Again(left.saturating_sub(1))
    } else if let Some(merged) = merge_phrase(a, b) {
        tokens[left] = merged;
        tokens.pop();
        Step::Again(left.saturating_sub(1))
    } else if a.kind == Kind::Semicolon
        && b.kind == Kind::Function
        && b.text.get(..2).is_some_and(|w| w.eq_ignore_ascii_case(b"IF"))
    {
        // In Transact-SQL a statement-level IF is control flow, not a
        // function.
        tokens[left + 1].kind = Kind::Tsql;
        Step::Again(left)
    } else if matches!(a.kind, Kind::Bareword | Kind::Variable)
        && b.kind == Kind::LeftParens
        && FUNCTION_LIKE_WORDS.iter().any(|w| a.is_word(w))
    {
        tokens[left].kind = Kind::Function;
        Step::Again(left)
    } else if a.kind == Kind::Keyword && (a.is_word(b"IN") || a.is_word(b"NOT IN")) {
        tokens[left].kind = if b.kind == Kind::LeftParens { Kind::Operator } else { Kind::Bareword };
        Step::Again(left)
    } else if a.kind == Kind::Operator && (a.is_word(b"LIKE") || a.is_word(b"NOT LIKE")) {
        let after_value = left > 0 && (is_value(tokens[left - 1].kind) || tokens[left - 1].kind == Kind::RightParens);
        if b.kind == Kind::LeftParens && !after_value {
            tokens[left].kind = Kind::Function;
        }
        Step::Three(left)
    } else if a.kind == Kind::SqlType
        && (is_value(b.kind) || matches!(b.kind, Kind::SqlType | Kind::LeftParens | Kind::Function))
    {
        tokens[left] = b;
        tokens.pop();
        Step::Again(0)
    } else if a.kind == Kind::Collate && b.kind == Kind::Bareword && b.text.contains(&b'_') {
        // Collation names all contain an underscore; there are too many to
        // list.
        tokens[left + 1].kind = Kind::SqlType;
        Step::Three(0)
    } else if a.kind == Kind::Backslash {
        // Transact-SQL reads `\%1` as `0 % 1` and `\1` as `1`.
        if b.is_arithmetic_op() {
            tokens[left].kind = Kind::Number;
        } else {
            tokens[left] = b;
            tokens.pop();
        }
        Step::Again(0)
    } else if same(Kind::LeftParens) || same(Kind::RightParens) {
        tokens.pop();
        Step::Again(0)
    } else if a.kind == Kind::LeftBrace && b.kind == Kind::Bareword {
        // MySQL accepts `{ ``.``.id }` and nothing else like it; just ban
        // it.
        if b.text.is_empty() {
            tokens[left + 1].kind = Kind::Evil;
            tokens.truncate(left + 2);
            return Step::Evil;
        }
        // ODBC `{fn expr}` means `expr`.
        tokens.drop_last(2);
        Step::Again(0)
    } else if b.kind == Kind::RightBrace {
        tokens.pop();
        Step::Again(0)
    } else {
        Step::Three(left)
    }
}

/// The rules for the three tokens at `left`, which drop tokens as
/// [`fold_two`] does. Gives where the rules of two go on.
fn fold_three(tokens: &mut Folded, left: usize) -> usize {
    let (a, b, c) = (tokens[left], tokens[left + 1], tokens[left + 2]);
    if is_expression(a, b, c) {
        tokens.drop_last(2);
    } else if a.kind == Kind::Comma && b.is_unary_op() && is_value(c.kind) {
        // `1,-1` folds to `1`: drop all three and let the previous token
        // refold.
        tokens.drop_last(3);
    } else if a.kind == Kind::Bareword && b.kind == Kind::Dot && c.kind == Kind::Bareword {
        tokens.drop_last(2);
    } else if is_unary_after_clause(a, b, c)
        || (a.kind == Kind::Comma && b.is_unary_op() && c.kind == Kind::Function)
        || (a.kind == Kind::Expression && b.kind == Kind::Dot && c.kind == Kind::Bareword)
    {
        // The one in the middle adds nothing.
        tokens[left + 1] = c;
        tokens.pop();
    } else {
        // `USER()` is a function but `USER(x)` is a column.
        if a.kind == Kind::Function && b.kind == Kind::LeftParens && c.kind != Kind::RightParens && a.is_word(b"USER") {
            tokens[left].kind = Kind::Bareword;
        }
        return left + 1;
    }
    0
}

/// A literal, or the name of something that has a value.
fn is_value(kind: Kind) -> bool {
    matches!(kind, Kind::Number | Kind::Bareword | Kind::Variable | Kind::String)
}

/// Three tokens that are an operand, an operator and an operand (or a
/// list, or a cast), which fold to the first operand.
fn is_expression(a: Token, b: Token, c: Token) -> bool {
    use Kind::*;
    match (a.kind, b.kind, c.kind) {
        (Number | Bareword, Operator, Number | Bareword)
        | (Variable, Operator, Variable | Number | Bareword)
        | (LogicOperator, _, LogicOperator) => true,
        (Operator, between, Operator) => between != LeftParens,
        (value, Operator, SqlType) => is_value(value) && &*b.text == b"::",
        (first, Comma, second) => is_value(first) && is_value(second),
        _ => false,
    }
}

/// `SELECT -1`, `LIMIT +(`: a unary operator after a clause keyword adds
/// nothing and is dropped.
fn is_unary_after_clause(a: Token, b: Token, c: Token) -> bool {
    b.is_unary_op()
        && ((matches!(a.kind, Kind::Expression | Kind::Group | Kind::Comma) && c.kind == Kind::LeftParens)
            || (matches!(a.kind, Kind::Keyword | Kind::Expression | Kind::Group)
                && (is_value(c.kind) || c.kind == Kind::Function)))
}

/// Barewords that are functions when followed by `(`.
const FUNCTION_LIKE_WORDS: &[&[u8]] = &[
    b"USER_ID",
    b"USER_NAME",
    b"DATABASE",
    b"PASSWORD",
    b"USER",
    b"CURRENT_USER",
    b"CURRENT_DATE",
    b"CURRENT_TIME",
    b"CURRENT_TIMESTAMP",
    b"LOCALTIME",
    b"LOCALTIMESTAMP",
];

/// The tokens not read yet.
struct Rest<'t, 'a> {
    tokenizer: &'t mut Tokenizer<'a>,
    /// Whether the tokenizer has not ended.
    more: bool,
    /// The comment that was the last token read. Comments are not folded;
    /// the last one ends a fingerprint that is short.
    last_comment: Option<Token>,
}

impl Rest<'_, '_> {
    /// Reads tokens until `want` are waiting in `tokens` past `left`.
    fn fetch(&mut self, tokens: &mut Folded, left: usize, want: usize) {
        while self.more && tokens.len() <= MAX_TOKENS && tokens.len() - left < want {
            match self.tokenizer.next() {
                None => self.more = false,
                Some(t) if t.kind == Kind::Comment => self.last_comment = Some(t),
                Some(t) => {
                    self.last_comment = None;
                    tokens.push(t);
                }
            }
        }
    }
}

/// Five-token shapes such as `1,(1)` and `n=(n)` that are arithmetic or
/// list noise, not structure.
fn is_arithmetic_noise(tokens: &[Token]) -> bool {
    use Kind::*;
    let &[a, b, c, d, e] = tokens else { return false };
    matches!(
        [a.kind, b.kind, c.kind, d.kind, e.kind],
        [Number, Operator | Comma, LeftParens, Number, RightParens]
            | [Bareword, Operator, LeftParens, Bareword | Number, RightParens]
            | [Number, RightParens, Comma, LeftParens, Number]
            | [Bareword, RightParens, Operator, LeftParens, Bareword]
    )
}

/// Merges two words into a multi-word phrase such as `UNION ALL` when the
/// phrase is in the keyword table.
fn merge_phrase(a: Token, b: Token) -> Option<Token> {
    let word_like = |k: Kind| {
        matches!(
            k,
            Kind::Keyword
                | Kind::Bareword
                | Kind::Operator
                | Kind::Union
                | Kind::Function
                | Kind::Expression
                | Kind::Tsql
                | Kind::SqlType
        )
    };
    if !word_like(a.kind) || !(word_like(b.kind) || b.kind == Kind::LogicOperator) {
        return None;
    }
    let text = Text::joined(&a.text, &b.text)?;
    let kind = lookup(&text)?;
    Some(Token {
        kind,
        pos: a.pos,
        len: b.pos + b.len - a.pos,
        text,
        open: a.open,
        close: a.close,
        at_signs: a.at_signs,
    })
}
