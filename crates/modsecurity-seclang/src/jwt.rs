//! `SecJwt NAME "OPTIONS"`: the check of a JSON Web Token, by a name the
//! variables `JWT` and `JWT_CLAIMS` use.

use crate::{Selector, VariableName, values};

/// The check of a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtCheck {
    /// Letters, digits, `_` and `-`: a dot would end it in
    /// `JWT_CLAIMS:name.claim`.
    pub name: String,
    /// `keys`: the file of the keys, a JWK set.
    pub keys: String,
    /// `issuer`: the issuers accepted; any when empty.
    pub issuers: Vec<String>,
    /// `audience`: the audiences accepted; any when empty.
    pub audiences: Vec<String>,
    /// `from`: where the token is, the `Authorization` header when not
    /// given.
    pub from: Vec<TokenSource>,
    /// `leeway`, in seconds.
    pub leeway: Option<u32>,
    /// Whether a token must have an expiry: `exp:required` (the default) or
    /// `exp:optional`.
    pub expiry_required: bool,
}

/// Where a token is: `REQUEST_HEADERS:Authorization`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSource {
    pub variable: VariableName,
    pub key: String,
}

impl TokenSource {
    /// The source `variable:key`. The variables are those of the head of a
    /// request, which the check, before the rules of phase 1, can read.
    pub(crate) fn new(variable: VariableName, selector: Selector) -> Result<TokenSource, String> {
        use VariableName::{ArgsGet, RequestCookies, RequestHeaders};
        match selector {
            Selector::Key(key) if !key.is_empty() && matches!(variable, ArgsGet | RequestCookies | RequestHeaders) => {
                Ok(TokenSource { variable, key })
            }
            _ => {
                Err("SecJwt: a token is read from REQUEST_HEADERS:name, REQUEST_COOKIES:name or ARGS_GET:name."
                    .to_string())
            }
        }
    }

    /// The source written `text`, `VARIABLE:key`.
    fn read(text: &str) -> Result<TokenSource, String> {
        let (variable, selector) = match text.split_once(':') {
            Some((variable, key)) => (variable, Selector::Key(key.to_string())),
            None => (text, Selector::All),
        };
        Self::new(VariableName::read(variable, &selector)?, selector)
    }
}

impl JwtCheck {
    /// The check `name`, without its options.
    pub(crate) fn named(name: &str) -> Result<JwtCheck, String> {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(format!("SecJwt: the name {name:?} is not made of letters, digits, `_' and `-'."));
        }
        Ok(JwtCheck {
            name: name.to_string(),
            keys: String::new(),
            issuers: Vec::new(),
            audiences: Vec::new(),
            from: Vec::new(),
            leeway: None,
            expiry_required: true,
        })
    }

    /// Sets the option `name` (in any case).
    pub(crate) fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        if value.is_empty() {
            return Err(format!("SecJwt: the option `{name}' needs a value."));
        }
        let invalid = |expected: &str| Err(format!("SecJwt: invalid value for `{name}': {value} ({expected})."));
        match name.to_ascii_lowercase().as_str() {
            "keys" if !self.keys.is_empty() => return Err("SecJwt: `keys' is given twice.".to_string()),
            "keys" => self.keys = value.to_string(),
            "issuer" => self.issuers.push(value.to_string()),
            "audience" => self.audiences.push(value.to_string()),
            "from" => self.from.push(TokenSource::read(value)?),
            "leeway" => match values::number(value) {
                Some(seconds) => self.leeway = Some(seconds),
                None => return invalid("a number of seconds"),
            },
            "exp" => match value.to_ascii_lowercase().as_str() {
                "required" => self.expiry_required = true,
                "optional" => self.expiry_required = false,
                _ => return invalid("`required' or `optional'"),
            },
            _ => return Err(format!("SecJwt: unknown option: {name}.")),
        }
        Ok(())
    }

    /// The check with all its options given.
    pub(crate) fn complete(mut self) -> Result<JwtCheck, String> {
        if self.keys.is_empty() {
            return Err(format!("SecJwt: the check {} needs the option `keys'.", self.name));
        }
        if self.from.is_empty() {
            let authorization = Selector::Key("Authorization".to_string());
            self.from.push(TokenSource::new(VariableName::RequestHeaders, authorization)?);
        }
        Ok(self)
    }
}
