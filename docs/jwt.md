# Checking JSON Web Tokens

`SecJwt` gives the engine the keys of the tokens (JWT) of an application,
and the engine verifies the token of every request: its signature, its
expiry, who issued it and for whom. The engine reports the result and the
claims of the token in variables, and rules decide what to do with them.

## Quick start

```apache
SecRuleEngine On
SecJwt api "keys:/etc/modsecurity/keys.json,issuer:'https://login.example.com',audience:shop"
SecRule JWT:api "!@streq valid" \
    "id:1200,phase:1,deny,status:401,log,msg:'JWT: the token of the request is refused',logdata:'%{MATCHED_VAR}'"
```

A request to the application then needs a header
`Authorization: Bearer <token>` with a good token. To watch before
blocking, run with `SecRuleEngine DetectionOnly`.

Write the rule as "not `valid`", as here, and not as a list of what is
refused: a request without a token, and any reason that is added later,
are then refused too.

With nginx, a `location` can have a check of its own:

```nginx
location /api/ {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecJwt api "keys:/etc/modsecurity/keys.json,issuer:https://login.example.com"
        SecRule JWT:api "!@streq valid" "id:1200,phase:1,deny,status:401"
    ';
    proxy_pass http://api;
}
```

## The directive

`SecJwt <name> "<options>"`. The name (letters, digits, `_` and `-`) is what
the rules call the check. A configuration can have several checks, for
several issuers or applications. Of two with the same name the later one
counts, and in nginx a `location` uses the checks of the enclosing blocks
that it does not replace.

| Option | |
|---|---|
| `keys:<file>` | The keys: a JWK set (RFC 7517), see [Keys](#keys). Required. A relative path is looked for from the working directory, then from the directory of the configuration file. |
| `issuer:<text>` | The `iss` claim must be this. Can be repeated: any of them. Without it the issuer is not looked at. |
| `audience:<text>` | The `aud` claim must be this, or be a list that has it. Can be repeated: any of them. Without it the audience is not looked at. |
| `from:<variable>` | Where the token is: `REQUEST_HEADERS:name`, `REQUEST_COOKIES:name` or `ARGS_GET:name`. Can be repeated. `REQUEST_HEADERS:Authorization` when it is not given. |
| `leeway:<seconds>` | How far the clocks of the issuer and of this server may be apart, for `exp` and `nbf`. 60 when it is not given. |
| `exp:optional` | Accept a token without an expiry. A token that has one must still not be expired. |

A value with a comma is written between single quotes.

Give `issuer` and `audience` when the keys are not only for this
application: a login service signs the tokens of all its customers or
applications with the same keys, and a token of another one is otherwise
`valid`.

In a [configuration in JSON](json-configuration.md):

```json
{
  "directive": "SecJwt",
  "value": "api",
  "options": {
    "keys": "/etc/modsecurity/keys.json",
    "issuer": ["https://login.example.com"],
    "audience": ["shop"],
    "from": [{"name": "REQUEST_COOKIES", "key": "session"}],
    "leeway": 30,
    "exp": "optional"
  }
}
```

The directive needs the `jwt` feature, which is on by default. A build
without it refuses the directive: "This version of ModSecurity was not
compiled with JWT support."

## The variables

They are set before the rules of phase 1.

`JWT:<name>` is the result of the check:

| Value | |
|---|---|
| `valid` | Every token of the request is good. |
| `missing` | The request has no token. |
| `malformed` | It is not a signed token: not three parts of base64url and JSON, a header with `crit`, a claim of the wrong type, or an `Authorization` header with another scheme. |
| `unknown_key` | No key of the set is for the `kid` and the `alg` of the token. |
| `bad_signature` | The signature is not of the key. |
| `no_expiry` | It has no `exp`. |
| `expired` | Its `exp` has passed. |
| `not_yet_valid` | Its `nbf` is still to come. |
| `wrong_issuer`, `wrong_audience` | It is of another issuer, or for another audience. |
| `not_configured` | A rule reads `JWT:<name>` and there is no `SecJwt <name>`. |

The debug log says more from level 4 on, such as the `kid` that no key has.

`JWT_CLAIMS:<name>.<claim>` are the claims, when the check is `valid`. A
claim inside another has the names of both (`api.realm.role`), and a list
gives one value for each entry. For the token
`{"sub": "42", "role": "admin", "realm": {"groups": ["a", "b"]}}`:

```
JWT_CLAIMS:api.sub = 42
JWT_CLAIMS:api.role = admin
JWT_CLAIMS:api.realm.groups = a
JWT_CLAIMS:api.realm.groups = b
```

The claims of a token that is refused are not there: anyone can write them.

## Rules with claims

A claim that a token does not have gives no value, and a rule matches
nothing in it. A rule that requires a claim says so with the number of its
values:

```apache
# Only administrators.
SecRule JWT_CLAIMS:api.role "!@streq admin" "id:1201,phase:1,deny,status:403"
SecRule &JWT_CLAIMS:api.role "@eq 0" "id:1202,phase:1,deny,status:403"
```

A rule for some paths only is a chain:

```apache
SecRule REQUEST_FILENAME "@beginsWith /admin/" "id:1203,phase:1,deny,status:403,chain"
    SecRule JWT_CLAIMS:api.role "!@streq admin"
```

A persistent collection can be of the user and not of the address:

```apache
SecAction "id:1204,phase:1,pass,nolog,setuid:%{JWT_CLAIMS.api.sub}"
```

## Keys

The file is a JWK set, which an issuer publishes as its `jwks_uri` (often
`/.well-known/jwks.json`):

```json
{"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "2026-01", "n": "...", "e": "AQAB"}]}
```

It is read when the configuration is loaded, and never from the network.
When the issuer changes its keys, write the new file and reload the
server; an issuer publishes a new key before it signs with it, so
a script that fetches the file once a day is enough for most.

- **Algorithms:** HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384,
  PS512, ES256, ES384 and EdDSA (Ed25519). `none` is not one, whatever the
  token says.
- **The key decides the algorithm,** not the token: a key with `alg` is
  for that one only. Without `alg`, a key is for the first algorithm of
  its type: HS256, RS256, or the one of its curve.
- Keys for encryption and of unknown types are skipped, as an issuer may
  publish them in the same set. A set with no key that can be used is an
  error, and so are a private RSA, EC or Ed25519 key, an RSA key under
  2048 bits, and a secret shorter than its algorithm needs.
- A secret (`oct`) can sign tokens, not only verify them: only the server
  should be able to read its file.

Each token costs its signature: under a microsecond for HS256, about 20
for RS256 with 2048 bits, 40 to 50 for EdDSA and ES256, and half a
millisecond for ES384 (measured on one core of an aarch64 machine). Prefer
ES256 or EdDSA to ES384 where you choose.

## Several tokens in a request

A request can have a token in a header and another in a cookie, or two
`Authorization` headers. The application uses one of them, and the engine
does not know which, so every one must be good: the check gives the reason
of one that is refused. With several good tokens, `JWT_CLAIMS` has the
claims of all of them, and a rule that denies what is not `admin` denies the
request when one of them is not.

## What it does not do

- Encrypted tokens (JWE) are `malformed`.
- A token that its issuer revoked is `valid` until it expires. Rules can
  refuse one by its `jti` or `sub` (`@pmFromFile`).
- The body and the response have no tokens to check.
- The engine does not issue tokens or log users in, and passes the token
  on to the application, which should verify it too.
