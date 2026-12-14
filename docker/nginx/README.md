# nginx with ModSecurity (container image)

The official [nginx image](https://hub.docker.com/_/nginx) with the
ModSecurity module of this repository: the Rust port of ModSecurity-nginx
with the engine linked in, loaded by `/etc/nginx/nginx.conf`, and nginx
rebuilt with the TLS fingerprint module nginx-ssl-fingerprint (see [TLS
fingerprints](#tls-fingerprints)). ModSecurity is off until a configuration
turns it on.

The workflow `.github/workflows/nginx-image.yml` builds it for `linux/amd64`
and `linux/arm64`, each on a GitHub runner of its own architecture, checks
each with `smoke-test.sh`, and pushes them to the GitHub Container Registry
as one multi-platform image, `ghcr.io/<owner>/nginx-modsecurity` (tags
`latest`, `nginx-<version>`, `sha-<commit>`, and the version of a `v*`
tag): `docker pull` gets the image of its machine.

## Use

The image has a base configuration, `/etc/nginx/modsecurity/modsecurity.conf`
(`modsecurity.conf-recommended`: `SecRuleEngine DetectionOnly`, request
body inspection, an audit log in `/var/log/modsec_audit.log`). Include it
and add your settings and rules after it, in the same directive or file:

```nginx
server {
    listen 80;
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
    ';
    location / {
        root /usr/share/nginx/html;
    }
}
```

```sh
docker run -p 8080:80 -v $PWD/default.conf:/etc/nginx/conf.d/default.conf:ro \
    ghcr.io/<owner>/nginx-modsecurity
```

A setting given again in a second `modsecurity_rules` or
`modsecurity_rules_file` of the same block does not replace the first one
(as with libmodsecurity): set `SecRuleEngine` in the file that includes the
base configuration, after the `Include`, as above.

For the OWASP Core Rule Set, mount a CRS checkout and include its
`crs-setup.conf` and `rules/*.conf` after the base configuration.

## OpenAPI

The engine can check requests against an OpenAPI document of the
application (`SecOpenApiSpec`, see [docs/openapi.md](../../docs/openapi.md)),
and the image has rules that deny what the document does not allow,
`/etc/nginx/modsecurity/openapi.conf`: an unknown path (404) or method
(405), a parameter or body that does not conform (400), a `Content-Type`
the operation does not take (415). Mount the document and include the
rules after it:

```nginx
location /api/ {
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecOpenApiSpec /etc/api/openapi.yaml
        Include /etc/nginx/modsecurity/openapi.conf
    ';
    proxy_pass http://api;
}
```

```sh
docker run -p 8080:80 -v $PWD/default.conf:/etc/nginx/conf.d/default.conf:ro \
    -v $PWD/openapi.yaml:/etc/api/openapi.yaml:ro ghcr.io/<owner>/nginx-modsecurity
```

A location with a `SecOpenApiSpec` of its own uses its own document.

## JavaScript challenge

The image has the rules and the nginx side of a JavaScript challenge (see
[docs/challenge.md](../../docs/challenge.md)). A page load without a solved
challenge gets a page that does a short proof of work, sets a cookie and
loads the page again. Any other request without one is denied. Browsers
pass in a fraction of a second; curl, scripts, scanners and most scrapers
do not.

```nginx
server {
    listen 80;
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecChallengeKey /etc/nginx/modsecurity/challenge.key
        Include /etc/nginx/modsecurity/challenge.conf
    ';
    include /etc/nginx/modsecurity/challenge/nginx.conf;
    location / {
        proxy_pass http://app;
    }
}
```

The image makes `/etc/nginx/modsecurity/challenge.key` at its first start.
Mount one (`openssl rand -hex 32`) to keep the cookies valid when the
container is replaced, and to share them between containers. With the
CRS, include `challenge.conf` after the CRS rules.
`/etc/nginx/modsecurity/challenge/update.sh` refreshes the networks of the
search engines' crawlers, which are let through.

## Country and autonomous system

`@geoLookup` reads a MaxMind database of countries or cities
(`SecGeoLookupDb`) and one of autonomous systems (`SecAsnLookupDb`:
GeoLite2-ASN, or GeoIP2-ISP), and fills `GEO:COUNTRY_CODE`, `GEO:ASN`,
`GEO:ASN_ORG` and the like. The image has no database (MaxMind's licence
does not let it be redistributed): mount them, and keep them current with
MaxMind's `geoipupdate`. A rule that copies the values to `TX` makes them
nginx variables:

```nginx
modsecurity_rules '
    Include /etc/nginx/modsecurity/modsecurity.conf
    SecRuleEngine On
    SecGeoLookupDb /etc/geo/GeoLite2-Country.mmdb
    SecAsnLookupDb /etc/geo/GeoLite2-ASN.mmdb
    SecRule REMOTE_ADDR "@geoLookup" "id:100,phase:1,pass,nolog,setvar:tx.country=%{GEO.COUNTRY_CODE},setvar:tx.asn=%{GEO.ASN}"
    # A network nobody browses from: AS14061 (DigitalOcean), say.
    SecRule TX:asn "@eq 14061" "id:101,phase:1,deny,status:403,log"
';
proxy_set_header X-Country $modsecurity_tx_country;
```

## TLS fingerprints

The image's `nginx` and `nginx-debug` are built from the nginx source with
the configure arguments of the official binary (`nginx -V`) and
[nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint)
(license in `/usr/share/doc/nginx-ssl-fingerprint/`), which gives the
fingerprints of a TLS client as variables:

| Variable | |
| --- | --- |
| `$http_ssl_ja3`, `$http_ssl_ja3_hash` | JA3 (extensions sorted, see the module's README) and its MD5 |
| `$http_ssl_ja4` | JA4 |
| `$http_ssl_greased` | whether the ClientHello has GREASE values |
| `$http2_fingerprint` | the HTTP/2 fingerprint (HTTP/2 connections) |
| `$stream_ssl_ja3`, `$stream_ssl_ja3_hash`, `$stream_ssl_ja4`, `$stream_ssl_greased` | the same in `stream` |

The directives `ja3`, `ja4` and `ja3_hash_sorted` turn them off or change
the JA3 order. The variables are nginx's, for logs, `map`s and the request
to the upstream; ModSecurity rules do not see them:

```nginx
log_format fp '$remote_addr "$request" $status ja4=$http_ssl_ja4 h2=$http2_fingerprint';
server {
    listen 443 ssl;
    http2 on;
    ssl_certificate     /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    access_log /var/log/nginx/access.log fp;
    location / {
        proxy_set_header X-JA4 $http_ssl_ja4;
        proxy_pass http://backend;
    }
}
```

The module needs patches to nginx and to OpenSSL: OpenSSL (the 3.5 LTS
release the official image runs) is built from source with its patch and
linked into nginx, in the place of Debian's `libssl3`, so an OpenSSL fix
comes with a rebuild of the image (`OPENSSL_VERSION`), not from Debian. The
other modules of the image (acme, njs, geoip, image-filter, xslt) still
load; they use nginx's OpenSSL. Upgrading the `nginx` package inside a
container puts the official binaries, without the module, back.

## Encrypted audit log

The engine can encrypt parts of the JSON audit log to a public key
(`SecAuditLogEncryptionKey`, `SecAuditLogEncryptedParts`, see
[docs/audit-log-encryption.md](../../docs/audit-log-encryption.md)). The
image has `modsec-audit-decrypt`, which gives the entries back as they would
have been written without encryption, and `jq` to read them. Keep the
private key off the server that writes the log, and decrypt a copy of the
log where the key is, with the same image:

```sh
docker run --rm -i -v $PWD/keys:/keys:ro --entrypoint sh ghcr.io/<owner>/nginx-modsecurity -c \
    'modsec-audit-decrypt -k /keys/private.pem | jq .transaction.request' < modsec_audit.log
```

## Build

```sh
docker build -f docker/nginx/Dockerfile -t nginx-modsecurity .
docker/nginx/smoke-test.sh nginx-modsecurity
```

`NGINX_VERSION` (an official image tag, default 1.30.9) chooses the nginx
the module is built for and shipped with. The engine needs libxml2 2.14,
newer than Debian's: the build compiles it (`LIBXML2_VERSION`, checked
against `LIBXML2_SHA256`) and the image ships it as `libxml2.so.16`, beside
the system's `libxml2.so.2`.

nginx-ssl-fingerprint is pinned to a commit (`SSL_FINGERPRINT_COMMIT`), and
its patches are chosen by `SSL_FINGERPRINT_NGINX_PATCH` and
`SSL_FINGERPRINT_OPENSSL_PATCH` (names of files in its `patches/`); OpenSSL
is `OPENSSL_VERSION`, checked against `OPENSSL_SHA256`. With another
`NGINX_VERSION`, choose a patch made for its branch if the default one does
not apply.
