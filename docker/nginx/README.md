# nginx with ModSecurity (container image)

The official [nginx image](https://hub.docker.com/_/nginx) with the
ModSecurity module of this repository: the Rust port of ModSecurity-nginx
with the engine linked in, loaded by `/etc/nginx/nginx.conf`. ModSecurity
is off until a configuration turns it on.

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

`NGINX_VERSION` (an official image tag, default 1.30.8) chooses the nginx
the module is built for and shipped with. The engine needs libxml2 2.14,
newer than Debian's: the build compiles it (`LIBXML2_VERSION`, checked
against `LIBXML2_SHA256`) and the image ships it as `libxml2.so.16`, beside
the system's `libxml2.so.2`.
