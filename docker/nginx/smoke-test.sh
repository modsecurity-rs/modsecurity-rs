#!/bin/sh
# Checks an image built from docker/nginx/Dockerfile: nginx starts with
# ModSecurity on (the image's base configuration and a rule of the test),
# serves a request, and denies one the rule matches; in a location that
# encrypts parts of the JSON audit log (with the test keys of the
# repository), the entry hides the request's query string, and
# modsec-audit-decrypt and jq in the image give it back.
#
#   docker/nginx/smoke-test.sh IMAGE
set -eu
image=$1
keys=$(cd "$(dirname "$0")/../../crates/modsecurity/tests/data/audit-log-encryption" && pwd)
conf=$(mktemp -d)
cat > "$conf/default.conf" <<'NGX'
server {
    listen 80;
    modsecurity on;
    # The image's base configuration, then the rule engine On: in one
    # load, the later setting counts (across two directives, the first one
    # set would).
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecAuditLogFormat JSON
        SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
    ';
    location / {
        root /usr/share/nginx/html;
    }
    location /encrypted/ {
        modsecurity_rules '
            SecAuditLogEncryptionKey /keys/x25519-public.pem
            SecAuditLogEncryptedParts BH
        ';
    }
}
NGX
cid=$(docker run -d -p 127.0.0.1::80 -v "$conf/default.conf:/etc/nginx/conf.d/default.conf:ro" \
    -v "$keys:/keys:ro" "$image")
trap 'docker rm -f "$cid" > /dev/null; rm -rf "$conf"' EXIT
port=$(docker port "$cid" 80 | head -n 1 | sed 's/.*://')

ready=no
for _ in $(seq 30); do
    if curl -fs -o /dev/null "http://127.0.0.1:$port/"; then ready=yes; break; fi
    sleep 1
done
if [ "$ready" != yes ]; then
    echo "nginx did not answer"; docker logs "$cid"; exit 1
fi

check() {
    got=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port$1")
    if [ "$got" != "$2" ]; then
        echo "FAIL $1: $got, expected $2"; docker logs "$cid"; exit 1
    fi
    echo "ok   $1: $got"
}
check / 200
check '/?attack=1' 403
check '/?attack=2' 200
if ! docker logs "$cid" 2>&1 | grep -q 'ModSecurity: Access denied with code 403'; then
    echo "FAIL the denial is not in the error log"; docker logs "$cid"; exit 1
fi
echo "ok   the denial is in the error log"

# The encrypted entry: the query string is only in the sealed entry.
check '/encrypted/?attack=1&token=secret-token' 403
decrypted=
for _ in $(seq 10); do
    decrypted=$(docker exec "$cid" sh -c 'modsec-audit-decrypt -k /keys/x25519-private.pem /var/log/modsec_audit.log \
        | jq -r "select(.transaction.request.uri | startswith(\"/encrypted/\")) | .transaction.request.uri"') || true
    [ -z "$decrypted" ] || break
    sleep 1
done
if docker exec "$cid" grep -q secret-token /var/log/modsec_audit.log; then
    echo "FAIL the audit log has the encrypted query string in clear"; docker exec "$cid" cat /var/log/modsec_audit.log; exit 1
fi
if ! docker exec "$cid" grep -q '"encrypted":{' /var/log/modsec_audit.log; then
    echo "FAIL no encrypted entry in the audit log"; docker exec "$cid" cat /var/log/modsec_audit.log; exit 1
fi
echo "ok   the audit log entry is encrypted"
if [ "$decrypted" != '/encrypted/?attack=1&token=secret-token' ]; then
    echo "FAIL modsec-audit-decrypt | jq gave '$decrypted'"; docker exec "$cid" cat /var/log/modsec_audit.log; exit 1
fi
echo "ok   modsec-audit-decrypt and jq read it: $decrypted"
