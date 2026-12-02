#!/bin/sh
# Checks an image built from docker/nginx/Dockerfile: nginx starts with
# ModSecurity on (the image's base configuration and a rule of the test),
# serves a request, and denies one the rule matches.
#
#   docker/nginx/smoke-test.sh IMAGE
set -eu
image=$1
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
        SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
    ';
    location / {
        root /usr/share/nginx/html;
    }
}
NGX
cid=$(docker run -d -p 127.0.0.1::80 -v "$conf/default.conf:/etc/nginx/conf.d/default.conf:ro" "$image")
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
