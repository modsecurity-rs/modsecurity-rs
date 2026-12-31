#!/usr/bin/env bash
# What happens to nginx with the connector when something around it goes
# wrong. test/nginx/stress.sh has clients that misbehave; here it is the
# system: a server that is reloaded again and again while requests go on,
# workers that are killed, a disk that is full, a zone of the persistent
# collections that is full, and a file of them that is damaged or cannot be
# written.
#
# What is checked after each: a request is served, an attack is denied, no
# worker died of it, and, where the collections can work, a rule that
# counts the requests of a client still counts. A rule that counts and
# stops counting is a limit that is off with nobody told.
#
# It builds nothing. Required environment:
#   NGINX_BIN  an nginx built --with-compat
#   MODULE_SO  the connector, built against that nginx (with the LMDB
#              collections, which are in the default features)
# Optional: WORKERS (16), RELOADS (12), WORK_DIR (target/nginx-faults),
# PORT (18319), KEEP=1 (leave the work directory).
set -u

: "${NGINX_BIN:?}" "${MODULE_SO:?}"
root=$(cd "$(dirname "$0")/../.." && pwd)
work=${WORK_DIR:-$root/target/nginx-faults}
port=${PORT:-18319}
workers=${WORKERS:-16}
reloads=${RELOADS:-12}
base="http://127.0.0.1:$port"

rm -rf "$work"
mkdir -p "$work/logs" "$work/html" "$work/tmp" "$work/data"
echo hello > "$work/html/index.html"
head -c 100000 /dev/zero | tr '\0' 'x' > "$work/html/slow.txt"
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"

cat > "$work/nginx.conf" <<NGX
load_module $work/ngx_http_modsecurity_module.so;
worker_processes $workers;
pid $work/nginx.pid;
error_log $work/logs/error.log warn;
worker_shutdown_timeout 5s;
events { worker_connections 256; }
http {
    include $work/collections.conf;
    access_log off;
    client_body_temp_path $work/tmp/client_body;
    proxy_temp_path $work/tmp/proxy;
    fastcgi_temp_path $work/tmp/fastcgi;
    uwsgi_temp_path $work/tmp/uwsgi;
    scgi_temp_path $work/tmp/scgi;
    modsecurity on;
    modsecurity_rules_file $work/rules.conf;
    server {
        # (reuseport: the connections are spread over all the workers.)
        listen 127.0.0.1:$port backlog=1024 reuseport;
        root $work/html;
        location /slow.txt { limit_rate 1k; }
    }
}
NGX

failed=0
pass() { echo "ok      $1"; }
fail() { echo "FAILED  $1"; failed=1; }

nginx() { "$NGINX_BIN" -p "$work" -c "$work/nginx.conf" "$@" 2>> "$work/logs/start.log"; }
master() { cat "$work/nginx.pid"; }

# collections [SIZE|off]: what the next server has as the zone of the
# persistent collections (nothing: the default). `off` is the file.
collections() { echo "${1:+modsecurity_collections_zone $1;}" > "$work/collections.conf"; }
collections

# start [AUDIT_LOG]: a server with an error log of its own.
start() {
    cat > "$work/rules.conf" <<RULES
SecRuleEngine On
SecDataDir $work/data
SecAuditEngine RelevantOnly
SecAuditLogType Serial
SecAuditLog ${1:-$work/logs/audit.log}
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}%{ARGS.client},setvar:ip.requests=+1"
SecRule ARGS:attack "@streq 1" "id:2,phase:2,deny,status:403,log,auditlog"
SecRule ARGS:limited "@streq 1" "id:3,phase:2,deny,status:429,nolog,chain"
    SecRule IP:requests "@gt 3" "t:none"
SecRule ARGS:is "!@streq %{ip.requests}" "id:4,phase:2,deny,status:409,nolog"
RULES
    : > "$work/logs/error.log"
    nginx || { fail "nginx did not start"; exit 1; }
    for _ in $(seq 1 50); do
        curl -s -o /dev/null "$base/" && return
        sleep 0.1
    done
}
stop() {
    kill -QUIT "$(master)"
    for _ in $(seq 1 80); do
        [ -f "$work/nginx.pid" ] || return
        sleep 0.1
    done
    fail "nginx did not quit"
}

traffic=
# Requests that go on until `end_traffic`, on connections that are kept. The
# rules count them and read the count (a reader is what LMDB has a list of).
begin_traffic() {
    while :; do curl -s -o /dev/null -Z --parallel-max 48 "$base/?limited=1&n=[1-20000]"; done 2> /dev/null &
    traffic=$!
}
end_traffic() {
    pkill -P "$traffic" 2> /dev/null
    kill "$traffic" 2> /dev/null
    wait "$traffic" 2> /dev/null
    traffic=
}
cleanup() {
    [ -n "$traffic" ] && end_traffic
    chmod 755 "$work/data" 2> /dev/null
    [ -f "$work/nginx.pid" ] && kill -9 -- $(pgrep -P "$(master)") "$(master)" 2> /dev/null
    [ -z "${KEEP:-}" ] && [ "$failed" = 0 ] && rm -rf "$work"
}
trap cleanup EXIT

status() { curl -s -o /dev/null --max-time 10 -w '%{http_code}' "$base/$1"; }

# check WHAT [counts [DEATHS]]: the server serves and denies, and no more
# than DEATHS workers (0) died of a signal (but the ones killed here, by 9);
# with `counts`, every worker asked counts the requests of the client.
check() {
    local got
    got="$(status '?q=1') $(status '?attack=1')"
    if [ "$got" = "200 403" ]; then pass "$1: serves and denies"; else fail "$1: a request and an attack got $got"; fi
    if [ "${2:-}" = counts ]; then
        got=$(for _ in $(seq 1 24); do status '?limited=1'; echo; done | sort | uniq -c | tr -s ' \n' ' ')
        if [ "$got" = " 24 429 " ]; then pass "$1: the limit of a client holds"; else fail "$1: 24 requests over the limit got$got"; fi
    fi
    got=$(grep -aE 'exited on signal' "$work/logs/error.log" | grep -vc 'signal 9')
    if [ "$got" -gt "${3:-0}" ]; then fail "$1: $got workers died"; fi
}
memory() { awk '/VmRSS/ { print $2 }' "/proc/$(master)/status"; }

# storm WHERE: reloads, then workers that are killed, under traffic.
#
# A slow download at each reload keeps a worker of the old configuration
# there while the new ones start, as on a server in use: at no time is the
# file of the collections open in no process, which would let LMDB start
# its list of readers anew.
storm() {
    start
    begin_traffic
    for n in $(seq 1 "$reloads"); do
        curl -s -o /dev/null "$base/slow.txt?limited=0" &
        sleep 0.7
        nginx -s reload
        [ "$n" = 3 ] && early=$(memory)
    done
    sleep 0.7
    late=$(memory)
    end_traffic
    check "$1: after $reloads reloads of $workers workers" counts
    # The rules of a configuration that is gone are freed with it.
    if [ "$late" -lt $((early * 3 / 2)) ]; then pass "$1: the master holds as much memory after the reloads ($early kB, $late kB)"
    else fail "$1: the memory of the master went from $early kB after 3 reloads to $late kB after $reloads"; fi

    begin_traffic
    for _ in $(seq 1 20); do
        sleep 0.15
        kill -9 "$(pgrep -P "$(master)" | shuf -n 1)" 2> /dev/null
    done
    sleep 0.3
    end_traffic
    check "$1: after 20 workers were killed" counts
    stop
}
storm "collections in shared memory"
if ls "$work/data/"* > /dev/null 2>&1; then fail "collections in shared memory: there is a file of them"; fi

# What the rules counted outlives a reload, and not a restart. (Each
# `limited` counts one: over 3 it is denied.)
start
for _ in 1 2 3 4 5; do status '?q=1' > /dev/null; done
nginx -s reload
sleep 1
got=$(status '?limited=1')
if [ "$got" = 429 ]; then pass "a reload keeps the counts in shared memory"; else fail "after a reload a client over the limit got $got"; fi
stop
start
got=$(status '?limited=1')
if [ "$got" = 200 ]; then pass "a restart starts them anew"; else fail "after a restart a client got $got"; fi

# Not one request is missed or counted twice: many at once, of one client,
# with a reload among them.
curl -s -o /dev/null -Z --parallel-max 48 "$base/?client=counted&n=[1-20000]" &
requests=$!
sleep 0.3
nginx -s reload
wait "$requests"
got=$(status '?client=counted&is=20001')
if [ "$got" = 200 ]; then pass "20000 requests at once over a reload are all counted"; else fail "20000 requests at once over a reload are not 20000 in the collection: $got"; fi
stop

# More clients than the zone has room for: the ones that come are counted.
collections 1m
start
curl -s -o /dev/null -Z --parallel-max 48 "$base/?client=[1-30000]"
for _ in 1 2 3; do status '?q=1' > /dev/null; done
check "with a zone that is full" counts
stop

# What is not a size of a zone.
for size in 100k 32x "" "1m; modsecurity_collections_zone 2m"; do
    collections "${size:-\"\"}"
    if "$NGINX_BIN" -t -p "$work" -c "$work/nginx.conf" 2>&1 | grep -aq 'emerg.*modsecurity_collections_zone'; then pass "modsecurity_collections_zone $size is refused"
    else fail "modsecurity_collections_zone $size is not refused"; fi
done

collections off
storm "collections in a file"
if [ -e "$work/data/modsec-shared-collections" ]; then pass "modsecurity_collections_zone off: they are in the file"; else fail "there is no file of the collections"; fi

if [ -e /dev/full ]; then
    start /dev/full
    check "with the audit log on a full disk" counts
    if grep -aq 'audit log cannot be written' "$work/logs/error.log"; then pass "the error log says that the audit log cannot be written"
    else fail "nothing says that the audit log cannot be written"; fi
    stop
fi

# The file of the collections, damaged. LMDB trusts its file: a worker that
# reads past the end of one cut short is killed (SIGBUS), and before
# 2026-12-30 so was every one after it, until the file was deleted by hand.
collections="$work/data/modsec-shared-collections"
# Enough requests for every worker to read the file.
use() { curl -s -o /dev/null -Z --parallel-max 48 "$base/?limited=1&n=[1-600]"; sleep 0.3; }
head -c 100000 /dev/urandom > "$collections"
start
use
check "with a file of the collections that is not one" counts
stop

truncate -s 9000 "$collections"
start
use
check "with a file of the collections that was cut while nginx was stopped" counts 1
truncate -s 9000 "$collections"
use
use
# (Each worker that had it open, one that opens it, and the one before.)
check "with a file of the collections that was cut while nginx ran" counts $((workers + 2))
stop

rm -f "$work/data/"*
chmod 555 "$work/data"
if [ ! -w "$work/data" ]; then
    start
    check "with a data directory that cannot be written"
    if grep -aq 'collections cannot be used' "$work/logs/error.log"; then pass "the error log says that the collections cannot be used"
    else fail "nothing says that the collections cannot be used"; fi
    stop
fi

if [ "$failed" = 0 ]; then echo "All checks passed."; else echo "work directory kept: $work"; fi
exit "$failed"
