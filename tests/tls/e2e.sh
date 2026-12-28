#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Real-image test of the TLS image's certificate handling: the built image, real nginx and
# the real Go service, with the certifier CLI replaced by tests/tls/certifier-stub, so
# nothing leaves this machine. Needs docker, openssl and curl on the host.
#
#   make build-tls && IMAGE=check-quip-tls sh tests/tls/e2e.sh
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=${IMAGE:-check-quip-tls}
DOMAIN=check.quip.network
C=check-tls-e2e-$$
WORK=$(mktemp -d "${TMPDIR:-/tmp}/check-tls-e2e.XXXXXX")

# The container writes the volume as root, so the image itself clears it.
wipe_volume() {
    docker run --rm --entrypoint sh -v "$WORK":/w "$IMAGE" -c 'rm -rf /w/vol/* /w/vol/.[!.]*' >/dev/null 2>&1
}
cleanup() {
    docker rm -f "$C" "$C-fdc" >/dev/null 2>&1
    docker network rm "$C" >/dev/null 2>&1
    docker run --rm --entrypoint sh -v "$WORK":/w "$IMAGE" -c 'rm -rf /w/vol /w/stub /w/real' >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

passed=0
fail=0
ok()  { passed=$((passed+1)); printf '  ok   %s\n' "$1"; }
bad() { fail=$((fail+1)); printf '  FAIL %s\n     expected: %s\n     actual:   %s\n' "$1" "$2" "$3"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has()  { if printf '%s\n' "$3" | grep -qF -- "$2"; then ok "$1"; else bad "$1" "text containing: $2" "$(printf '%s\n' "$3" | tail -5)"; fi; }
hasnt() { if printf '%s\n' "$3" | grep -qF -- "$2"; then bad "$1" "no text containing: $2" "$(printf '%s\n' "$3" | grep -F -- "$2" | head -3)"; else ok "$1"; fi; }
# wait_for SECONDS COMMAND...: rc 0 once the command succeeds.
wait_for() {
    _wf_end=$(($(date +%s) + $1))
    shift
    until "$@"; do
        [ "$(date +%s)" -lt "$_wf_end" ] || return 1
        sleep 1
    done
}

mkdir -p "$WORK/vol" "$WORK/stub/new" "$WORK/real"
: > "$WORK/stub/calls"
mode() { printf '%s\n' "$1" > "$WORK/stub/mode"; }

# make_cert DIR ORG KEY: a self-signed 90-day cert for $DOMAIN, KEY ec (P-256) or rsa (3072).
make_cert() {
    case "$3" in
        rsa) _mc_key="-newkey rsa:3072" ;;
        *) _mc_key="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" ;;
    esac
    # $_mc_key is split into words on purpose.
    openssl req -x509 $_mc_key -nodes -days 90 -subj "/O=$2/CN=$DOMAIN" \
        -addext "subjectAltName=DNS:$DOMAIN" -keyout "$1/$DOMAIN.key" -out "$1/$DOMAIN.crt" 2>/dev/null
}
# prepare ORG: the RSA cert the stub hands out next.
prepare() { make_cert "$WORK/stub/new" "$1" rsa; }

ports() {
    P443=$(docker port "$C" 443/tcp | head -1 | sed 's/.*://')
    P80=$(docker port "$C" 80/tcp | head -1 | sed 's/.*://')
}
# start [docker run options...]: they come last, so they can override the defaults here.
start() {
    docker rm -f "$C" >/dev/null 2>&1
    docker run -d --name "$C" -e CHECK_RENEW_INTERVAL=5 -e CHECK_RETRY_INTERVAL=5 -e CERTIFIER_TOKEN=SECRET_CERT_TEST \
        -v "$WORK/vol":/etc/ssl -v "$WORK/stub":/stub -v "$HERE/certifier-stub":/usr/local/bin/certifier:ro \
        -p 127.0.0.1::443 -p 127.0.0.1::80 "$@" "$IMAGE" >/dev/null
    ports
}

calls() { cat "$WORK/stub/calls"; }
call_has() { calls | grep -qF -- "$1"; }
applog() { docker logs "$C" 2>&1; }
log_has() { applog | grep -qF -- "$1"; }
tls() { timeout 10 openssl s_client -connect "127.0.0.1:$P443" -servername "$DOMAIN" "$@" </dev/null 2>&1; }
served() {
    tls | openssl x509 -noout -subject -text 2>/dev/null | grep -E '^subject=|Public-Key:' | tr '\n' ' ' | tr -s ' '
}
served_org() { served | sed -n 's/.*subject=O=\([^,]*\),.*/\1/p'; }
org_is() { [ "$(served_org)" = "$1" ]; }
health() {
    curl -sk -m 5 -o /dev/null -w '%{http_code}' --resolve "$DOMAIN:$P443:127.0.0.1" "https://$DOMAIN:$P443/health"
}
healthy() { [ "$(health)" = 200 ]; }
# hsts URL: every Strict-Transport-Security value in the response, joined with '|'.
hsts() {
    curl -sk -m 5 -o /dev/null -D - --resolve "$DOMAIN:$P443:127.0.0.1" -H "Host: $DOMAIN" "$1" \
        | tr -d '\r' | sed -n 's/^[Ss]trict-[Tt]ransport-[Ss]ecurity: //p' | paste -sd'|' -
}
nginx_pid() { docker exec "$C" cat /run/nginx.pid 2>/dev/null; }

echo "== The image's certifier"
has "it accepts an RSA 3072 key" "rsa-3072" "$(docker run --rm --entrypoint /usr/local/bin/certifier "$IMAGE" renew -h 2>&1)"
make_cert "$WORK/real" real rsa
has "the real binary no-ops on a fresh RSA cert, without contacting anything" "not due for renewal" \
    "$(docker run --rm --network none --entrypoint /usr/local/bin/certifier -v "$WORK/real":/real "$IMAGE" \
        renew --domain "$DOMAIN" --key-type rsa-3072 --cert "/real/$DOMAIN.crt" --out /tmp 2>&1)"

echo "== A P-256 cert on the volume: re-issued as RSA just after boot"
make_cert "$WORK/vol" old ec
prepare rekeyed
mode valid
# A slow issuance must not hold TLS down: nginx comes up on the cert it has.
echo 12 > "$WORK/stub/delay"
start
wait_for 8 healthy && ok "TLS is up before the certifier answers" || bad "TLS is up before the certifier answers" 200 "$(health)"
check "on the cert already on the volume" old "$(served_org)"
wait_for 60 org_is rekeyed && ok "nginx then serves the re-issued cert" || bad "nginx then serves the re-issued cert" rekeyed "$(served_org); $(applog | tail -5)"
rm -f "$WORK/stub/delay"
mode notdue
check "the boot call re-issues with an RSA key" "certifier issue --domain $DOMAIN --key-type rsa-3072 (valid)" "$(calls | head -1)"
has "the served key is RSA 3072" "Public-Key: (3072 bit)" "$(served)"
has "the log says why" "is not RSA" "$(applog)"
wait_for 30 healthy && ok "the service answers through nginx" || bad "the service answers through nginx" 200 "$(health)"
has "ML-KEM hybrid key exchange is negotiated" "Negotiated TLS1.3 group: X25519MLKEM768" "$(tls -groups X25519MLKEM768 -tls1_3)"
has "TLS 1.2 still works with the RSA cert" "ECDHE-RSA-" "$(tls -tls1_2 | grep -E '^ *Cipher *:')"
check "port 80 redirects to https" 301 "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: $DOMAIN" "http://127.0.0.1:$P80/")"
check "one HSTS header on a 200" "max-age=31536000" "$(hsts "https://$DOMAIN:$P443/health")"
check "one HSTS header on a 404" "max-age=31536000" "$(hsts "https://$DOMAIN:$P443/")"
check "port 80 sends no HSTS" "" "$(hsts "http://127.0.0.1:$P80/")"
check "the trust store is refreshed from the image" same \
    "$(docker exec "$C" sh -c 'cmp -s /opt/ssl-defaults/cert.pem /etc/ssl/cert.pem && cmp -s /opt/ssl-defaults/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt && echo same')"
check "the key is private" 600 "$(stat -c %a "$WORK/vol/$DOMAIN.key")"
check "no working files are left on the volume" "" \
    "$(ls -A "$WORK/vol" | grep -v -x -E "certs|cert.pem|$DOMAIN.crt|$DOMAIN.key|$DOMAIN.issuer.crt")"

echo "== The renewal loop"
: > "$WORK/stub/calls"
wait_for 30 call_has "certifier renew --domain $DOMAIN --key-type rsa-3072 (notdue)" && ok "the loop checks for renewal with an RSA key" || bad "the loop checks for renewal with an RSA key" "a renew call" "$(calls)"
check "not due changes nothing" rekeyed "$(served_org)"
_pid=$(nginx_pid)
prepare renewed
mode valid
wait_for 30 org_is renewed && ok "a renewal is served" || bad "a renewal is served" renewed "$(served_org); $(applog | tail -5)"
mode notdue
check "without restarting nginx" "$_pid" "$(nginx_pid)"
check "the renewed key is private" 600 "$(stat -c %a "$WORK/vol/$DOMAIN.key")"

echo "== A cert nginx rejects: rolled back, still serving"
mode garbage
wait_for 30 log_has "nginx rejected the new files" && ok "the rejection is logged" || bad "the rejection is logged" "nginx rejected" "$(applog | tail -5)"
mode notdue
sleep 2
check "the good cert is still served" renewed "$(served_org)"
has "the good cert is back on the volume" "O=renewed" "$(openssl x509 -in "$WORK/vol/$DOMAIN.crt" -noout -subject 2>&1)"
check "the service still answers" 200 "$(health)"

echo "== The certifier fails: nothing changes"
mode fail
wait_for 30 log_has "certifier call failed" && ok "the failure is logged" || bad "the failure is logged" "certifier call failed" "$(applog | tail -5)"
mode notdue
check "the cert is unchanged" renewed "$(served_org)"
check "the service still answers" 200 "$(health)"

echo "== Restart with an RSA cert: checked for renewal, not re-issued"
: > "$WORK/stub/calls"
docker restart "$C" >/dev/null
ports
wait_for 60 healthy && ok "serves after a restart" || bad "serves after a restart" 200 "$(health)"
check "the boot call is a renewal" "certifier renew --domain $DOMAIN --key-type rsa-3072 (notdue)" "$(calls | head -1)"
hasnt "no re-issue" "certifier issue" "$(calls)"

echo "== Empty volume and the certifier down: the service runs, then the loop brings TLS up"
docker rm -f "$C" >/dev/null 2>&1
wipe_volume
mode fail
: > "$WORK/stub/calls"
start
wait_for 30 log_has "certifier call failed" && ok "the boot failure is logged" || bad "the boot failure is logged" "certifier call failed" "$(applog | tail -5)"
_svc() { docker exec "$C" wget -q -O /dev/null http://127.0.0.1:8080/health; }
wait_for 30 _svc && ok "the Go service runs without TLS" || bad "the Go service runs without TLS" "200 on 8080" "$(applog | tail -5)"
check "no TLS yet" 000 "$(health)"
prepare fresh
mode valid
wait_for 40 org_is fresh && ok "the loop issues a cert and starts nginx" || bad "the loop issues a cert and starts nginx" fresh "$(served_org); $(applog | tail -5)"
mode notdue
has "with an RSA key" "certifier issue --domain $DOMAIN --key-type rsa-3072 (valid)" "$(calls)"
wait_for 30 healthy && ok "the service answers through nginx" || bad "the service answers through nginx" 200 "$(health)"

has "without a token it says DNS won't follow" "No FDC_TOKEN" "$(applog)"

echo "== A move to a new node: DNS follows, and the certificate comes soon after"
docker rm -f "$C" >/dev/null 2>&1
wipe_volume
registered() { cat "$WORK/stub/registered" 2>/dev/null; }
registered_n() { registered | wc -l | tr -d ' '; }
registered_more_than() { [ "$(registered_n)" -gt "$1" ]; }
docker network create "$C" >/dev/null
docker run -d --name "$C-fdc" --network "$C" -v "$WORK/stub":/stub -v "$HERE/controller-stub":/controller-stub:ro \
    --entrypoint nc "$IMAGE" -lk -p 8445 -e /controller-stub >/dev/null
mode fail
: > "$WORK/stub/calls"
# The renewal interval is an hour here, so only the short retry can bring TLS up.
start --network "$C" -e CHECK_RENEW_INTERVAL=3600 -e CHECK_RETRY_INTERVAL=2 -e CHECK_HEARTBEAT_INTERVAL=1 \
    -e FLUX_NODE_HOST_IP=203.0.113.7 -e FDC_TOKEN=SECRET_FDC_TEST -e "FDC_BASE=http://$C-fdc:8445"
wait_for 20 registered_more_than 2 && ok "it keeps reporting its IP before TLS is up" || bad "it keeps reporting its IP before TLS is up" "3 or more reports" "$(registered); $(applog | tail -5)"
check "the report is what the controller expects" \
    "POST /register HTTP/1.1 | Bearer SECRET_FDC_TEST | {\"name\":\"$DOMAIN\",\"ip\":\"203.0.113.7\"}" "$(registered | head -1)"
check "a steady report is logged once" 1 "$(applog | grep -cF '[dns] Reported 203.0.113.7')"
wait_for 20 log_has "trying again in 4 s" && ok "the certificate retries back off" || bad "the certificate retries back off" "trying again in 4 s" "$(applog | tail -5)"
prepare moved
mode valid
wait_for 30 org_is moved && ok "a retry gets the certificate and starts nginx" || bad "a retry gets the certificate and starts nginx" moved "$(served_org); $(applog | tail -5)"
_calls=$(calls | wc -l)
sleep 5
check "with a certificate the short retry stops" "$_calls" "$(calls | wc -l)"
echo 401 > "$WORK/stub/fdc-code"
wait_for 15 log_has "failed (HTTP 401)" && ok "a refused report is logged" || bad "a refused report is logged" "HTTP 401" "$(applog | tail -5)"
_n=$(registered_n)
wait_for 15 registered_more_than "$_n" && ok "and it keeps trying" || bad "and it keeps trying" "more than $_n reports" "$(registered_n)"
check "the service still answers" 200 "$(health)"
docker rm -f "$C-fdc" >/dev/null 2>&1
wait_for 30 log_has "failed (HTTP 000)" && ok "an unreachable controller is logged" || bad "an unreachable controller is logged" "HTTP 000" "$(applog | tail -5)"
check "and changes nothing for the service" 200 "$(health)"
hasnt "no controller token in the log" "SECRET_FDC" "$(applog)"
hasnt "no certifier token in this log either" "SECRET_CERT" "$(applog)"
hasnt "no shell errors in this log" "entrypoint.sh: line" "$(applog)"

echo "== A bad node IP: said once, never reported"
rm -f "$WORK/stub/registered" "$WORK/stub/fdc-code"
start -e FLUX_NODE_HOST_IP=not-an-ip -e FDC_TOKEN=SECRET_FDC_TEST -e "FDC_BASE=http://127.0.0.1:9" -e CHECK_HEARTBEAT_INTERVAL=1
wait_for 20 log_has "is not an IPv4 address" && ok "it says DNS won't follow" || bad "it says DNS won't follow" "not an IPv4 address" "$(applog | tail -5)"
wait_for 30 healthy && ok "the service still comes up" || bad "the service still comes up" 200 "$(health)"
hasnt "nothing is reported" "[dns] Report" "$(applog)"

echo "== Logs"
hasnt "no certifier token in the log" "SECRET_CERT" "$(applog)"
hasnt "no shell errors in the log" "entrypoint.sh: line" "$(applog)"

printf '\n%s passed, %s failed\n' "$passed" "$fail"
if [ "$fail" -ne 0 ]; then
    printf '\n--- last container log ---\n'
    applog | tail -30
    exit 1
fi
