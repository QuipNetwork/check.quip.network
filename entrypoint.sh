#!/bin/sh

DOMAIN="${CHECK_DOMAIN:-check.quip.network}"
CERT_DIR="/etc/ssl"
CERT_FILE="${CERT_DIR}/${DOMAIN}.crt"
KEY_FILE="${CERT_DIR}/${DOMAIN}.key"
ISSUER_FILE="${CERT_DIR}/${DOMAIN}.issuer.crt"
# The key type picks the CA chain. ZeroSSL signs an EC key under ZeroSSL ECC DV
# SSL CA 2, whose own key is P-256, and Chrome stops trusting a chain with a
# P-256 CA key on 2027-03-15. An RSA key gets ZeroSSL RSA DV SSL CA 2 (RSA 3072)
# under Sectigo's R46 root.
CERT_KEY_TYPE=rsa-3072
# `certifier renew` only contacts the server within 30 days of expiry, so a
# check twice a day costs nothing.
RENEW_INTERVAL="${CHECK_RENEW_INTERVAL:-43200}"
# With no certificate at all, the service is down, so ask again much sooner: after
# 3 minutes, then twice as long each time, up to an hour. The first call after a
# move to a new node is always refused, because the name still points at the old
# one. 3 minutes is enough for the record to change and its 60 s TTL to run out.
RETRY_INTERVAL="${CHECK_RETRY_INTERVAL:-180}"
RETRY_MAX=3600
# Our DNS controller. It holds the DNSimple token and points DOMAIN at the address
# this container reports. FDC_TOKEN is good for this one name only.
FDC_BASE="${FDC_BASE:-https://dns-controller.quip.network:8445}"
HEARTBEAT_INTERVAL="${CHECK_HEARTBEAT_INTERVAL:-60}"

# --- Replace the system trust store with the image's on every boot ---
# /etc/ssl is the app's persistent volume, and it shadows the image's own
# /etc/ssl. Go verifies /probe's tls, rpc, telemetry and dashboard checks
# against the bundle in it. A missing bundle turns all four into "x509:
# certificate signed by unknown authority" while the raw-TCP checks keep
# passing. A stale one is worse: a bundle restored once and kept forever never
# loses a root, so it kept trusting the forged eMudhra chain (QUI-1923) through
# every rebuild. The trust store is not user data, so overwrite it. The issued
# cert and key sit beside it and are never touched. If the copy fails, stop
# rather than serve TLS verdicts from a store we could not refresh.
mkdir -p "${CERT_DIR}/certs"
for f in certs/ca-certificates.crt cert.pem; do
    src="/opt/ssl-defaults/${f}"
    dst="${CERT_DIR}/${f}"
    cmp -s "${src}" "${dst}" && continue
    if [ -e "${dst}" ]; then
        echo "[entrypoint] ${dst} differs from the image's trust store, replacing it."
    else
        echo "[entrypoint] ${dst} missing, restoring it from the image."
    fi
    if ! { cp "${src}" "${dst}.tmp" && mv "${dst}.tmp" "${dst}" && cmp -s "${src}" "${dst}"; }; then
        echo "[entrypoint] FATAL: could not refresh ${dst} from the image."
        exit 1
    fi
done

# --- TLS certificate via dnsimple-certifier ---

# cert_needs_rekey: rc 0 when the cert's key is not RSA (one from before
# CERT_KEY_TYPE), 1 when it is RSA, 2 when the file can't be read. Unreadable is
# never a reason to call `issue`: that cert goes the renewal path it always did.
cert_needs_rekey() {
    [ -s "${CERT_FILE}" ] || return 2
    _text=$(openssl x509 -in "${CERT_FILE}" -noout -text 2>/dev/null) || return 2
    case "${_text}" in
        *"Public Key Algorithm: rsaEncryption"*) return 1 ;;
    esac
    return 0
}

# render_nginx_conf: nginx -t below needs the real config, so render it first.
render_nginx_conf() {
    export CHECK_DOMAIN="${DOMAIN}"
    envsubst '${CHECK_DOMAIN}' < /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf
}

nginx_running() {
    [ -s /run/nginx.pid ] && kill -0 "$(cat /run/nginx.pid)" 2>/dev/null
}

# cert_cycle: one issue or renewal. The certifier writes into a fresh directory,
# and the cert and key are installed together only when both arrived, so a
# failed or partial call never leaves nginx a mismatched pair. A pair nginx
# rejects is swapped back for the previous one.
# rc 0: new files installed. 1: nothing new (not due). 2: failed, files unchanged.
cert_cycle() {
    _out="${CERT_DIR}/.certifier-out"
    _prev="${CERT_DIR}/.certifier-prev"
    rm -rf "${_out}" "${_prev}"
    mkdir -p "${_out}" || return 2

    if [ ! -s "${CERT_FILE}" ]; then
        echo "[cert] Requesting a certificate for ${DOMAIN}..."
        certifier issue --domain "${DOMAIN}" --key-type "${CERT_KEY_TYPE}" --out "${_out}/"
    elif cert_needs_rekey; then
        # A cert that isn't RSA is replaced now, renewal due or not: `renew`
        # alone would keep the old chain until 30 days before it expires.
        echo "[cert] The certificate's key is not RSA; asking the certifier for an RSA one."
        certifier issue --domain "${DOMAIN}" --key-type "${CERT_KEY_TYPE}" --out "${_out}/"
    else
        certifier renew --domain "${DOMAIN}" --key-type "${CERT_KEY_TYPE}" \
            --cert "${CERT_FILE}" --out "${_out}/"
    fi || {
        echo "[cert] The certifier call failed; keeping the current files."
        rm -rf "${_out}"
        return 2
    }

    # `renew` exits 0 and writes nothing when the cert isn't due.
    if [ ! -s "${_out}/${DOMAIN}.crt" ] || [ ! -s "${_out}/${DOMAIN}.key" ]; then
        rm -rf "${_out}"
        return 1
    fi

    mkdir -p "${_prev}"
    [ -s "${CERT_FILE}" ] && cp -p "${CERT_FILE}" "${KEY_FILE}" "${_prev}/" 2>/dev/null
    chmod 600 "${_out}/${DOMAIN}.key"
    chmod 644 "${_out}/${DOMAIN}.crt"
    # Same filesystem, so each mv is atomic. The .crt is the leaf plus chain.
    mv "${_out}/${DOMAIN}.key" "${KEY_FILE}" && mv "${_out}/${DOMAIN}.crt" "${CERT_FILE}" || {
        echo "[cert] Could not install the new files; restoring the previous ones."
        [ -s "${_prev}/${DOMAIN}.crt" ] && cp -p "${_prev}/${DOMAIN}.crt" "${_prev}/${DOMAIN}.key" "${CERT_DIR}/"
        rm -rf "${_out}" "${_prev}"
        return 2
    }
    [ -s "${_out}/${DOMAIN}.issuer.crt" ] && mv "${_out}/${DOMAIN}.issuer.crt" "${ISSUER_FILE}"

    if ! nginx -t >/dev/null 2>&1; then
        if [ -s "${_prev}/${DOMAIN}.crt" ]; then
            echo "[cert] nginx rejected the new files; restoring the previous ones."
            cp -p "${_prev}/${DOMAIN}.crt" "${_prev}/${DOMAIN}.key" "${CERT_DIR}/"
            rm -rf "${_out}" "${_prev}"
            return 2
        fi
        echo "[cert] nginx rejected the new files, and there are no previous ones."
    fi
    rm -rf "${_out}" "${_prev}"
    echo "[cert] New certificate installed."
    return 0
}

# start_or_reload_nginx: load the current cert, starting nginx if it isn't up.
start_or_reload_nginx() {
    if nginx_running; then
        nginx -s reload && echo "[entrypoint] Nginx reloaded."
    else
        echo "[entrypoint] Starting Nginx..."
        nginx && echo "[entrypoint] Nginx started."
    fi
}

# --- DNS: keep the name on the node this container runs on (QUI-2866) ---

# report_ip IP: tell the controller where we are, and print the HTTP status (000 if
# there was no answer). The token goes in through stdin, so it never shows up in a
# process list or a log.
report_ip() {
    printf 'header = "Authorization: Bearer %s"\n' "${FDC_TOKEN}" |
        curl -sS -m 10 -K - -o /dev/null -w '%{http_code}' -X POST \
            -H 'Content-Type: application/json' \
            -d "{\"name\":\"${DOMAIN}\",\"ip\":\"$1\"}" "${FDC_BASE}/register" 2>/dev/null
}

# heartbeat_loop: report every HEARTBEAT_INTERVAL, whether or not TLS is up, because
# a new node gets its certificate only after the name points at it. A failed report
# changes nothing: DNS keeps its last value. Only a change of result is logged.
heartbeat_loop() {
    # FluxOS sets this in every container. Other services learn their address from
    # our own /ip, which is no use here: it can't answer until this has worked.
    if ! printf '%s\n' "${FLUX_NODE_HOST_IP:-}" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
        echo "[dns] FLUX_NODE_HOST_IP is not an IPv4 address; DNS won't follow this container."
        return
    fi
    _hb_last=
    while :; do
        _hb_code=$(report_ip "${FLUX_NODE_HOST_IP}")
        if [ "${_hb_code}" != "${_hb_last}" ]; then
            if [ "${_hb_code}" = 200 ]; then
                echo "[dns] Reported ${FLUX_NODE_HOST_IP} for ${DOMAIN}."
            else
                echo "[dns] Reporting ${FLUX_NODE_HOST_IP} failed (HTTP ${_hb_code:-000}); DNS keeps its last value, and this tries again."
            fi
            _hb_last=${_hb_code}
        fi
        sleep "${HEARTBEAT_INTERVAL}"
    done
}

if [ -n "${FDC_TOKEN:-}" ]; then
    heartbeat_loop &
else
    echo "[dns] No FDC_TOKEN; DNS won't follow this container if it moves."
fi

# The container's /run survives a restart, so a pid file from the last run can
# name an unrelated process now. Nothing has started nginx yet in this one.
rm -f /run/nginx.pid
render_nginx_conf

# --- Start nginx on the cert already on the volume ---
# The certifier is called after this, so a slow or unreachable one never holds
# TLS down. The client waits up to 5 minutes, and an issue takes a while.
if [ -s "${CERT_FILE}" ]; then
    start_or_reload_nginx
else
    echo "[entrypoint] No cert yet; Nginx starts once the certifier answers."
fi

# --- Certificate loop: now, then every RENEW_INTERVAL, or sooner without a cert ---
# The cert used to be checked only at container start, so a container that ran
# for 90 days served an expired one. Each pass issues, re-issues or renews as
# needed, reloads nginx after a new cert, and starts nginx if it isn't up.
(
    _retry=${RETRY_INTERVAL}
    while :; do
        if cert_cycle || { [ -s "${CERT_FILE}" ] && ! nginx_running; }; then
            start_or_reload_nginx
        fi
        if [ -s "${CERT_FILE}" ]; then
            _retry=${RETRY_INTERVAL}
            sleep "${RENEW_INTERVAL}"
        else
            echo "[cert] Still no certificate; trying again in ${_retry} s."
            sleep "${_retry}"
            _retry=$((_retry * 2))
            [ "${_retry}" -le "${RETRY_MAX}" ] || _retry=${RETRY_MAX}
        fi
    done
) &

# --- Start the Go service ---
echo "[entrypoint] Starting check.quip.network service..."
exec /usr/local/bin/check-quip
