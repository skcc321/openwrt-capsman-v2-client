#!/usr/bin/env bash
# Host (loopback-only) regression test: capagent must fail closed when the manager certificate does not verify
# against the pinned CA. Uses a throwaway PKI (openssl), a TLS stand-in manager (tls_rogue_manager.py, python3 +
# cryptography) and 127.0.0.1; no radio, no /etc/cap. One CASE line per scenario, exit 0 only if all match EXPECT.
#   CAPAGENT=/path/to/host-runnable/capagent native/tests/host-tls-failclosed.sh [WORKDIR]
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN=${CAPAGENT:?CAPAGENT=/path/to/capagent}
W=${1:-$(mktemp -d "${TMPDIR:-/tmp}/tlsaudit.XXXXXX")}; mkdir -p "$W"
PORT=${PORT:-15246}
EXTRA=${EXTRA:-}
cd "$W" || exit 2
pki() { # pki NAME CN  -> self-signed CA NAME.{pem,key}
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$1.key" -out "$1.pem" -days 3650 -subj "/CN=$2" 2>/dev/null
}
leaf() { # leaf CA NAME CN [openssl x509 args]
    local ca=$1 n=$2 cn=$3; shift 3
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$n.key" -out "$n.csr" -subj "/CN=$cn" 2>/dev/null
    openssl x509 -req -in "$n.csr" -CA "$ca.pem" -CAkey "$ca.key" -CAcreateserial -out "$n.pem" "$@" 2>/dev/null
}
[ -s goodca.pem ] || {
    pki goodca GoodManagerCA; pki evilca EvilCA
    leaf goodca mgr-good Good-Manager -days 365
    leaf goodca mgr-anycn any-host.example -days 365
    leaf goodca mgr-expired expired.example -not_before 20200101000000Z -not_after 20200201000000Z
    leaf goodca cap-client cap1-deadbeef -days 365         # an enrolled CAP certificate from the same CA
    leaf goodca cap-expired cap1-expired -not_before 20200101000000Z -not_after 20200201000000Z
    # RouterOS-style PKI: CA "WiFi-CAPsMAN-CA-<id>", manager "WiFi-CAPsMAN-<id>", CAP certificates "<identity>-<rand>".
    pki roca WiFi-CAPsMAN-CA-0123456789AB
    leaf roca ro-mgr WiFi-CAPsMAN-0123456789AB -days 365
    leaf roca ro-cap vcap1-5a83acaa -days 365
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout selfsigned.key -out selfsigned.pem -days 365 -subj "/CN=Good-Manager" 2>/dev/null
}
CASES=0; BAD=0
# run_case NAME EXPECT SERVERARGS... -- AGENTARGS...   (ca.pem = $CA unless CA=none)
run_case() {
    local name=$1 expect=$2; shift 2
    local srv=() ag=()
    while [ "$1" != -- ]; do srv+=("$1"); shift; done; shift; ag=("$@")
    rm -rf "d-$name"; mkdir -p "d-$name"; chmod 700 "d-$name"
    [ -n "${NOCLIENT:-}" ] || { cp "${CLIENT:-cap-client}.pem" "d-$name/client.pem"; cp "${CLIENT:-cap-client}.key" "d-$name/client.key"; }
    case ${CA:-good} in good) cp "${CA_FILE:-goodca.pem}" "d-$name/ca.pem";; none) ;; corrupt) sed '3s/./X/;4s/./Y/;5s/./Z/' goodca.pem > "d-$name/ca.pem";;
        empty) : > "d-$name/ca.pem";; esac
    local before; before=$(sha256sum "d-$name/ca.pem" 2>/dev/null | cut -c1-16)
    python3 -W ignore -I "$HERE/tls_rogue_manager.py" --bind 127.0.0.1 --port "$PORT" --seconds 9 "${srv[@]}" > "d-$name/rogue.log" 2>&1 &
    local rp=$!; for _ in $(seq 50); do grep -q listening "d-$name/rogue.log" 2>/dev/null && break; sleep 0.1; done
    timeout -s TERM 7 "$BIN" --manager 127.0.0.1 --port "$PORT" --macs 02:00:00:00:00:01 --identity audit \
        --cert "d-$name/client.pem" --key "d-$name/client.key" --ca-cert "d-$name/ca.pem" \
        --vap-state "d-$name/vaps" --state-file "d-$name/state" $EXTRA "${ag[@]}" > "d-$name/agent.log" 2>&1
    wait "$rp" 2>/dev/null
    local after; after=$(sha256sum "d-$name/ca.pem" 2>/dev/null | cut -c1-16)
    local joined=no fell=no replaced=no banner
    grep -q 'joined TLS' "d-$name/agent.log" && joined=yes
    grep -q 'manager CA changed, re-enrolling' "d-$name/agent.log" && fell=yes
    [ "$before" != "$after" ] && replaced=yes
    banner=$(grep -o 'verify=[a-z]*' "d-$name/agent.log" | head -1)
    local got="joined=$joined fallback_enrol=$fell ca_replaced=$replaced"
    local st=OK
    [ "$got" = "$expect" ] || st=MISMATCH
    # The refusal must come from the agent (not from a stand-in that failed to start) and the banner must be honest.
    [ -z "${WANTLOG:-}" ] || grep -q -- "$WANTLOG" "d-$name/agent.log" || st=MISMATCH
    [ -z "${WANTBANNER:-}" ] || [ "$banner" = "$WANTBANNER" ] || st=MISMATCH
    [ "$st" = OK ] || BAD=$((BAD+1))
    CASES=$((CASES+1))
    printf 'CASE %-26s %s banner=%s  [%s] (want %s)\n' "$name" "$got" "${banner:--}" "$st" "$expect"
}
# EXPECT = fail-closed behaviour (RED on a build that falls back to an unverified enrolment).
T12=(--min tls1.2 --max tls1.2)
ROGUE=(--cert selfsigned.pem --key selfsigned.key "${T12[@]}" --enrol-ca evilca.pem --enrol-key evilca.key)
REF='refusing to join or re-enrol'
run_case valid-ca-valid-mgr  "joined=yes fallback_enrol=no ca_replaced=no" --cert mgr-good.pem --key mgr-good.key "${T12[@]}" -- --no-enroll
WANTLOG=$REF run_case rogue-selfsigned  "joined=no fallback_enrol=no ca_replaced=no"  --cert selfsigned.pem --key selfsigned.key "${T12[@]}" --
WANTLOG=$REF run_case rogue-enrols-own-ca "joined=no fallback_enrol=no ca_replaced=no" "${ROGUE[@]}" --
WANTLOG=$REF run_case expired-mgr-cert  "joined=no fallback_enrol=no ca_replaced=no"  --cert mgr-expired.pem --key mgr-expired.key "${T12[@]}" --
WANTLOG=$REF run_case cn-pin-mismatch   "joined=no fallback_enrol=no ca_replaced=no"  --cert mgr-anycn.pem --key mgr-anycn.key "${T12[@]}" -- --caps-man-certificate-common-names Good-Manager
run_case cn-pin-match        "joined=yes fallback_enrol=no ca_replaced=no" --cert mgr-good.pem --key mgr-good.key "${T12[@]}" -- --caps-man-certificate-common-names Good-Manager
# The enrolment join must verify against a pinned CA too (expired client certificate, first boot with a provisioned ca.pem).
CLIENT=cap-expired WANTLOG=$REF run_case expired-client-rogue "joined=no fallback_enrol=no ca_replaced=no" "${ROGUE[@]}" --
NOCLIENT=1 WANTLOG=$REF run_case firstboot-pinned-rogue "joined=no fallback_enrol=no ca_replaced=no" "${ROGUE[@]}" --
# Zero-touch first boot (no client certificate, no ca.pem) still enrols; ca.pem is created from the manager's reply.
NOCLIENT=1 CA=none run_case firstboot-no-ca-enrols "joined=yes fallback_enrol=no ca_replaced=yes" --cert mgr-good.pem --key mgr-good.key "${T12[@]}" --enrol-ca goodca.pem --enrol-key goodca.key --
# Expired client certificate re-enrols against the legitimate manager; an unusable pinned CA never falls back to unverified.
CLIENT=cap-expired run_case expired-client-good-mgr "joined=yes fallback_enrol=no ca_replaced=no" --cert mgr-good.pem --key mgr-good.key "${T12[@]}" --enrol-ca goodca.pem --enrol-key goodca.key --
CLIENT=cap-expired CA=none WANTLOG='no CA pinned' run_case expired-client-no-ca-rogue "joined=no fallback_enrol=no ca_replaced=no" "${ROGUE[@]}" --
NOCLIENT=1 CA=corrupt run_case firstboot-corrupt-ca "joined=no fallback_enrol=no ca_replaced=no" "${ROGUE[@]}" --
NOCLIENT=1 CA=empty run_case firstboot-empty-ca "joined=no fallback_enrol=no ca_replaced=no" "${ROGUE[@]}" --
# Explicit opt-in keeps the documented CA-rotation path working.
run_case rotation-opt-in     "joined=yes fallback_enrol=yes ca_replaced=yes" "${ROGUE[@]}" -- --allow-ca-rotation
# Manager identity (audit F3): with no CN pin configured, the pin is derived from the pinned CA's subject
# (CA "X-CA-Y" -> manager "X-Y"), so a CAP certificate from the same CA is not accepted as the manager.
export CA_FILE=roca.pem
IDENT=(--no-enroll)
WANTLOG=$REF run_case ident-cap-cert-as-manager "joined=no fallback_enrol=no ca_replaced=no" --cert ro-cap.pem --key ro-cap.key "${T12[@]}" -- "${IDENT[@]}"
# Default path (enrolment allowed): the wrong CN must neither join nor trigger a fallback enrolment or replace ca.pem.
WANTLOG='manager certificate does not verify' run_case ident-cap-cert-enrol-allowed "joined=no fallback_enrol=no ca_replaced=no" --cert ro-cap.pem --key ro-cap.key "${T12[@]}" --enrol-ca evilca.pem --enrol-key evilca.key --
WANTLOG='manager CN pinned to WiFi-CAPsMAN-0123456789AB' run_case ident-real-manager-joins "joined=yes fallback_enrol=no ca_replaced=no" --cert ro-mgr.pem --key ro-mgr.key "${T12[@]}" -- "${IDENT[@]}"
# An explicit pin still wins over the derived one.
run_case ident-explicit-pin-wins "joined=yes fallback_enrol=no ca_replaced=no" --cert ro-cap.pem --key ro-cap.key "${T12[@]}" -- "${IDENT[@]}" --caps-man-certificate-common-names vcap1-5a83acaa
# A CA whose name does not follow the RouterOS scheme has nothing to derive from: chain-only, announced in the log.
CA_FILE=goodca.pem WANTLOG='manager identity not pinned' run_case ident-unpinned-ca-warns "joined=yes fallback_enrol=no ca_replaced=no" --cert mgr-anycn.pem --key mgr-anycn.key "${T12[@]}" -- "${IDENT[@]}"
echo "SUMMARY cases=$CASES mismatches=$BAD workdir=$W"
[ "$BAD" -eq 0 ]
