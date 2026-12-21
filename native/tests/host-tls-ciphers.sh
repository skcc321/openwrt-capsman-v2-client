#!/usr/bin/env bash
# Host (loopback-only) regression test: capagent's TLS ClientHello must offer only ECDHE + AEAD (GCM / ChaCha20-Poly1305)
# suites, with ECDHE-ECDSA-AES256-GCM-SHA384 (what RouterOS 7.25.1 selects) among them. Needs a host-runnable capagent.
#   CAPAGENT=/path/to/host-runnable/capagent native/tests/host-tls-ciphers.sh
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN=${CAPAGENT:?CAPAGENT=/path/to/capagent}
PORT=${PORT:-15246}
W=$(mktemp -d "${TMPDIR:-/tmp}/tlscipher.XXXXXX"); trap 'rm -rf "$W"' EXIT
python3 -I "$HERE/tls_hello_probe.py" --port "$PORT" --seconds 8 > "$W/probe.log" &
pp=$!; for _ in $(seq 50); do grep -q listening "$W/probe.log" && break; sleep 0.1; done
timeout -s TERM 4 "$BIN" --manager 127.0.0.1 --port "$PORT" --macs 02:00:00:00:00:01 --identity cipher-test \
    --cert "$W/none.pem" --key "$W/none.key" --vap-state "$W/vaps" --state-file "$W/state" > "$W/agent.log" 2>&1
kill "$pp" 2>/dev/null; wait "$pp" 2>/dev/null
python3 -I -c '
import json, sys
# ECDHE-{ECDSA,RSA} with AES-GCM / ChaCha20-Poly1305 (IANA IDs), plus the renegotiation-info SCSV (not a real suite).
OK = {"c02c", "c030", "c02b", "c02f", "cca9", "cca8", "00ff"}
hellos = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
if not hellos or not hellos[0]["suites"]:
    print("FAIL no ClientHello captured"); sys.exit(1)
s = hellos[0]["suites"]
bad = [x for x in s if x not in OK]
print("offered %d suites: %s" % (len(s), " ".join(s)))
if bad: print("FAIL %d suites outside ECDHE+AEAD: %s" % (len(bad), " ".join(bad)))
if "c02c" not in s: print("FAIL ECDHE-ECDSA-AES256-GCM-SHA384 (c02c) not offered")
if bad or "c02c" not in s: sys.exit(1)
print("PASS only ECDHE+AEAD suites offered")
' "$W/probe.log"
