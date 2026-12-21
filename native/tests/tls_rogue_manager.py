#!/usr/bin/env python3
"""Stand-in CAPsMAN manager for native/tests/host-tls-failclosed.sh.

It terminates TLS with a configurable certificate, logs what the agent offers and sends (types and lengths only,
never key material or PSKs), and optionally acts as an *enrolling* rogue manager: it signs the agent's CSR with its
own CA and returns leaf + CA in a 0xc029 reply (TLV 0x77/0x78), exactly the reply a real manager sends.

  rogue_manager.py --cert leaf.pem --key leaf.key [--enrol-ca ca.pem --enrol-key ca.key]
                   [--min tls1.2] [--max tls1.2] [--bind 192.168.31.100] [--port 5246] [--seconds 40]
Output: one JSON object per line on stdout.
"""
import argparse, datetime, json, socket, ssl, struct, sys, time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

VERS = {"tls1.0": ssl.TLSVersion.TLSv1, "tls1.1": ssl.TLSVersion.TLSv1_1,
        "tls1.2": ssl.TLSVersion.TLSv1_2, "tls1.3": ssl.TLSVersion.TLSv1_3}


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def parse_client_hello(raw):
    """Offered cipher suites, legacy version and supported_versions from a peeked ClientHello."""
    try:
        if raw[0] != 22 or raw[5] != 1:
            return None
        p = 9
        legacy = raw[p:p + 2].hex(); p += 2 + 32
        p += 1 + raw[p]
        n = struct.unpack(">H", raw[p:p + 2])[0]; p += 2
        suites = [raw[p + i:p + i + 2].hex() for i in range(0, n, 2)]; p += n
        p += 1 + raw[p]
        ext_len = struct.unpack(">H", raw[p:p + 2])[0]; p += 2
        end = p + ext_len; sv = []
        while p + 4 <= end:
            t, l = struct.unpack(">HH", raw[p:p + 4]); p += 4
            if t == 0x2b:
                sv = [raw[p + 1 + i:p + 3 + i].hex() for i in range(0, raw[p], 2)]
            p += l
        return {"legacy_version": legacy, "suites": suites, "supported_versions": sv}
    except (IndexError, struct.error):
        return None


def tlvs(buf):
    i = 0
    while i + 4 <= len(buf):
        t, l = struct.unpack(">HH", buf[i:i + 4])
        yield t, buf[i + 4:i + 4 + l]
        i += 4 + l


def tlv(t, v):
    return struct.pack(">HH", t, len(v)) + v


def issue(csr_der, ca_pem, ca_key_pem):
    csr = x509.load_der_x509_csr(csr_der)
    ca = x509.load_pem_x509_certificate(open(ca_pem, "rb").read())
    key = serialization.load_pem_private_key(open(ca_key_pem, "rb").read(), None)
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca.subject)
            .public_key(csr.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER), ca.public_bytes(serialization.Encoding.DER), csr.subject.rfc4514_string()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True); ap.add_argument("--key", required=True)
    ap.add_argument("--enrol-ca"); ap.add_argument("--enrol-key")
    ap.add_argument("--min", default="tls1.0"); ap.add_argument("--max", default="tls1.3")
    ap.add_argument("--bind", default="192.168.31.100"); ap.add_argument("--port", type=int, default=5246)
    ap.add_argument("--seconds", type=int, default=40)
    a = ap.parse_args()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version, ctx.maximum_version = VERS[a.min], VERS[a.max]
    ctx.load_cert_chain(a.cert, a.key)
    ctx.verify_mode = ssl.CERT_NONE
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port)); srv.listen(4); srv.settimeout(1)
    emit(ev="listening", bind=a.bind, port=a.port, min=a.min, max=a.max, enrol=bool(a.enrol_ca))
    end = time.time() + a.seconds
    while time.time() < end:
        try:
            raw, peer = srv.accept()
        except socket.timeout:
            continue
        raw.settimeout(5)
        try:
            hello = parse_client_hello(raw.recv(2048, socket.MSG_PEEK))
            emit(ev="connect", peer=peer[0], client_hello=hello)
            tls = ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError, ConnectionError) as e:
            emit(ev="handshake_failed", peer=peer[0], err=type(e).__name__, reason=getattr(e, "reason", str(e)))
            raw.close(); continue
        emit(ev="handshake_ok", peer=peer[0], version=tls.version(), cipher=tls.cipher()[0])
        try:
            while time.time() < end:
                hdr = tls.recv(14)
                if len(hdr) < 14:
                    break
                typ, port, ident, ln = struct.unpack(">HHQH", hdr)
                body = b""
                while len(body) < ln:
                    body += tls.recv(ln - len(body))
                tags = {t: len(v) for t, v in tlvs(body)}
                emit(ev="msg", type=hex(typ), body_len=ln, tlv_lens={hex(k): v for k, v in tags.items()})
                csr = dict(tlvs(body)).get(0x76)
                if typ == 0x4029 and csr and a.enrol_ca:
                    leaf, ca, subj = issue(csr, a.enrol_ca, a.enrol_key)
                    resp = tlv(0x77, leaf) + tlv(0x78, ca)
                    tls.sendall(struct.pack(">HHQH", 0xC029, 0, ident, len(resp)) + resp)
                    emit(ev="enrolled_agent", subject=subj, leaf_len=len(leaf), ca_len=len(ca))
        except (ssl.SSLError, OSError, ConnectionError) as e:
            emit(ev="session_end", err=type(e).__name__)
        tls.close()
    emit(ev="done")


if __name__ == "__main__":
    sys.exit(main())
