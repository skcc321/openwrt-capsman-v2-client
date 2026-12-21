#!/usr/bin/env python3
"""Lab-only TLS listener that records the cipher suites a client offers in its ClientHello, then closes.

  tls_hello_probe.py [--bind 127.0.0.1] [--port 15246] [--seconds 8]
Prints "listening" once ready, then one JSON line {"suites": ["c02c", ...]} per connection (hex IDs, offer order).
"""
import argparse, json, socket, struct, time


def parse_client_hello(raw):
    """Offered cipher suite IDs (hex strings) from a TLS record carrying a ClientHello, else None."""
    try:
        if raw[0] != 22 or raw[5] != 1:
            return None
        p = 9 + 2 + 32                      # record(5) + handshake header(4) + version + random
        p += 1 + raw[p]                     # session id
        n = struct.unpack(">H", raw[p:p + 2])[0]
        p += 2
        return [raw[p + i:p + i + 2].hex() for i in range(0, n, 2)]
    except (IndexError, struct.error):
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=15246)
    ap.add_argument("--seconds", type=float, default=8)
    a = ap.parse_args()
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((a.bind, a.port))
    s.listen(4)
    print("listening", flush=True)
    end = time.time() + a.seconds
    while time.time() < end:
        s.settimeout(max(0.1, end - time.time()))
        try:
            c, _ = s.accept()
        except socket.timeout:
            break
        with c:
            c.settimeout(3)
            buf = b""
            try:
                while len(buf) < 5 or len(buf) < 5 + struct.unpack(">H", buf[3:5])[0]:
                    d = c.recv(4096)
                    if not d:
                        break
                    buf += d
            except (socket.timeout, OSError):
                pass
            print(json.dumps({"suites": parse_client_hello(buf)}), flush=True)


if __name__ == "__main__":
    main()
