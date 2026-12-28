"""OpenSSL `ts -reply` behind a tiny HTTP wrapper (test TSA only).

Paths: /good, /badnonce (nonce changed before signing), /expired and
/wrongeku (the TSTInfo re-signed with that certificate via `openssl cms`,
since `openssl ts` itself refuses such signers).
"""

import http.server
import subprocess
import sys
import tempfile

D = sys.argv[1]
PORT = int(sys.argv[2])


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def run(*args):
    subprocess.run(args, check=True, capture_output=True)


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        q = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        mode = self.path.strip("/")
        with tempfile.TemporaryDirectory() as t:
            if mode == "badnonce":
                # Our request puts the 16-byte nonce at offsets 58..73.
                q = q[:65] + bytes([q[65] ^ 1]) + q[66:]
            open(f"{t}/q", "wb").write(q)
            run("openssl", "ts", "-reply", "-config", f"{D}/tsa.cnf", "-queryfile", f"{t}/q", "-out", f"{t}/r")
            out = open(f"{t}/r", "rb").read()
            if mode in ("expired", "wrongeku"):
                run("openssl", "ts", "-reply", "-in", f"{t}/r", "-token_out", "-out", f"{t}/tok")
                run("openssl", "cms", "-verify", "-noverify", "-inform", "DER", "-in", f"{t}/tok", "-out", f"{t}/tst")
                run("openssl", "cms", "-sign", "-binary", "-nodetach", "-nosmimecap", "-md", "sha256",
                    "-econtent_type", "1.2.840.113549.1.9.16.1.4", "-in", f"{t}/tst",
                    "-signer", f"{D}/{mode}.crt", "-inkey", f"{D}/{mode}.key", "-outform", "DER", "-out", f"{t}/tok2")
                tok = open(f"{t}/tok2", "rb").read()
                status = bytes.fromhex("3003020100")
                out = b"\x30" + der_len(len(status) + len(tok)) + status + tok
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
