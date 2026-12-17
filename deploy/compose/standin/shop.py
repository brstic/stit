"""STAND-IN for the shop-web application of the evaluation stack. NOT part
of STIT.

It answers every request with a small JSON document that says what arrived,
so that one can see which requests the gateway lets through and what it
strips or adds on the way. A real backend is the organisation's application,
reached over mutual TLS.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Headers worth showing; everything else stays out of the answer.
SHOWN = ("host", "x-forwarded-for", "x-forwarded-proto", "stit-request-id", "stit-subject", "content-type")


class Shop(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, with_body=True):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        doc = {
            "standIn": "shop-web",
            "note": "evaluation stand-in, not an application",
            "method": self.command,
            "path": self.path,
            "bodyBytes": length,
            "headers": {k.lower(): v for k, v in self.headers.items() if k.lower() in SHOWN},
        }
        body = json.dumps(doc, indent=1).encode() + b"\n"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if with_body:
            self.wfile.write(body)

    def do_GET(self):
        self.answer()

    def do_POST(self):
        self.answer()

    def do_HEAD(self):
        self.answer(with_body=False)

    def log_message(self, fmt, *args):
        print("shop: " + fmt % args, flush=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print("shop: stand-in backend listening on", port, flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Shop).serve_forever()
