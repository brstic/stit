"""STAND-IN for a private service of the evaluation stack. NOT part of STIT.

A TCP echo server: whatever arrives is sent back. It plays the role of the
database or SSH host a real installation protects, so that `stit connect`
has something to reach through relay and connector.
"""
import socketserver
import sys


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        peer = "%s:%d" % self.client_address[:2]
        print("echo: connection from", peer, flush=True)
        total = 0
        while True:
            data = self.request.recv(65536)
            if not data:
                break
            total += len(data)
            self.request.sendall(data)
        print("echo: %s closed after %d bytes" % (peer, total), flush=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 7007
    with Server(("0.0.0.0", port), Echo) as srv:
        print("echo: stand-in private service listening on", port, flush=True)
        srv.serve_forever()
