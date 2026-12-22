import json
import pathlib
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import stit_client
from stit_client import Broker, Control, Grant, Key, StitError

VECTORS = pathlib.Path(__file__).resolve().parents[3] / "testdata" / "vectors" / "grant.json"


class ProofMatchesTheGoImplementation(unittest.TestCase):
    def test_vector(self):
        v = json.loads(VECTORS.read_text())
        key = Key.from_seed(bytes.fromhex(v["clientSeedHex"]))
        self.assertEqual(key.thumbprint(), v["clientThumbprint"])
        claims = json.loads(stit_client.base64.urlsafe_b64decode(v["proof"].split(".")[1] + "=="))
        proof = key.prove(v["grant"], v["audience"], now=claims["iat"], jti=claims["jti"])
        # Byte for byte the proof the Go implementation made for the vector.
        self.assertEqual(proof, v["proof"])

    def test_proof_is_bound_to_one_grant(self):
        key = Key.generate()
        a = key.prove("grant-a", "orders-broker", now=1, jti="x")
        b = key.prove("grant-b", "orders-broker", now=1, jti="x")
        self.assertNotEqual(a.split(".")[1], b.split(".")[1])

    def test_seed_length(self):
        with self.assertRaises(ValueError):
            Key.from_seed(b"short")


class Recorder(BaseHTTPRequestHandler):
    seen = []
    reply = (200, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Recorder.seen.append((self.path, dict(self.headers), body))
        status, out = Recorder.reply
        raw = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class WireFormat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Recorder)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        Recorder.seen = []

    def plain(self, cls):
        c = cls.__new__(cls)
        c.url, c.ctx, c.timeout = self.url, None, 5
        return c

    def test_authorize_and_call(self):
        key = Key.generate()
        Recorder.reply = (201, {"grant": "g.r.ant", "audience": "orders-broker"})
        g = self.plain(Control).authorize("order.refund", "order", "o-1001", key, subject_token="tok", intent="refund-o-1001", amount=800000)
        path, _, body = Recorder.seen[-1]
        self.assertEqual(path, "/v1/operations/order.refund/authorize")
        self.assertEqual(body["resource"], {"type": "order", "id": "o-1001"})
        self.assertEqual(body["jwk"], key.jwk())
        self.assertEqual((body["subjectToken"], body["intent"], body["amount"]), ("tok", "refund-o-1001", 800000))
        self.assertEqual((g.grant, g.audience), ("g.r.ant", "orders-broker"))

        Recorder.reply = (200, {"operation": "order.refund", "result": {"status": "refunded"}})
        result = self.plain(Broker).call("order.refund", g, key, "order", "o-1001", amount=800000)
        path, headers, body = Recorder.seen[-1]
        self.assertEqual(result, {"status": "refunded"})
        self.assertEqual(path, "/v1/operations/order.refund")
        self.assertEqual(headers["Stit-Grant"], "g.r.ant")
        proof_claims = json.loads(stit_client.base64.urlsafe_b64decode(headers["Stit-Proof"].split(".")[1] + "=="))
        self.assertEqual(proof_claims["aud"], "orders-broker")
        self.assertEqual(proof_claims["ath"], stit_client.grant_hash("g.r.ant"))

    def test_refusal_carries_the_reason(self):
        Recorder.reply = (403, {"error": {"code": "business_condition_not_met", "status": 403}})
        with self.assertRaises(StitError) as e:
            self.plain(Broker).call("order.refund", Grant("g", "orders-broker", {}), Key.generate(), "order", "o-1")
        self.assertEqual((e.exception.status, e.exception.code), (403, "business_condition_not_met"))

    def test_a_waiting_operation_is_not_a_result(self):
        Recorder.reply = (202, {"operation": "order.refund", "result": None, "deferred": {"until": 1787500000}})
        with self.assertRaises(StitError) as e:
            self.plain(Broker).call("order.refund", Grant("g", "orders-broker", {}), Key.generate(), "order", "o-1")
        self.assertEqual((e.exception.status, e.exception.code, e.exception.message), (202, "deferred", "until 1787500000"))


if __name__ == "__main__":
    unittest.main()
