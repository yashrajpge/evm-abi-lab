"""Tests for the JSON-RPC client, against a local stub server (no network)."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from abi_lab.rpc import Rpc, RpcError, TransportError


class StubHandler(BaseHTTPRequestHandler):
    """Answers JSON-RPC: echoes eth_blockNumber, errors on eth_fail, rejects batches on eth_nobatch."""

    def log_message(self, *args):  # silence the test log
        return

    def _send(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802 - http.server naming
        length = int(self.headers.get("Content-Length") or 0)
        request = json.loads(self.rfile.read(length).decode("utf-8"))
        if isinstance(request, list):
            if any(item.get("method") == "eth_nobatch" for item in request):
                self._send({"jsonrpc": "2.0", "error": {"code": -32600, "message": "batch disabled"}})
                return
            results = []
            for item in request:
                if item["method"] == "eth_fail":
                    results.append({"jsonrpc": "2.0", "id": item["id"], "error": {"code": -32000, "message": "boom"}})
                elif item["method"] == "eth_drop":
                    continue  # deliberately drop one slot from the response
                else:
                    results.append({"jsonrpc": "2.0", "id": item["id"], "result": f"0x{item['id']}"})
            self._send(results)
            return
        method = request.get("method")
        if method == "eth_fail":
            self._send({"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32000, "message": "boom"}})
        elif method == "eth_blockNumber":
            self._send({"jsonrpc": "2.0", "id": request["id"], "result": "0x10"})
        elif method == "eth_http500":
            self._send({"error": "server exploded"}, status=500)
        else:
            self._send({"jsonrpc": "2.0", "id": request["id"], "result": None})


class RpcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), StubHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def client(self, *endpoints: str) -> Rpc:
        return Rpc(endpoints=endpoints or (self.url,), timeout=5)

    def test_call_returns_result(self):
        self.assertEqual(self.client().call("eth_blockNumber"), "0x10")

    def test_rpc_error_is_raised(self):
        with self.assertRaises(RpcError) as caught:
            self.client().call("eth_fail")
        self.assertEqual(caught.exception.code, -32000)

    def test_rotates_to_a_working_endpoint(self):
        # Port 1 on loopback refuses connections; the client should move on.
        client = self.client("http://127.0.0.1:1", self.url)
        self.assertEqual(client.call("eth_blockNumber"), "0x10")
        self.assertEqual(client.failures.get("http://127.0.0.1:1"), 1)

    def test_http_error_rotates_and_then_raises(self):
        client = self.client(self.url)
        with self.assertRaises(TransportError):
            client.call("eth_http500")

    def test_batch_keeps_order_and_reports_per_slot_errors(self):
        results = self.client().batch([("eth_blockNumber", []), ("eth_fail", []), ("eth_chainId", [])])
        self.assertEqual(results[0], "0x0")
        self.assertIsInstance(results[1], RpcError)
        self.assertEqual(results[2], "0x2")

    def test_batch_missing_slot_is_an_error_not_a_hole(self):
        results = self.client().batch([("a", []), ("b", []), ("eth_drop", [])])
        self.assertEqual(len(results), 3)
        self.assertIsInstance(results[2], RpcError)

    def test_rejected_batch_raises(self):
        with self.assertRaises(TransportError):
            self.client().batch([("eth_nobatch", [])])

    def test_empty_endpoint_list_falls_back_to_defaults(self):
        self.assertTrue(Rpc(endpoints=()).endpoints)


if __name__ == "__main__":
    unittest.main()
