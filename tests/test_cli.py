"""CLI tests for the commands that run offline."""

from __future__ import annotations

import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout

from abi_lab.cli import main

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "chain_sample.json")


def run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_registry_lists_selectors(self):
        code, out, err = run(["registry"])
        self.assertEqual(code, 0)
        self.assertIn("0xa9059cbb", out)
        self.assertIn("entries", err)

    def test_events_lists_event_topics(self):
        code, out, _ = run(["events"])
        self.assertEqual(code, 0)
        self.assertIn("Transfer(address,address,uint256)", out)

    def test_decode_warns_about_bytes_the_signature_does_not_explain(self):
        calldata = "0xa9059cbb" + "0" * 24 + "11" * 20 + f"{5:064x}" + "deadbeef"
        code, out, _ = run(["decode", calldata])
        self.assertEqual(code, 0)
        self.assertIn("transfer(address,uint256)", out)
        self.assertIn("4 bytes follow the arguments", out)

    def test_decode_json_reports_the_round_trip(self):
        calldata = "0xa9059cbb" + "0" * 24 + "11" * 20 + f"{5:064x}" + "deadbeef"
        code, out, _ = run(["decode", calldata, "--json"])
        self.assertEqual(code, 0)
        self.assertIn('"round_trip": false', out)
        self.assertIn('"trailing_bytes": 4', out)

    def test_bad_hex_is_an_error_not_a_traceback(self):
        code, _, err = run(["decode", "0xzz"])
        self.assertEqual(code, 2)
        self.assertIn("not valid hex", err)

    def test_sample_runs_on_the_committed_fixture(self):
        if not os.path.exists(SAMPLE):
            self.skipTest("no recorded sample in this checkout")
        code, out, _ = run(["sample", "--sample", SAMPLE])
        self.assertEqual(code, 0)
        self.assertIn("transactions", out)
        self.assertIn("intrinsic gas check", out)


if __name__ == "__main__":
    unittest.main()
