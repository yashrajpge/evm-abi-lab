"""Analysis tests on a synthetic sample, plus a sanity check on the committed one."""

from __future__ import annotations

import os
import unittest

from abi_lab.analyze import analyze_sample, load_sample, render_report
from abi_lab.events import EventRegistry, event_topic_of
from abi_lab.selectors import Registry, selector_of

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "chain_sample.json")
TRANSFER = selector_of("transfer(address,uint256)")
TRANSFER_TOPIC = event_topic_of("Transfer(address,address,uint256)")


def word(value: int) -> str:
    return f"{value:064x}"


def address_word(address: str) -> str:
    return address.lower().removeprefix("0x").rjust(64, "0")


def build_sample() -> dict:
    alice = "0x1111111111111111111111111111111111111111"
    bob = "0x2222222222222222222222222222222222222222"
    transfer_input = "0x" + TRANSFER + address_word(alice) + word(1000)
    trailing_input = transfer_input + "deadbeef"  # extra bytes the signature does not explain
    resolved_input = "0x" + "cafebabe" + word(7)
    plain = "0x"
    transactions = [
        {"hash": "0x01", "from": alice, "to": bob, "value": "0x1", "gas": "0x5208", "input": plain},
        {"hash": "0x02", "from": alice, "to": bob, "value": "0x0", "gas": "0x5208", "input": transfer_input},
        {"hash": "0x03", "from": alice, "to": bob, "value": "0x0", "gas": "0x5208", "input": trailing_input},
        {"hash": "0x04", "from": alice, "to": bob, "value": "0x0", "gas": "0x5208", "input": resolved_input},
        {"hash": "0x05", "from": alice, "to": bob, "value": "0x0", "gas": "0x5208", "input": "0x12345678"},
    ]
    receipts = {
        # A bare transfer uses exactly the 21,000 base cost.
        "0x01": {"gas_used": hex(21000), "status": "0x1", "logs": []},
        # 21,000 + calldata gas for the transfer, with one Transfer log attached.
        "0x02": {
            "gas_used": hex(51000),
            "status": "0x1",
            "logs": [
                {
                    "address": bob,
                    "topics": [TRANSFER_TOPIC, address_word(alice), address_word(bob)],
                    "data": "0x" + word(1000),
                },
                {"address": bob, "topics": ["ab" * 32], "data": "0x"},
            ],
        },
        "0x03": {"gas_used": hex(40000), "status": "0x1", "logs": []},
        "0x04": {"gas_used": hex(30000), "status": "0x1", "logs": []},
        # Less gas than the intrinsic cost: only possible if the model is wrong,
        # so the analysis must report it rather than hide it.
        "0x05": {"gas_used": hex(100), "status": "0x1", "logs": []},
    }
    return {
        "chain_id": 1,
        "recorded_at": "test",
        "endpoint": "stub",
        "blocks": [
            {
                "number": 1,
                "timestamp": 0,
                "gas_limit": 30000000,
                "gas_used": 200000,
                "transactions": transactions,
                "receipts": receipts,
            }
        ],
        "resolved_selectors": {
            "cafebabe": {"signature": "poke(uint256)", "candidates": 1, "verified": True, "trivial": False, "note": ""}
        },
        "resolved_events": {},
    }


class SyntheticTests(unittest.TestCase):
    def setUp(self):
        self.report = analyze_sample(build_sample(), Registry.load(), EventRegistry.load())

    def test_transaction_counts(self):
        totals = self.report["totals"]
        self.assertEqual(totals["transactions"], 5)
        self.assertEqual(totals["with_calldata"], 4)
        self.assertEqual(totals["receipts"], 5)

    def test_known_selector_is_decoded_from_the_registry(self):
        # Two transactions carry the transfer selector: one clean, one with extra bytes.
        self.assertEqual(self.report["decode"]["registry"], 2)

    def test_saved_resolution_decodes_the_unknown_selector(self):
        self.assertEqual(self.report["decode"]["resolved"], 1)
        self.assertEqual(self.report["decode"]["unknown_selector"], 1)

    def test_trailing_bytes_are_counted_not_smoothed_over(self):
        reencode = self.report["reencode"]
        self.assertEqual(reencode["checked"], 3)
        self.assertEqual(reencode["mismatched"], 1)
        self.assertEqual(reencode["trailing"], 1)
        self.assertEqual(reencode["other"], 0)

    def test_intrinsic_gas_violation_is_reported(self):
        gas = self.report["gas"]
        self.assertEqual(gas["with_receipt"], 5)
        self.assertEqual(gas["intrinsic_violations"], 1)
        self.assertEqual(gas["exact_base_transfers"], 1)

    def test_logs(self):
        logs = self.report["logs"]
        self.assertEqual(logs["total"], 2)
        self.assertEqual(logs["decoded"], 1)
        self.assertEqual(logs["unknown_topic"], 1)
        self.assertEqual(self.report["top_events"][0][0], "Transfer(address,address,uint256)")

    def test_report_renders(self):
        text = render_report(self.report)
        self.assertIn("transactions            5", text)
        self.assertIn("Transfer(address,address,uint256)", text)


class CommittedSampleTests(unittest.TestCase):
    """The committed fixture is what the README numbers come from; keep it honest."""

    def test_sample_loads_and_measures(self):
        if not os.path.exists(SAMPLE):
            self.skipTest("no recorded sample in this checkout")
        sample = load_sample(SAMPLE)
        self.assertEqual(sample["chain_id"], 1)
        self.assertTrue(sample["blocks"])
        report = analyze_sample(sample, Registry.load(), EventRegistry.load())
        self.assertGreater(report["totals"]["transactions"], 100)
        self.assertGreater(report["decode"]["registry"], 50)
        self.assertEqual(report["gas"]["intrinsic_violations"], 0)
        self.assertEqual(report["reencode"]["other"], 0)


if __name__ == "__main__":
    unittest.main()
