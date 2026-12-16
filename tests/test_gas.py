"""Calldata gas tests (EIP-2028 rates)."""

from __future__ import annotations

import unittest

from abi_lab.abi import encode_call
from abi_lab.gas import (
    CONTRACT_CREATION_GAS,
    NONZERO_BYTE_GAS,
    TX_BASE_GAS,
    ZERO_BYTE_GAS,
    calldata_gas,
    intrinsic_gas,
    report,
)


class CalldataGasTests(unittest.TestCase):
    def test_rates(self):
        self.assertEqual(ZERO_BYTE_GAS, 4)
        self.assertEqual(NONZERO_BYTE_GAS, 16)

    def test_all_zero_payload(self):
        self.assertEqual(calldata_gas(b"\x00" * 32), 32 * 4)

    def test_all_nonzero_payload(self):
        self.assertEqual(calldata_gas(b"\xff" * 32), 32 * 16)

    def test_mixed_payload(self):
        self.assertEqual(calldata_gas(b"\x00\x01\x00\x02"), 2 * 4 + 2 * 16)

    def test_empty_payload_costs_nothing(self):
        self.assertEqual(calldata_gas(b""), 0)
        self.assertEqual(intrinsic_gas(b""), TX_BASE_GAS)

    def test_creation_adds_the_creation_fee(self):
        self.assertEqual(intrinsic_gas(b"\x01", creates_contract=True), TX_BASE_GAS + 16 + CONTRACT_CREATION_GAS)


class ReportTests(unittest.TestCase):
    def test_report_counts_bytes(self):
        report_ = report(b"\x00\x00\xff")
        self.assertEqual(report_.total_bytes, 3)
        self.assertEqual(report_.zero_bytes, 2)
        self.assertEqual(report_.nonzero_bytes, 1)
        self.assertEqual(report_.calldata_gas, 2 * 4 + 16)
        self.assertAlmostEqual(report_.zero_share, 2 / 3, places=6)

    def test_report_of_a_real_call_is_dominated_by_non_zero_bytes(self):
        calldata = encode_call("transfer(address,uint256)", ["0x" + "ab" * 20, 1_000_000])
        report_ = report(calldata)
        self.assertEqual(report_.total_bytes, 68)
        self.assertGreater(report_.zero_share, 0.5)  # ABI padding is mostly zeros
        self.assertGreater(report_.calldata_gas, 0)
        self.assertEqual(report_.intrinsic_gas, TX_BASE_GAS + report_.calldata_gas)

    def test_as_dict_rounds(self):
        payload = report(b"\x00\xff").as_dict()
        self.assertEqual(payload["total_bytes"], 2)
        self.assertEqual(payload["calldata_gas"], 20)
        self.assertIn("zero_share", payload)


if __name__ == "__main__":
    unittest.main()
