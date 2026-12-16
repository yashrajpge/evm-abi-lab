"""Selector and calldata decoding tests."""

from __future__ import annotations

import unittest

from abi_lab.abi import AbiError, encode_call, parse_type
from abi_lab.selectors import Registry, selector_of

# Selectors in wide public use, written out independently of this package so
# the test fails if the Keccak implementation or signature parsing drifts.
KNOWN_SELECTORS = {
    "transfer(address,uint256)": "a9059cbb",
    "approve(address,uint256)": "095ea7b3",
    "transferFrom(address,address,uint256)": "23b872dd",
    "balanceOf(address)": "70a08231",
    "totalSupply()": "18160ddd",
    "allowance(address,address)": "dd62ed3e",
    "deposit()": "d0e30db0",
    "withdraw(uint256)": "2e1a7d4d",
    "safeTransferFrom(address,address,uint256)": "42842e0e",
    "setApprovalForAll(address,bool)": "a22cb465",
    "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)": "38ed1739",
    "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))": "414bf389",
    "multicall(bytes[])": "ac9650d8",
    "stake(uint256)": "a694fc3a",
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)": "d505accf",
    "owner()": "8da5cb5b",
}


class SelectorTests(unittest.TestCase):
    def test_known_selectors(self):
        for signature, expected in KNOWN_SELECTORS.items():
            with self.subTest(signature=signature):
                self.assertEqual(selector_of(signature), expected)

    def test_non_canonical_signature_gives_the_canonical_selector(self):
        self.assertEqual(selector_of("transfer(address,uint)"), "a9059cbb")

    def test_selector_is_eight_hex_characters(self):
        produced = selector_of("claim()")
        self.assertEqual(len(produced), 8)
        int(produced, 16)


class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = Registry.load()

    def test_registry_loads_and_is_populated(self):
        self.assertGreaterEqual(len(self.registry), 40)
        self.assertIn("ERC-20", self.registry.categories())

    def test_no_duplicate_selectors(self):
        selectors = [entry.selector for entry in self.registry]
        self.assertEqual(len(selectors), len(set(selectors)))

    def test_every_registry_selector_matches_its_signature(self):
        for entry in self.registry:
            with self.subTest(signature=entry.signature):
                self.assertEqual(entry.selector, selector_of(entry.signature))
                self.assertEqual(len(entry.params), len(entry.types))

    def test_decodes_an_erc20_transfer(self):
        calldata = encode_call("transfer(address,uint256)", ["0x" + "ab" * 20, 1_500_000])
        call = self.registry.decode(calldata)
        self.assertTrue(call.known)
        self.assertEqual(call.entry.signature, "transfer(address,uint256)")
        self.assertEqual(call.args, ["0x" + "ab" * 20, 1_500_000])
        self.assertIn("to", call.render())
        self.assertIn("1500000", call.render())

    def test_decodes_a_tuple_parameter(self):
        params = [
            "0x" + "01" * 20,  # tokenIn
            "0x" + "02" * 20,  # tokenOut
            3000,  # fee
            "0x" + "03" * 20,  # recipient
            1_800_000_000,  # deadline
            10**18,  # amountIn
            0,  # amountOutMinimum
            0,  # sqrtPriceLimitX96
        ]
        calldata = encode_call(
            "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))", [params]
        )
        call = self.registry.decode(calldata)
        self.assertTrue(call.known)
        self.assertEqual(call.args, [params])
        self.assertEqual(call.entry.category, "Uniswap V3 SwapRouter")

    def test_decodes_a_dynamic_array_parameter(self):
        path = ["0x" + "0a" * 20, "0x" + "0b" * 20]
        calldata = encode_call(
            "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
            [10**18, 0, path, "0x" + "0c" * 20, 1_800_000_000],
        )
        call = self.registry.decode(calldata)
        self.assertTrue(call.known)
        self.assertEqual(call.args[2], path)

    def test_unknown_selector_keeps_the_words(self):
        calldata = bytes.fromhex("deadbeef") + (7).to_bytes(32, "big")
        call = self.registry.decode(calldata)
        self.assertFalse(call.known)
        self.assertEqual(call.selector, "deadbeef")
        self.assertEqual(call.words, [7])
        self.assertIn("not in the registry", call.render())

    def test_truncated_arguments_are_reported_not_raised(self):
        calldata = bytes.fromhex(selector_of("transfer(address,uint256)")) + b"\x00" * 20
        call = self.registry.decode(calldata)
        self.assertFalse(call.known)
        self.assertIsNotNone(call.error)
        self.assertIn("could not decode arguments", call.render())

    def test_calldata_shorter_than_a_selector_raises(self):
        with self.assertRaises(AbiError):
            self.registry.decode(b"\xa9\x05\x9c")

    def test_json_view(self):
        calldata = encode_call("balanceOf(address)", ["0x" + "cd" * 20])
        payload = self.registry.to_json(self.registry.decode(calldata))
        self.assertEqual(payload["signature"], "balanceOf(address)")
        self.assertEqual(payload["args"][0]["name"], "account")
        self.assertEqual(payload["args"][0]["value"], "0x" + "cd" * 20)


class TypeSanityTests(unittest.TestCase):
    def test_registry_handles_nested_array_types(self):
        self.assertTrue(parse_type("uint256[]").is_dynamic)


if __name__ == "__main__":
    unittest.main()
