"""Selector resolution tests that do not touch the network.

The 4byte lookups themselves need the internet, so they are exercised by the
recording tool, not here. What is tested is the part that decides whether a
candidate is believable: mask inference from a log's shape, and the re-encode
check applied to a cached signature.
"""

from __future__ import annotations

import unittest

from abi_lab.abi import encode, parse_type
from abi_lab.resolve import EventResolver, Resolver, infer_indexed


def types(*names: str):
    return [parse_type(name) for name in names]


class MaskInferenceTests(unittest.TestCase):
    def test_all_static_arguments_leave_several_masks(self):
        # address, address, uint256 with two indexed topics: any pair fits,
        # because every static argument is one word. This is why an inferred
        # mask is reported as ambiguous rather than verified.
        masks = infer_indexed(types("address", "address", "uint256"), 2, b"\x00" * 32)
        self.assertEqual(len(masks), 3)
        self.assertEqual(masks[0], [True, True, False])  # leftmost first

    def test_four_words_two_indexed(self):
        masks = infer_indexed(types("bytes32", "uint256", "uint256", "uint256"), 2, b"\x00" * 64)
        self.assertEqual(len(masks), 6)

    def test_a_dynamic_argument_is_never_inferred_as_indexed(self):
        # An address and a uint256 are both one word, so either can sit at the
        # indexed position; the bytes argument cannot, because an indexed
        # dynamic argument would have been replaced by its hash.
        data = encode([parse_type("uint256"), parse_type("bytes")], [7, b"hello"])
        masks = infer_indexed(types("address", "uint256", "bytes"), 1, data)
        self.assertEqual(len(masks), 2)
        self.assertTrue(all(mask[2] is False for mask in masks))
        self.assertEqual(masks[0], [True, False, False])

    def test_data_length_must_match_exactly(self):
        masks = infer_indexed(types("address", "uint256"), 1, b"\x00" * 64)
        self.assertEqual(masks, [])

    def test_indexed_dynamic_argument_is_not_inferred(self):
        # A dynamic indexed argument is stored as a hash, so its position cannot
        # be confirmed from the data; the inference refuses to guess it.
        data = encode([parse_type("uint256")], [1])
        masks = infer_indexed(types("bytes", "uint256"), 1, data)
        self.assertEqual(masks, [])

    def test_more_indexed_than_arguments(self):
        self.assertEqual(infer_indexed(types("address"), 2, b""), [])


class CacheTests(unittest.TestCase):
    def test_cached_signature_is_reapplied_to_new_bytes(self):
        resolver = Resolver()
        # Seed the cache as a recording run would have.
        resolver.cache["a9059cbb"] = __import__("abi_lab.resolve", fromlist=["Resolution"]).Resolution(
            selector="a9059cbb",
            signature="transfer(address,uint256)",
            types=tuple(types("address", "uint256")),
            candidates=3,
            verified=True,
        )
        calldata = bytes.fromhex("a9059cbb" + "0" * 24 + "11" * 20 + f"{99:064x}")
        resolution = resolver.resolve(calldata)
        self.assertTrue(resolution.verified)
        self.assertEqual(resolution.signature, "transfer(address,uint256)")
        self.assertEqual(resolution.args[1], 99)

    def test_unverified_cache_entry_stays_unresolved(self):
        resolver = Resolver()
        resolver.cache["deadbeef"] = __import__("abi_lab.resolve", fromlist=["Resolution"]).Resolution(
            selector="deadbeef", signature=None, note="no candidates"
        )
        self.assertIsNone(resolver.resolve(bytes.fromhex("deadbeef00")).signature)

    def test_event_resolver_serializes_its_cache(self):
        resolver = EventResolver()
        resolver.cache[("ab" * 32, 2)] = __import__("abi_lab.resolve", fromlist=["EventResolution"]).EventResolution(
            topic="ab" * 32,
            signature="Foo(address,uint256)",
            types=tuple(types("address", "uint256")),
            indexed=(True, False),
            candidates=1,
            verified=True,
        )
        payload = resolver.as_dict()
        self.assertIn("abababababababababababababababababababababababababababababababab:2", payload)
        self.assertEqual(payload["ab" * 32 + ":2"]["indexed"], [True, False])


if __name__ == "__main__":
    unittest.main()
