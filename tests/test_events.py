"""Event registry and log decoding tests."""

from __future__ import annotations

import unittest

from abi_lab.abi import encode, parse_type
from abi_lab.abi import AbiError
from abi_lab.events import EventRegistry, HashedTopic, entry_from, event_topic_of

TRANSFER = event_topic_of("Transfer(address,address,uint256)")
APPROVAL = event_topic_of("Approval(address,address,uint256)")
URI = event_topic_of("URI(string,uint256)")

ALICE = "0x1111111111111111111111111111111111111111"
BOB = "0x2222222222222222222222222222222222222222"
TOKEN = "0xdac17f958d2ee523a2206206994597c13d831ec7"


def pad(value: int) -> str:
    return f"{value:064x}"


def pad_address(address: str) -> str:
    return address.lower().removeprefix("0x").rjust(64, "0")


def log(topics: list[str], data: str = "0x", address: str = TOKEN) -> dict:
    return {"address": address, "topics": topics, "data": data}


class TopicTests(unittest.TestCase):
    def test_known_topics_match_the_chain(self):
        # These three topics are public knowledge; if the hash changes, they fail.
        self.assertEqual(TRANSFER, "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
        self.assertEqual(APPROVAL, "8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925")
        self.assertEqual(
            event_topic_of("Sync(uint112,uint112)"),
            "1c411e9a96e071241c2f21f7726b17ae89e3cab4c78be50e062b03a9fffbbad1",
        )

    def test_registry_loads_and_categories_are_present(self):
        registry = EventRegistry.load()
        self.assertGreaterEqual(len(registry), 35)
        self.assertIn("ERC-20", registry.categories())
        self.assertIn("Uniswap V3 Pool", registry.categories())


class DecodeTests(unittest.TestCase):
    def setUp(self):
        self.registry = EventRegistry.load()

    def test_erc20_transfer(self):
        decoded = self.registry.decode(
            log([TRANSFER, pad_address(ALICE), pad_address(BOB)], "0x" + pad(1500))
        )
        self.assertTrue(decoded.known)
        self.assertEqual(decoded.entry.category, "ERC-20")
        self.assertEqual(decoded.get("from"), ALICE)
        self.assertEqual(decoded.get("to"), BOB)
        self.assertEqual(decoded.get("value"), 1500)

    def test_erc721_transfer_is_told_apart_by_shape(self):
        # Same topic, but tokenId is indexed and there is no data.
        decoded = self.registry.decode(
            log([TRANSFER, pad_address(ALICE), pad_address(BOB), pad(42)])
        )
        self.assertTrue(decoded.known)
        self.assertEqual(decoded.entry.category, "ERC-721")
        self.assertEqual(decoded.get("tokenId"), 42)

    def test_erc20_transfer_with_an_indexed_third_argument_is_not_erc20(self):
        # Three topics and 32 bytes of data fits neither shape; it must be reported, not guessed.
        decoded = self.registry.decode(log([TRANSFER, pad_address(ALICE), pad_address(BOB), pad(1)], "0x" + pad(2)))
        self.assertFalse(decoded.known)
        self.assertIsNotNone(decoded.error)

    def test_unknown_topic_is_not_an_error(self):
        decoded = self.registry.decode(log(["ab" * 32], "0x" + pad(1)))
        self.assertFalse(decoded.known)
        self.assertIsNone(decoded.entry)
        self.assertIsNone(decoded.error)
        self.assertIn("not in the event registry", decoded.render())

    def test_anonymous_log(self):
        decoded = self.registry.decode(log([], "0x" + pad(1)))
        self.assertFalse(decoded.known)
        self.assertEqual(decoded.error, "anonymous log")

    def test_string_argument_is_decoded_from_data(self):
        data = "0x" + encode([parse_type("string"), parse_type("uint256")], ["ipfs://token/7", 7]).hex()
        decoded = self.registry.decode(log([URI, pad(7)], data))
        self.assertTrue(decoded.known)
        self.assertEqual(decoded.get("id"), 7)
        self.assertEqual(decoded.get("value"), "ipfs://token/7")

    def test_short_data_for_a_known_event_is_a_failure_not_a_crash(self):
        decoded = self.registry.decode(log([TRANSFER, pad_address(ALICE), pad_address(BOB)], "0x0102"))
        self.assertFalse(decoded.known)
        self.assertIsNotNone(decoded.error)
        self.assertEqual(decoded.candidates, 2)  # ERC-20 and ERC-721 share the topic
        self.assertIn("needs at least 32", decoded.error)

    def test_indexed_dynamic_argument_is_shown_as_a_hash(self):
        entry = entry_from("Note(bytes,uint256)", [True, False])
        decoded = self.registry.decode_with(
            log([entry.topic, "ab" * 32], "0x" + pad(5)),
            entry,
        )
        self.assertTrue(decoded.known)
        value = decoded.get("arg0")
        self.assertIsInstance(value, HashedTopic)
        self.assertEqual(value.digest, "0x" + "ab" * 32)

    def test_render_is_readable(self):
        decoded = self.registry.decode(log([TRANSFER, pad_address(ALICE), pad_address(BOB)], "0x" + pad(1)))
        text = decoded.render()
        self.assertIn("Transfer(address,address,uint256)", text)
        self.assertIn(ALICE, text)


class EntryFromTests(unittest.TestCase):
    def test_entry_from_recomputes_the_topic(self):
        entry = entry_from("Transfer(address,address,uint256)", [True, True, False])
        self.assertEqual(entry.topic, TRANSFER)
        self.assertEqual(entry.indexed_count, 2)

    def test_entry_from_rejects_a_mask_of_the_wrong_length(self):
        with self.assertRaises(AbiError):
            entry_from("Transfer(address,address,uint256)", [True])


if __name__ == "__main__":
    unittest.main()
