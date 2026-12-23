"""ABI codec tests: the specification's own examples, round trips, and rejections."""

from __future__ import annotations

import json
import os
import unittest

from abi_lab.abi import (
    AbiError,
    canonical_signature,
    decode,
    encode,
    encode_call,
    format_value,
    parse_signature,
    parse_type,
)
from abi_lab.keccak import keccak256

VECTOR_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "abi_spec_examples.json")

# What the specification's examples should decode back to.
EXPECTED_DECODED = {
    "bar(bytes3[2])": [[b"abc", b"def"]],
    "baz(uint32,bool)": [69, True],
    "sam(bytes,bool,uint256[])": [b"dave", True, [1, 2, 3]],
    "f(uint256,uint32[],bytes10,bytes)": [291, [1110, 1929], b"1234567890", b"Hello, world!"],
}


def load_vectors() -> list[dict]:
    with open(VECTOR_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)["vectors"]


class SpecificationExampleTests(unittest.TestCase):
    def test_examples_encode_byte_for_byte(self):
        for vector in load_vectors():
            with self.subTest(vector=vector["name"]):
                types = [parse_type(item) for item in vector["types"]]
                produced = encode_call(vector["signature"], vector["values"])
                self.assertEqual("0x" + produced.hex(), vector["calldata"])
                self.assertEqual(produced[:4], keccak256(vector["signature"].encode())[:4])

    def test_examples_decode_back_to_their_values(self):
        for vector in load_vectors():
            with self.subTest(vector=vector["name"]):
                types = [parse_type(item) for item in vector["types"]]
                payload = bytes.fromhex(vector["calldata"][10:])
                self.assertEqual(decode(types, payload), EXPECTED_DECODED[vector["name"]])

    def test_nested_dynamic_arrays_match_the_specification(self):
        # g(uint256[][],string[]) with ([[1,2],[3]], ["one","two","three"]).
        # Word values below are the ones listed in the specification's table.
        words = [
            0x40,  # offset of [[1, 2], [3]]
            0x140,  # offset of ["one", "two", "three"]
            2,  # length of the first root array
            0x40,  # offset of [1, 2] inside the first root array
            0xA0,  # offset of [3] inside the first root array
            2,  # length of [1, 2]
            1,
            2,
            1,  # length of [3]
            3,
            3,  # length of the second root array
            0x60,  # offset of "one"
            0xA0,  # offset of "two"
            0xE0,  # offset of "three"
            3,
            int.from_bytes(b"one".ljust(32, b"\x00"), "big"),
            3,
            int.from_bytes(b"two".ljust(32, b"\x00"), "big"),
            5,
            int.from_bytes(b"three".ljust(32, b"\x00"), "big"),
        ]
        expected = "0x2289b18c" + "".join(f"{word:064x}" for word in words)
        produced = encode_call("g(uint256[][],string[])", [[[1, 2], [3]], ["one", "two", "three"]])
        self.assertEqual("0x" + produced.hex(), expected)

    def test_nested_dynamic_arrays_round_trip(self):
        types = [parse_type("uint256[][]"), parse_type("string[]")]
        values = [[[1, 2], [3]], ["one", "two", "three"]]
        self.assertEqual(decode(types, encode(types, values)), values)


class RoundTripTests(unittest.TestCase):
    CASES = [
        ("uint256", 0),
        ("uint256", 2**256 - 1),
        ("uint8", 255),
        ("uint32", 4294967295),
        ("int256", -1),
        ("int8", -128),
        ("int64", -9000000000),
        ("address", "0x" + "11" * 20),
        ("bool", True),
        ("bool", False),
        ("bytes1", b"\xff"),
        ("bytes32", bytes(range(32))),
        ("bytes", b""),
        ("bytes", b"\x00\x01\x02"),
        ("bytes", bytes(range(70))),
        ("string", ""),
        ("string", "hello"),
        ("string", "héllo — ünïcode"),
        ("uint256[]", []),
        ("uint256[]", [1, 2, 3]),
        ("string[]", ["a", "bb", ""]),
        ("uint8[3]", [1, 2, 3]),
        ("(uint256,address)", [1, "0x" + "22" * 20]),
        ("(uint256,string)", [7, "x"]),
        ("(uint256,string)[]", [[1, "a"], [2, "b"]]),
        ("(address,(uint256,bool))", ["0x" + "33" * 20, [5, True]]),
        ("uint256[2][]", [[1, 2], [3, 4]]),
        ("bytes[]", [b"\x01", b""]),
        ("(uint256[],bytes32)", [[9, 8], bytes(range(32))]),
    ]

    def test_encode_then_decode_returns_the_value(self):
        for type_text, value in self.CASES:
            with self.subTest(type=type_text, value=value):
                abi_type = parse_type(type_text)
                self.assertEqual(decode([abi_type], encode([abi_type], [value])), [value])

    def test_dynamic_values_are_always_32_byte_aligned(self):
        for type_text, value in self.CASES:
            with self.subTest(type=type_text):
                abi_type = parse_type(type_text)
                self.assertEqual(len(encode([abi_type], [value])) % 32, 0)


class SignatureTests(unittest.TestCase):
    def test_parse_signature_ignores_parameter_names(self):
        name, types = parse_signature("transfer(address to, uint256 amount)")
        self.assertEqual(name, "transfer")
        self.assertEqual([str(item) for item in types], ["address", "uint256"])

    def test_uint_is_canonicalised(self):
        name, types = parse_signature("transfer(address,uint)")
        self.assertEqual(canonical_signature(name, types), "transfer(address,uint256)")

    def test_selector_is_the_first_four_bytes_of_the_signature_hash(self):
        produced = encode_call("transfer(address,uint256)", ["0x" + "11" * 20, 1])
        self.assertEqual(produced[:4].hex(), keccak256(b"transfer(address,uint256)")[:4].hex())

    def test_rejects_malformed_signatures(self):
        for bad in ("transfer", "transfer(address", "(address)", "transfer(address))"):
            with self.subTest(signature=bad):
                with self.assertRaises(AbiError):
                    parse_signature(bad)


class TypeParsingTests(unittest.TestCase):
    def test_parses_compound_types(self):
        self.assertEqual(str(parse_type("uint256[3][]")), "uint256[3][]")
        self.assertEqual(str(parse_type("(address,uint256)")), "(address,uint256)")
        self.assertTrue(parse_type("(uint256,string)").is_dynamic)
        self.assertFalse(parse_type("(uint256,bool)").is_dynamic)
        self.assertTrue(parse_type("string[2]").is_dynamic)
        self.assertFalse(parse_type("uint256[2]").is_dynamic)

    def test_rejects_invalid_types(self):
        for bad in ("uint7", "uint0", "uint264", "bytes33", "bytes0", "(uint256", "uint256]", "fixed128x18", "nonsense"):
            with self.subTest(type=bad):
                with self.assertRaises(AbiError):
                    parse_type(bad)


class RejectionTests(unittest.TestCase):
    def test_rejects_out_of_range_integers(self):
        with self.assertRaises(AbiError):
            encode([parse_type("uint8")], [256])
        with self.assertRaises(AbiError):
            encode([parse_type("uint256")], [-1])
        with self.assertRaises(AbiError):
            encode([parse_type("int8")], [128])

    def test_rejects_wrong_shapes(self):
        with self.assertRaises(AbiError):
            encode([parse_type("address")], ["0x1234"])
        with self.assertRaises(AbiError):
            encode([parse_type("bytes3")], [b"toolong"])
        with self.assertRaises(AbiError):
            encode([parse_type("uint256[]")], [1, 2, 3])
        with self.assertRaises(AbiError):
            encode([parse_type("uint8[2]")], [[1, 2, 3]])
        with self.assertRaises(AbiError):
            encode([parse_type("(uint256,bool)")], [[1]])
        with self.assertRaises(AbiError):
            encode([parse_type("uint256")], [1, 2])

    def test_rejects_malformed_payloads(self):
        with self.assertRaises(AbiError):
            decode([parse_type("uint256"), parse_type("uint256")], b"\x00" * 31)
        with self.assertRaises(AbiError):
            decode([parse_type("string")], (1000).to_bytes(32, "big"))
        with self.assertRaises(AbiError):
            decode([parse_type("bool")], (2).to_bytes(32, "big"))
        with self.assertRaises(AbiError):
            decode([parse_type("uint8")], (256).to_bytes(32, "big"))
        with self.assertRaises(AbiError):
            decode([parse_type("uint256[]")], (5).to_bytes(32, "big"))

    def test_arbitrary_bytes_never_raise_anything_but_abi_error(self):
        import random

        rng = random.Random(7)
        types = [parse_type("(uint256,string)[]"), parse_type("bytes")]
        for _ in range(300):
            blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 200)))
            try:
                decode(types, blob)
            except AbiError:
                pass


class FormattingTests(unittest.TestCase):
    def test_renders_like_a_block_explorer(self):
        abi_type = parse_type("(address,uint256[])")
        value = decode([abi_type], encode([abi_type], [["0x" + "ab" * 20, [1, 2]]]))[0]
        self.assertEqual(format_value(abi_type, value), "(0x" + "ab" * 20 + ", [1, 2])")


if __name__ == "__main__":
    unittest.main()


class FunctionTypeTests(unittest.TestCase):
    """The ``function`` type: 24 bytes of address and selector in one word."""

    VALUE = "0x" + "11" * 20 + "a9059cbb"
    RAW = bytes.fromhex("11" * 20 + "a9059cbb")

    def test_parses_as_a_static_24_byte_value(self):
        parsed = parse_type("function")
        self.assertEqual(parsed.kind, "function")
        self.assertEqual(parsed.size, 24)
        self.assertFalse(parsed.is_dynamic)
        self.assertEqual(str(parsed), "function")

    def test_encodes_as_one_right_padded_word(self):
        encoded = encode([parse_type("function")], [self.VALUE])
        self.assertEqual(encoded, self.RAW + b"\x00" * 8)
        self.assertEqual(len(encoded), 32)

    def test_accepts_raw_bytes_and_hex(self):
        function = parse_type("function")
        self.assertEqual(encode([function], [self.RAW]), encode([function], [self.VALUE]))
        self.assertEqual(encode([function], [self.RAW.hex()]), encode([function], [self.VALUE]))

    def test_round_trips(self):
        function = parse_type("function")
        decoded = decode([function], encode([function], [self.VALUE]))
        self.assertEqual(decoded, [self.RAW])
        self.assertEqual(format_value(function, decoded[0]), self.VALUE)

    def test_keeps_its_name_in_the_canonical_signature(self):
        function = parse_type("function")
        self.assertEqual(canonical_signature("setCallback", [function]), "setCallback(function)")
        selector = keccak256(b"setCallback(function)")[:4]
        self.assertEqual(selector, bytes.fromhex("8a68ff5b"))

    def test_works_inside_arrays_and_tuples(self):
        array = parse_type("function[2]")
        self.assertEqual(len(encode([array], [[self.VALUE, self.VALUE]])), 64)
        tuple_type = parse_type("(function,uint256)")
        encoded = encode([tuple_type], [[self.VALUE, 7]])
        self.assertEqual(len(encoded), 64)
        self.assertEqual(decode([tuple_type], encoded), [[self.RAW, 7]])

    def test_rejects_values_that_are_not_24_bytes(self):
        function = parse_type("function")
        for bad in ["0x" + "11" * 20, "0x" + "11" * 25, b"\x01" * 20, 5, None]:
            with self.assertRaises(AbiError):
                encode([function], [bad])

    def test_padding_is_not_checked_on_decode(self):
        # Consistent with bytes<M>: the tail of the word is ignored, not policed.
        function = parse_type("function")
        decoded = decode([function], self.RAW + b"\xff" * 8)
        self.assertEqual(decoded, [self.RAW])
