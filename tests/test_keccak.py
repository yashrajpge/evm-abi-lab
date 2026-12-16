"""Keccak-256 tests: published vectors plus a differential test."""

from __future__ import annotations

import random
import unittest

from abi_lab.keccak import keccak256, keccak256_hex

try:  # optional, only used to cross-check this implementation
    from Crypto.Hash import keccak as _pycryptodome_keccak

    HAVE_REFERENCE = True
except ImportError:  # pragma: no cover
    HAVE_REFERENCE = False


# Published Keccak-256 vectors (the pre-standard padding Ethereum uses).
KNOWN_DIGESTS = {
    b"": "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    b"abc": "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
}


class KnownVectorTests(unittest.TestCase):
    def test_known_digests(self):
        for payload, expected in KNOWN_DIGESTS.items():
            with self.subTest(payload=payload):
                self.assertEqual(keccak256(payload).hex(), expected)

    def test_empty_input_digest_is_32_bytes(self):
        self.assertEqual(len(keccak256(b"")), 32)

    def test_hex_helper_matches_bytes_helper(self):
        self.assertEqual(keccak256_hex(b"abc"), keccak256(b"abc").hex())

    def test_accepts_bytearray_and_memoryview(self):
        self.assertEqual(keccak256(bytearray(b"abc")), keccak256(b"abc"))
        self.assertEqual(keccak256(memoryview(b"abc")), keccak256(b"abc"))

    def test_rejects_text(self):
        with self.assertRaises(TypeError):
            keccak256("abc")  # type: ignore[arg-type]


class PaddingBoundaryTests(unittest.TestCase):
    """The rate is 136 bytes; padding has to be right at and around it."""

    def test_lengths_around_the_rate(self):
        digests = {length: keccak256(b"\x00" * length) for length in (134, 135, 136, 137, 271, 272, 273)}
        self.assertEqual(len(set(digests.values())), len(digests))
        for digest in digests.values():
            self.assertEqual(len(digest), 32)


@unittest.skipUnless(HAVE_REFERENCE, "pycryptodome not installed")
class DifferentialTests(unittest.TestCase):
    """Compare against an independent Keccak-256 implementation."""

    @staticmethod
    def _reference(payload: bytes) -> bytes:
        digest = _pycryptodome_keccak.new(digest_bits=256)
        digest.update(payload)
        return digest.digest()

    def test_random_payloads(self):
        rng = random.Random(20261216)
        for _ in range(500):
            length = rng.choice([0, 1, 2, 31, 32, 33, 55, 56, 135, 136, 137, 271, 272, rng.randint(0, 400)])
            payload = bytes(rng.randrange(256) for _ in range(length))
            with self.subTest(length=length):
                self.assertEqual(keccak256(payload), self._reference(payload))


if __name__ == "__main__":
    unittest.main()
