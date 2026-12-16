"""abi_lab: Keccak-256, ABI encoding and decoding, selector lookup, calldata gas.

Pure standard library, no dependencies.
"""

from .abi import (
    AbiError,
    AbiType,
    canonical_signature,
    canonical_type,
    decode,
    encode,
    encode_call,
    format_value,
    parse_signature,
    parse_type,
)
from .gas import GasReport, calldata_gas, intrinsic_gas, report
from .keccak import keccak256, keccak256_hex
from .selectors import DecodedCall, Entry, Registry, selector_of

__all__ = [
    "AbiError",
    "AbiType",
    "canonical_signature",
    "canonical_type",
    "decode",
    "encode",
    "encode_call",
    "format_value",
    "parse_signature",
    "parse_type",
    "GasReport",
    "calldata_gas",
    "intrinsic_gas",
    "report",
    "keccak256",
    "keccak256_hex",
    "DecodedCall",
    "Entry",
    "Registry",
    "selector_of",
]

__version__ = "1.0.0"
