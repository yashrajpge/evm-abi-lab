"""abi_lab: Keccak-256, ABI encoding and decoding, selectors, event logs, calldata gas.

Pure standard library, no dependencies. Decoding is offline; the optional RPC
client and 4byte resolver are the only parts that touch the network.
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
from .events import DecodedLog, EventEntry, EventRegistry, event_topic_of
from .gas import GasReport, calldata_gas, intrinsic_gas, report
from .keccak import keccak256, keccak256_hex
from .rpc import Rpc, RpcError, TransportError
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
    "DecodedLog",
    "EventEntry",
    "EventRegistry",
    "event_topic_of",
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
    "Rpc",
    "RpcError",
    "TransportError",
]

__version__ = "2.0.0"
