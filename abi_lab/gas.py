"""Calldata gas accounting.

EIP-2028 set the cost of transaction calldata at 4 gas per zero byte and 16 gas
per non-zero byte. This module reports those costs for a calldata blob, along
with the transaction's intrinsic gas, so a payload's L1 data cost can be
compared across calldata shapes.

Scope: calldata only. It does not model EVM execution, storage, access lists,
blobs (EIP-4844) or L2 compression.
"""

from __future__ import annotations

from dataclasses import dataclass

ZERO_BYTE_GAS = 4
NONZERO_BYTE_GAS = 16
TX_BASE_GAS = 21000
CONTRACT_CREATION_GAS = 32000


@dataclass(frozen=True)
class GasReport:
    total_bytes: int
    zero_bytes: int
    nonzero_bytes: int
    calldata_gas: int
    intrinsic_gas: int

    @property
    def zero_share(self) -> float:
        return self.zero_bytes / self.total_bytes if self.total_bytes else 0.0

    @property
    def gas_per_byte(self) -> float:
        return self.calldata_gas / self.total_bytes if self.total_bytes else 0.0

    def as_dict(self) -> dict:
        return {
            "total_bytes": self.total_bytes,
            "zero_bytes": self.zero_bytes,
            "nonzero_bytes": self.nonzero_bytes,
            "zero_share": round(self.zero_share, 4),
            "calldata_gas": self.calldata_gas,
            "gas_per_byte": round(self.gas_per_byte, 3),
            "intrinsic_gas": self.intrinsic_gas,
        }


def calldata_gas(data: bytes) -> int:
    """Gas charged for calldata under EIP-2028."""
    zero = sum(1 for byte in data if byte == 0)
    nonzero = len(data) - zero
    return zero * ZERO_BYTE_GAS + nonzero * NONZERO_BYTE_GAS


def intrinsic_gas(data: bytes, creates_contract: bool = False) -> int:
    """Intrinsic gas of a transaction carrying ``data``.

    Base 21,000 plus calldata cost, plus 32,000 for a contract creation. The
    EIP-3860 init-code word cost for creations is not included.
    """
    total = TX_BASE_GAS + calldata_gas(data)
    if creates_contract:
        total += CONTRACT_CREATION_GAS
    return total


def report(data: bytes, creates_contract: bool = False) -> GasReport:
    raw = bytes(data)
    zero = sum(1 for byte in raw if byte == 0)
    return GasReport(
        total_bytes=len(raw),
        zero_bytes=zero,
        nonzero_bytes=len(raw) - zero,
        calldata_gas=calldata_gas(raw),
        intrinsic_gas=intrinsic_gas(raw, creates_contract=creates_contract),
    )
