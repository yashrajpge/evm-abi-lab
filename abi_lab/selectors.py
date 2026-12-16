"""Function selectors and calldata decoding.

A selector is the first four bytes of the Keccak-256 hash of a function's
canonical signature, e.g. ``keccak256("transfer(address,uint256)")[:4]`` is
``0xa9059cbb``. This module computes selectors, keeps a small registry of
well-known ones with human-readable parameter names, and decodes calldata
against that registry.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Optional

from .abi import (
    AbiError,
    AbiType,
    canonical_signature,
    decode,
    encode,
    format_value,
    parse_signature,
    parse_type,
    to_json_value,
    iter_words,
)
from .keccak import keccak256

DEFAULT_REGISTRY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "selectors.json"
)


def selector_of(signature: str) -> str:
    """Return the 8-hex-digit selector for a signature, without the 0x prefix."""
    name, types = parse_signature(signature)
    canonical = canonical_signature(name, types)
    return keccak256(canonical.encode("utf-8"))[:4].hex()


@dataclass(frozen=True)
class Entry:
    """One known function selector."""

    signature: str
    selector: str
    types: tuple[AbiType, ...]
    params: tuple[str, ...]
    category: str
    note: str = ""

    @property
    def name(self) -> str:
        return self.signature.split("(", 1)[0]


@dataclass
class DecodedCall:
    """The result of decoding one calldata blob."""

    data: bytes
    selector: str
    entry: Optional[Entry] = None
    args: list[Any] = field(default_factory=list)
    words: list[int] = field(default_factory=list)
    error: Optional[str] = None
    # Bytes left over after the signature's arguments: a known selector does
    # not promise the calldata fits it, and a decoder that ignores the tail
    # will print a confident, wrong call.
    trailing: int = 0
    round_trip: bool = True

    @property
    def known(self) -> bool:
        return self.entry is not None and self.error is None

    def render(self) -> str:
        lines = []
        if self.entry is not None:
            lines.append(
                f"{self.entry.signature}  selector 0x{self.selector}  [{self.entry.category}]"
            )
            if self.entry.note:
                lines.append(f"note: {self.entry.note}")
            if self.error:
                lines.append(f"could not decode arguments: {self.error}")
            width = max((len(name) for name in self.entry.params), default=0)
            for name, abi_type, value in zip(self.entry.params, self.entry.types, self.args):
                lines.append(f"  {name.ljust(width)}  {str(abi_type).ljust(18)}  {format_value(abi_type, value)}")
            if self.trailing:
                lines.append(
                    f"warning: {self.trailing} bytes follow the arguments and this signature does not explain them"
                )
            elif not self.round_trip:
                lines.append("warning: re-encoding these arguments does not reproduce the original calldata")
            return "\n".join(lines)
        lines.append(f"selector 0x{self.selector}  not in the registry")
        if self.words:
            lines.append("argument words, read as uint256:")
            for index, word in enumerate(self.words):
                lines.append(f"  [{index}] {word}")
        return "\n".join(lines)


class Registry:
    """A set of known selectors, keyed by their 4-byte selector."""

    def __init__(self, entries: list[Entry]):
        self.entries = tuple(entries)
        self._by_selector: dict[str, Entry] = {}
        for entry in self.entries:
            self._by_selector.setdefault(entry.selector, entry)

    def __len__(self) -> int:
        return len(self.entries)

    def __iter__(self):
        return iter(self.entries)

    def lookup(self, selector_hex: str) -> Optional[Entry]:
        return self._by_selector.get(selector_hex.lower().removeprefix("0x"))

    def by_signature(self, signature: str) -> Optional[Entry]:
        selector = selector_of(signature)
        entry = self._by_selector.get(selector)
        if entry is None:
            return None
        return entry

    def categories(self) -> list[str]:
        return sorted({entry.category for entry in self.entries})

    def decode(self, data: bytes) -> DecodedCall:
        raw = bytes(data)
        if len(raw) < 4:
            raise AbiError(f"calldata is {len(raw)} bytes; a call needs at least 4 for the selector")
        selector_hex = raw[:4].hex()
        entry = self._by_selector.get(selector_hex)
        if entry is None:
            words = [int.from_bytes(word, "big") for word in iter_words(raw[4:])]
            return DecodedCall(data=raw, selector=selector_hex, words=words)
        try:
            args = decode(entry.types, raw[4:])
        except AbiError as error:
            return DecodedCall(data=raw, selector=selector_hex, entry=entry, error=str(error))
        reencoded = encode(list(entry.types), args)
        trailing = 0
        round_trip = reencoded == raw[4:]
        if not round_trip and raw[4:].startswith(reencoded):
            trailing = len(raw) - 4 - len(reencoded)
        return DecodedCall(
            data=raw,
            selector=selector_hex,
            entry=entry,
            args=args,
            trailing=trailing,
            round_trip=round_trip,
        )

    def to_json(self, call: DecodedCall) -> dict:
        payload: dict[str, Any] = {
            "selector": "0x" + call.selector,
            "known": call.known,
            "calldata_bytes": len(call.data),
            "round_trip": call.round_trip,
            "trailing_bytes": call.trailing,
        }
        if call.entry is not None:
            payload["signature"] = call.entry.signature
            payload["name"] = call.entry.name
            payload["category"] = call.entry.category
            if call.error:
                payload["error"] = call.error
            payload["args"] = [
                {
                    "name": name,
                    "type": str(abi_type),
                    "value": to_json_value(abi_type, value),
                    "display": format_value(abi_type, value),
                }
                for name, abi_type, value in zip(call.entry.params, call.entry.types, call.args)
            ]
        else:
            payload["words"] = [str(word) for word in call.words]
        return payload

    @classmethod
    def load(cls, path: str = DEFAULT_REGISTRY_PATH) -> "Registry":
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
        entries: list[Entry] = []
        for item in raw["entries"]:
            signature = item["signature"]
            name, types = parse_signature(signature)
            params = tuple(item.get("params", []))
            if len(params) != len(types):
                raise AbiError(
                    f"{signature}: {len(params)} parameter names for {len(types)} parameters"
                )
            entries.append(
                Entry(
                    signature=canonical_signature(name, types),
                    selector=selector_of(signature),
                    types=tuple(types),
                    params=params,
                    category=item.get("category", "uncategorised"),
                    note=item.get("note", ""),
                )
            )
        return cls(entries)


def registry_types_from_signature(signature: str) -> list[AbiType]:
    """Helper used by tests and the CLI to inspect a signature's types."""
    _, types = parse_signature(signature)
    return [parse_type(str(abi_type)) for abi_type in types]
