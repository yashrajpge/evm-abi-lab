"""Event signatures and log decoding.

A log carries the Keccak-256 hash of the event's canonical signature in
``topics[0]``, the indexed arguments as further 32-byte topics, and the
non-indexed arguments ABI-encoded in ``data``. Decoding a log therefore needs
both halves of this package: the hash to recognise the event, and the ABI
decoder to read the arguments.

One wrinkle worth knowing, because it is the reason a naive decoder gets logs
wrong: ``Transfer(address,address,uint256)`` is emitted by both ERC-20 and
ERC-721, and the two have the same topic. They differ in *where* the third
argument goes. ERC-20 leaves ``value`` in ``data`` (2 topics); ERC-721 makes
``tokenId`` indexed (3 topics). A registry keyed on the topic alone cannot tell
them apart, so entries are keyed on topic and matched on the shape of the log.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Optional

from .abi import AbiError, AbiType, canonical_signature, decode, format_value, parse_signature
from .keccak import keccak256

DEFAULT_EVENTS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "events.json"
)

DYNAMIC_MARKERS = ("[", "bytes", "string")


def event_topic_of(signature: str) -> str:
    """The 32-byte topic for an event signature, without the 0x prefix."""
    name, types = parse_signature(signature)
    return keccak256(canonical_signature(name, types).encode("utf-8")).hex()


def is_dynamic(abi_type: AbiType) -> bool:
    text = str(abi_type)
    return text in ("bytes", "string") or "[" in text or text.startswith("(")


@dataclass(frozen=True)
class EventEntry:
    signature: str
    topic: str
    types: tuple[AbiType, ...]
    params: tuple[str, ...]
    indexed: tuple[bool, ...]
    category: str

    @property
    def name(self) -> str:
        return self.signature.split("(", 1)[0]

    @property
    def indexed_count(self) -> int:
        return sum(1 for flag in self.indexed if flag)


@dataclass
class DecodedLog:
    address: str
    topic: str
    entry: Optional[EventEntry] = None
    args: list[tuple[str, AbiType, Any, bool]] = field(default_factory=list)
    candidates: int = 0
    error: Optional[str] = None
    topics: list[str] = field(default_factory=list)
    data: bytes = b""

    @property
    def known(self) -> bool:
        return self.entry is not None and self.error is None

    @property
    def name(self) -> str:
        return self.entry.name if self.entry else "unknown"

    def get(self, name: str) -> Any:
        for arg_name, _type, value, _indexed in self.args:
            if arg_name == name:
                return value
        return None

    def render(self) -> str:
        if self.entry is None:
            return f"{self.address}  topic 0x{self.topic}  not in the event registry"
        lines = [f"{self.entry.signature}  [{self.entry.category}]  at {self.address}"]
        if self.error:
            lines.append(f"could not decode arguments: {self.error}")
        width = max((len(name) for name, *_ in self.args), default=0)
        for name, abi_type, value, indexed in self.args:
            marker = "indexed" if indexed else "       "
            shown = str(value) if isinstance(value, HashedTopic) else format_value(abi_type, value)
            lines.append(f"  {name.ljust(width)}  {str(abi_type).ljust(16)} {marker}  {shown}")
        return "\n".join(lines)


class EventRegistry:
    """Known events, matched on topic and the shape of the log."""

    def __init__(self, entries: list[EventEntry]):
        self.entries = tuple(entries)
        self._by_topic: dict[str, list[EventEntry]] = {}
        for entry in self.entries:
            self._by_topic.setdefault(entry.topic, []).append(entry)

    def __len__(self) -> int:
        return len(self.entries)

    def __iter__(self):
        return iter(self.entries)

    def categories(self) -> list[str]:
        return sorted({entry.category for entry in self.entries})

    def candidates(self, topic: str) -> list[EventEntry]:
        return list(self._by_topic.get(topic.lower().removeprefix("0x"), []))

    def decode(self, log: dict) -> DecodedLog:
        topics = [str(topic).lower().removeprefix("0x") for topic in log.get("topics") or []]
        data_hex = str(log.get("data") or "0x").removeprefix("0x")
        try:
            data = bytes.fromhex(data_hex)
        except ValueError:
            data = b""
        address = str(log.get("address") or "")
        if not topics:
            return DecodedLog(address=address, topic="", topics=topics, data=data, error="anonymous log")
        topic = topics[0]
        options = self.candidates(topic)
        if not options:
            return DecodedLog(address=address, topic=topic, topics=topics, data=data)
        # Try each candidate; the shape of the log decides between ERC-20 and
        # ERC-721 style events that share a topic.
        last_error = ""
        for entry in options:
            if entry.indexed_count != len(topics) - 1:
                continue
            try:
                args = self._decode_against(entry, topics[1:], data)
            except AbiError as error:
                last_error = str(error)
                continue
            return DecodedLog(
                address=address,
                topic=topic,
                entry=entry,
                args=args,
                candidates=len(options),
                topics=topics,
                data=data,
            )
        return DecodedLog(
            address=address,
            topic=topic,
            topics=topics,
            data=data,
            candidates=len(options),
            error=last_error or f"topic matches {len(options)} known events but no shape fits this log",
        )

    def decode_with(self, log: dict, entry: EventEntry) -> DecodedLog:
        """Decode a log against a specific entry (used for resolved topics)."""
        topics = [str(topic).lower().removeprefix("0x") for topic in log.get("topics") or []]
        data_hex = str(log.get("data") or "0x").removeprefix("0x")
        try:
            data = bytes.fromhex(data_hex)
        except ValueError:
            data = b""
        address = str(log.get("address") or "")
        try:
            args = self._decode_against(entry, topics[1:], data)
        except AbiError as error:
            return DecodedLog(address=address, topic=entry.topic, entry=entry, topics=topics, data=data, error=str(error))
        return DecodedLog(address=address, topic=entry.topic, entry=entry, args=args, topics=topics, data=data)

    @staticmethod
    def _decode_against(entry: EventEntry, indexed_topics: list[str], data: bytes) -> list[tuple[str, AbiType, Any, bool]]:
        static_types = [abi_type for abi_type, flag in zip(entry.types, entry.indexed) if flag]
        dynamic_types = [abi_type for abi_type, flag in zip(entry.types, entry.indexed) if not flag]
        if len(static_types) != len(indexed_topics):
            raise AbiError("indexed topic count does not match the event")
        values: list[Any] = []
        for abi_type, topic_hex in zip(static_types, indexed_topics):
            word = bytes.fromhex(topic_hex.removeprefix("0x").rjust(64, "0"))
            if len(word) != 32:
                raise AbiError("indexed topic is not 32 bytes")
            if is_dynamic(abi_type):
                values.append(("0x" + word.hex(), True))  # indexed dynamic types store a hash
            else:
                values.append((decode([abi_type], word)[0], False))
        if dynamic_types:
            decoded = decode(dynamic_types, data)
        else:
            if data:
                raise AbiError(f"{len(data)} bytes of data for an event with no non-indexed arguments")
            decoded = []
        payload: list[tuple[str, AbiType, Any, bool]] = []
        static_index = 0
        dynamic_index = 0
        for name, abi_type, flag in zip(entry.params, entry.types, entry.indexed):
            if flag:
                value, hashed = values[static_index]
                static_index += 1
                if hashed:
                    payload.append((name, abi_type, HashedTopic(value), True))
                else:
                    payload.append((name, abi_type, value, True))
            else:
                payload.append((name, abi_type, decoded[dynamic_index], False))
                dynamic_index += 1
        return payload

    @classmethod
    def load(cls, path: str = DEFAULT_EVENTS_PATH) -> "EventRegistry":
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
        entries: list[EventEntry] = []
        for item in raw["entries"]:
            signature = item["signature"]
            name, types = parse_signature(signature)
            params = tuple(item["params"])
            indexed = tuple(bool(flag) for flag in item["indexed"])
            if not (len(params) == len(types) == len(indexed)):
                raise AbiError(f"{signature}: parameter names, types and indexed flags disagree")
            entries.append(
                EventEntry(
                    signature=canonical_signature(name, types),
                    topic=event_topic_of(signature),
                    types=tuple(types),
                    params=params,
                    indexed=indexed,
                    category=item.get("category", "uncategorised"),
                )
            )
        return cls(entries)


def entry_from(signature: str, indexed: list[bool], category: str = "resolved via 4byte") -> EventEntry:
    """Build an entry for a signature whose indexed positions were inferred."""
    name, types = parse_signature(signature)
    if len(indexed) != len(types):
        raise AbiError(f"{signature}: {len(indexed)} indexed flags for {len(types)} parameters")
    return EventEntry(
        signature=canonical_signature(name, types),
        topic=event_topic_of(signature),
        types=tuple(types),
        params=tuple(f"arg{index}" for index in range(len(types))),
        indexed=tuple(bool(flag) for flag in indexed),
        category=category,
    )


@dataclass(frozen=True)
class HashedTopic:
    """An indexed dynamic argument: the log stores its hash, not its value."""

    digest: str

    def __str__(self) -> str:
        return f"keccak256(...) {self.digest}"
