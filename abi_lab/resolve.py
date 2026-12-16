"""Resolving unknown selectors against the public 4byte directory.

The registry in this repository is deliberately small: 42 functions written out
by hand, with parameter names. Real blocks are full of selectors it has never
seen. 4byte.directory collects signatures submitted by the community, which
means it has the answer and also a great deal of noise: several signatures
share a selector, and many of them are junk.

So a candidate is not trusted because 4byte returns it. It is accepted only if
it *fits the bytes*: the arguments decode against the candidate's types, and
re-encoding them reproduces the original calldata exactly. A wrong signature
almost never survives that test, because ABI decoding is rigid about lengths
and offsets.

This module is the only part of the package that talks to a second service, and
it is only used when recording a sample. Analysis of a recorded sample runs
offline against the signatures the resolver saved.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
import itertools
from dataclasses import dataclass, field
from typing import Any, Optional

from .abi import AbiError, AbiType, canonical_signature, decode, encode, parse_signature

USER_AGENT = "abi-lab/2.0 (+https://github.com/yashrajpge/evm-abi-lab)"
API = "https://www.4byte.directory/api/v1/signatures/"
EVENTS_API = "https://www.4byte.directory/api/v1/event-signatures/"


@dataclass
class Resolution:
    selector: str
    signature: Optional[str]
    types: tuple[AbiType, ...] = ()
    args: list[Any] = field(default_factory=list)
    candidates: int = 0
    verified: bool = False
    trivial: bool = False
    note: str = ""


def _candidate_signatures(selector_hex: str, timeout: float, attempts: int = 4) -> list[str]:
    url = f"{API}?hex_signature=0x{selector_hex}"
    payload: dict = {}
    last: Exception | None = None
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8", "replace"))
            break
        except urllib.error.HTTPError as error:
            last = error
            # 429 means the directory is throttling; back off rather than give up.
            if error.code not in (429, 500, 502, 503, 504):
                raise
            time.sleep(1.5 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last = error
            time.sleep(0.5 * (attempt + 1))
    else:
        raise last if last is not None else RuntimeError("4byte lookup failed")
    results = payload.get("results") or []
    # Oldest submission first: the canonical signature is usually registered
    # long before the lookalikes that share its selector.
    results = sorted(results, key=lambda item: item.get("id") or 0)
    return [str(item.get("text_signature") or "") for item in results if item.get("text_signature")]


class Resolver:
    """Resolve unknown selectors, verifying each candidate against the bytes."""

    def __init__(self, timeout: float = 20.0, sleep: float = 0.15, max_candidates: int = 60):
        self.timeout = timeout
        self.sleep = sleep
        self.max_candidates = max_candidates
        self.cache: dict[str, Resolution] = {}
        self.requests = 0
        self.lookups = 0
        self.errors = 0

    def resolve(self, calldata: bytes) -> Resolution:
        selector = bytes(calldata[:4]).hex()
        if selector in self.cache:
            cached = self.cache[selector]
            return self._apply(cached, calldata)
        try:
            signatures = _candidate_signatures(selector, self.timeout)
            self.requests += 1
            self.lookups += 1
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as error:
            self.errors += 1
            resolution = Resolution(selector=selector, signature=None, note=f"lookup failed: {error}")
            self.cache[selector] = resolution
            return resolution
        if self.sleep:
            time.sleep(self.sleep)
        best: Resolution = Resolution(selector=selector, signature=None, candidates=len(signatures))
        for signature in signatures[: self.max_candidates]:
            try:
                name, types = parse_signature(signature)
            except AbiError:
                continue
            try:
                args = decode(types, calldata[4:])
                if encode(types, args) != calldata[4:]:
                    continue
            except (AbiError, ValueError, TypeError, OverflowError):
                continue
            best = Resolution(
                selector=selector,
                signature=canonical_signature(name, types),
                types=tuple(types),
                args=args,
                candidates=len(signatures),
                verified=True,
                # A signature with no arguments fits any empty calldata, so the
                # bytes cannot confirm it. Kept, but counted separately.
                trivial=not types,
                note="no arguments: the bytes cannot confirm this signature" if not types else "",
            )
            break
        if best.signature is None and signatures:
            best.note = f"{len(signatures)} candidate signatures, none fit these bytes"
        self.cache[selector] = best
        return best

    @staticmethod
    def _apply(resolution: Resolution, calldata: bytes) -> Resolution:
        """Decode fresh bytes against a signature already resolved for its selector."""
        if not resolution.verified or not resolution.types:
            return Resolution(
                selector=resolution.selector,
                signature=None,
                candidates=resolution.candidates,
                note=resolution.note,
            )
        try:
            args = decode(list(resolution.types), calldata[4:])
        except AbiError as error:
            return Resolution(selector=resolution.selector, signature=None, candidates=resolution.candidates, note=str(error))
        return Resolution(
            selector=resolution.selector,
            signature=resolution.signature,
            types=resolution.types,
            args=args,
            candidates=resolution.candidates,
            verified=True,
        )

    def as_dict(self) -> dict[str, dict]:
        return {
            selector: {
                "signature": resolution.signature,
                "candidates": resolution.candidates,
                "verified": resolution.verified,
                "trivial": resolution.trivial,
                "note": resolution.note,
            }
            for selector, resolution in sorted(self.cache.items())
        }



# -- events ---------------------------------------------------------------

DYNAMIC_MARKERS = ("[", "bytes", "string")


def _is_static(abi_type: AbiType) -> bool:
    text = str(abi_type)
    return text not in ("bytes", "string") and "[" not in text and not text.startswith("(")


@dataclass
class EventResolution:
    """A topic resolved to a signature, with the indexed positions inferred."""

    topic: str
    signature: Optional[str] = None
    types: tuple[AbiType, ...] = ()
    indexed: tuple[bool, ...] = ()
    candidates: int = 0
    verified: bool = False
    ambiguous: bool = False
    note: str = ""

    @property
    def indexed_mask(self) -> list[bool]:
        return list(self.indexed)


def _candidate_event_signatures(topic_hex: str, timeout: float, attempts: int = 4) -> list[str]:
    url = f"{EVENTS_API}?hex_signature=0x{topic_hex}"
    payload: dict = {}
    last: Exception | None = None
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8", "replace"))
            break
        except urllib.error.HTTPError as error:
            last = error
            if error.code not in (429, 500, 502, 503, 504):
                raise
            time.sleep(1.5 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last = error
            time.sleep(0.5 * (attempt + 1))
    else:
        raise last if last is not None else RuntimeError("4byte event lookup failed")
    results = sorted(payload.get("results") or [], key=lambda item: item.get("id") or 0)
    return [str(item.get("text_signature") or "") for item in results if item.get("text_signature")]


def infer_indexed(types: list[AbiType], indexed_count: int, data: bytes) -> list[list[bool]]:
    """Which argument positions could be indexed, given the log's data.

    The directory stores the signature but not which arguments the contract
    marked ``indexed``. That can be recovered from the log: indexed arguments
    are removed from ``data``, so a mask is consistent only if the remaining
    arguments decode from ``data`` and re-encode to exactly those bytes. More
    than one mask can be consistent (a log of all-address arguments is the usual
    case), which is why the caller is told when the answer is ambiguous.
    """
    n = len(types)
    masks: list[list[bool]] = []
    if indexed_count < 0 or indexed_count > n:
        return masks
    for combo in itertools.combinations(range(n), indexed_count):
        chosen = set(combo)
        if any(not _is_static(types[index]) for index in chosen):
            continue
        remaining = [abi_type for index, abi_type in enumerate(types) if index not in chosen]
        try:
            if remaining:
                values = decode(remaining, data)
                if encode(remaining, values) != data:
                    continue
            elif data:
                continue
        except (AbiError, ValueError, TypeError, OverflowError):
            continue
        masks.append([index in chosen for index in range(n)])
    return masks


class EventResolver:
    """Resolve unknown log topics, inferring which arguments were indexed."""

    def __init__(self, timeout: float = 20.0, max_candidates: int = 20):
        self.timeout = timeout
        self.max_candidates = max_candidates
        self.cache: dict[tuple[str, int], EventResolution] = {}
        self.lookups = 0
        self.errors = 0

    def resolve(self, topic: str, indexed_count: int, data: bytes) -> EventResolution:
        topic = topic.lower().removeprefix("0x")
        key = (topic, indexed_count)
        if key in self.cache:
            cached = self.cache[key]
            return cached
        try:
            signatures = _candidate_event_signatures(topic, self.timeout)
            self.lookups += 1
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as error:
            self.errors += 1
            resolution = EventResolution(topic=topic, note=f"lookup failed: {error}")
            self.cache[key] = resolution
            return resolution
        best = EventResolution(topic=topic, candidates=len(signatures))
        ambiguous: Optional[EventResolution] = None
        for signature in signatures[: self.max_candidates]:
            try:
                name, types = parse_signature(signature)
            except AbiError:
                continue
            masks = infer_indexed(list(types), indexed_count, data)
            if not masks:
                continue
            candidate = EventResolution(
                topic=topic,
                signature=canonical_signature(name, types),
                types=tuple(types),
                indexed=tuple(masks[0]),
                candidates=len(signatures),
                verified=len(masks) == 1,
                ambiguous=len(masks) > 1,
                note="" if len(masks) == 1 else f"{len(masks)} argument positions fit the data",
            )
            if len(masks) == 1:
                best = candidate
                break
            if ambiguous is None:
                ambiguous = candidate
        if best.signature is None and ambiguous is not None:
            best = ambiguous
        if best.signature is None and signatures:
            best.note = f"{len(signatures)} candidate signatures, none fit this log"
        self.cache[key] = best
        return best

    def as_dict(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for (topic, indexed_count), resolution in sorted(self.cache.items()):
            out[f"{topic}:{indexed_count}"] = {
                "topic": topic,
                "indexed_count": indexed_count,
                "signature": resolution.signature,
                "indexed": list(resolution.indexed),
                "candidates": resolution.candidates,
                "verified": resolution.verified,
                "ambiguous": resolution.ambiguous,
                "note": resolution.note,
            }
        return out
