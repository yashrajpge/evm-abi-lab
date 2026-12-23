"""Solidity ABI type parsing, encoding and decoding.

Implements the contract ABI specification
(https://docs.soliditylang.org/en/latest/abi-spec.html): type parsing, the
head/tail encoding of static and dynamic values, and decoding back to Python
values.

Supported types: uint<M>, int<M>, address, bool, bytes<M>, bytes, string,
function, arrays T[] and T[k], and tuples (including nested and dynamic
tuples). A function value is 24 bytes, an address and a selector, encoded in
one right-padded word. Fixed point types (fixed/ufixed) are not supported and
raise :class:`AbiError`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Sequence, Tuple

WORD = 32


class AbiError(ValueError):
    """Raised when a type, value or encoded payload is not valid ABI."""


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AbiType:
    """A parsed ABI type.

    ``kind`` is one of uint, int, address, bool, bytes, string, function,
    array, tuple.
    ``size`` is the bit width for uint/int, the byte length for bytes<M>, and
    the element count for a fixed array (``None`` for a dynamic array).
    """

    kind: str
    size: Optional[int] = None
    inner: Optional["AbiType"] = None
    components: Tuple["AbiType", ...] = ()

    @property
    def is_dynamic(self) -> bool:
        if self.kind == "bytes":
            return self.size is None
        if self.kind == "string":
            return True
        if self.kind == "array":
            if self.size is None:
                return True
            return self.inner.is_dynamic
        if self.kind == "tuple":
            return any(component.is_dynamic for component in self.components)
        return False

    def __str__(self) -> str:
        if self.kind in ("uint", "int"):
            return f"{self.kind}{self.size}"
        if self.kind == "bytes":
            return "bytes" if self.size is None else f"bytes{self.size}"
        if self.kind in ("address", "bool", "string", "function"):
            return self.kind
        if self.kind == "array":
            suffix = "[]" if self.size is None else f"[{self.size}]"
            return f"{self.inner}{suffix}"
        if self.kind == "tuple":
            return "(" + ",".join(str(component) for component in self.components) + ")"
        return self.kind


def canonical_type(abi_type: AbiType) -> str:
    """Canonical (signature) form of a type, e.g. ``uint`` becomes ``uint256``."""
    return str(abi_type)


def split_top_level(text: str, separator: str = ",") -> list[str]:
    """Split on ``separator`` at bracket depth 0."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
            if depth < 0:
                raise AbiError(f"unbalanced brackets in {text!r}")
        if char == separator and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if depth != 0:
        raise AbiError(f"unbalanced brackets in {text!r}")
    parts.append("".join(current))
    return parts


_INT_RE = re.compile(r"^(u?int)(\d*)$")
_BYTES_RE = re.compile(r"^bytes(\d*)$")


def parse_type(text: str) -> AbiType:
    """Parse a single ABI type such as ``uint256`` or ``(address,uint256)[]``."""
    if not isinstance(text, str):
        raise AbiError(f"type must be a string, got {type(text).__name__}")
    stripped = text.strip()
    if not stripped:
        raise AbiError("empty type")
    node, rest = _parse_prefix(stripped)
    if rest.strip():
        raise AbiError(f"unexpected trailing text {rest.strip()!r} in type {text!r}")
    return node


def _parse_prefix(text: str) -> tuple[AbiType, str]:
    text = text.strip()
    if text.startswith("("):
        depth = 0
        end = -1
        for index, char in enumerate(text):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    end = index
                    break
        if end == -1:
            raise AbiError("unbalanced '(' in tuple type")
        inner = text[1:end]
        rest = text[end + 1 :]
        parts = [part.strip() for part in split_top_level(inner) if part.strip()]
        components = tuple(parse_type(part) for part in parts)
        return _apply_array_suffix(AbiType("tuple", components=components), rest)

    end = len(text)
    for index, char in enumerate(text):
        if char == "[":
            end = index
            break
    base = text[:end].strip()
    rest = text[end:]
    return _apply_array_suffix(_parse_elementary(base), rest)


def _apply_array_suffix(node: AbiType, rest: str) -> tuple[AbiType, str]:
    rest = rest.strip()
    while rest.startswith("["):
        close = rest.find("]")
        if close == -1:
            raise AbiError("unbalanced '[' in array type")
        size_text = rest[1:close].strip()
        if size_text == "":
            node = AbiType("array", size=None, inner=node)
        else:
            if not size_text.isdigit():
                raise AbiError(f"array length {size_text!r} is not a number")
            length = int(size_text)
            if length == 0:
                raise AbiError("zero-length fixed array is not a valid ABI type")
            node = AbiType("array", size=length, inner=node)
        rest = rest[close + 1 :].strip()
    return node, rest


def _parse_elementary(base: str) -> AbiType:
    if base in ("uint", "int"):
        return AbiType(base, size=256)
    match = _INT_RE.match(base)
    if match:
        bits = int(match.group(2))
        if bits < 8 or bits > 256 or bits % 8 != 0:
            raise AbiError(f"invalid integer width in {base!r}")
        return AbiType(match.group(1), size=bits)
    if base == "address":
        return AbiType("address", size=160)
    if base == "bool":
        return AbiType("bool")
    if base == "string":
        return AbiType("string")
    if base == "byte":
        return AbiType("bytes", size=1)
    match = _BYTES_RE.match(base)
    if match:
        if match.group(1) == "":
            return AbiType("bytes", size=None)
        length = int(match.group(1))
        if length < 1 or length > 32:
            raise AbiError(f"invalid fixed bytes length in {base!r}")
        return AbiType("bytes", size=length)
    if base in ("fixed", "ufixed") or base.startswith(("fixed", "ufixed")):
        raise AbiError("fixed point types are not supported")
    if base == "function":
        # A function value is bytes24 in the ABI: a 20-byte address and a 4-byte
        # selector, right-padded to one word. Solidity calls it "function"; the
        # canonical signature keeps that spelling rather than bytes24.
        return AbiType("function", size=24)
    if base == "tuple":
        raise AbiError("'tuple' is not valid inside a signature; write the components instead")
    raise AbiError(f"unknown ABI type {base!r}")


def parse_signature(signature: str) -> tuple[str, list[AbiType]]:
    """Split ``name(type,type)`` into its name and parsed argument types.

    Trailing parameter names are tolerated: ``transfer(address to, uint256 amount)``
    parses the same as ``transfer(address,uint256)``.
    """
    if not isinstance(signature, str):
        raise AbiError("signature must be a string")
    text = signature.strip()
    open_index = text.find("(")
    if open_index <= 0 or not text.endswith(")"):
        raise AbiError(f"{signature!r} is not a function signature")
    name = text[:open_index].strip()
    if not re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", name):
        raise AbiError(f"invalid function name {name!r}")
    inner = text[open_index + 1 : -1]
    types: list[AbiType] = []
    for part in split_top_level(inner):
        part = part.strip()
        if not part:
            continue
        types.append(parse_type(_strip_parameter_name(part)))
    return name, types


def _strip_parameter_name(part: str) -> str:
    if part.startswith("("):
        return part
    return re.sub(r"\s+[A-Za-z_$][A-Za-z0-9_$]*$", "", part)


def canonical_signature(name: str, types: Sequence[AbiType]) -> str:
    return f"{name}({','.join(canonical_type(t) for t in types)})"


def static_size(abi_type: AbiType) -> int:
    """Bytes a static type occupies in the head of an encoded sequence."""
    if abi_type.is_dynamic:
        raise AbiError(f"{abi_type} is dynamic and has no static size")
    if abi_type.kind == "array":
        return abi_type.size * static_size(abi_type.inner)
    if abi_type.kind == "tuple":
        return sum(static_size(component) for component in abi_type.components)
    return WORD



# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def encode(types: Sequence[AbiType], values: Sequence[Any]) -> bytes:
    """Encode ``values`` as the ABI argument block for ``types`` (no selector)."""
    return _encode_sequence(list(types), list(values))


def encode_call(signature: str, values: Sequence[Any], selector: Optional[bytes] = None) -> bytes:
    """Encode a full call: 4-byte selector followed by the argument block."""
    from .keccak import keccak256

    name, types = parse_signature(signature)
    if selector is None:
        selector = keccak256(canonical_signature(name, types).encode("utf-8"))[:4]
    if len(selector) != 4:
        raise AbiError("selector must be exactly 4 bytes")
    return selector + encode(types, values)


def _encode_sequence(types: list[AbiType], values: list[Any]) -> bytes:
    if len(types) != len(values):
        raise AbiError(f"expected {len(types)} values, got {len(values)}")
    head_size = sum(WORD if abi_type.is_dynamic else static_size(abi_type) for abi_type in types)
    heads: list[bytes] = []
    tails: list[bytes] = []
    tail_length = 0
    for abi_type, value in zip(types, values):
        if abi_type.is_dynamic:
            heads.append(_uint_word(head_size + tail_length, 256))
            blob = _encode_dynamic(abi_type, value)
            tails.append(blob)
            tail_length += len(blob)
        else:
            heads.append(_encode_static(abi_type, value))
    return b"".join(heads) + b"".join(tails)


def _encode_dynamic(abi_type: AbiType, value: Any) -> bytes:
    if abi_type.kind == "bytes":
        payload = _as_bytes(value)
        return _uint_word(len(payload), 256) + _pad_right(payload)
    if abi_type.kind == "string":
        payload = _as_bytes(value)
        return _uint_word(len(payload), 256) + _pad_right(payload)
    if abi_type.kind == "array":
        items = _as_sequence(value, abi_type)
        if abi_type.size is None:
            return _uint_word(len(items), 256) + _encode_sequence([abi_type.inner] * len(items), items)
        return _encode_sequence([abi_type.inner] * abi_type.size, items)
    if abi_type.kind == "tuple":
        items = _as_sequence(value, abi_type)
        return _encode_sequence(list(abi_type.components), items)
    raise AbiError(f"{abi_type} is not a dynamic type")


def _encode_static(abi_type: AbiType, value: Any) -> bytes:
    kind = abi_type.kind
    if kind == "uint":
        return _uint_word(_as_uint(value, abi_type), abi_type.size)
    if kind == "int":
        number = _as_int(value, abi_type)
        return (number & ((1 << 256) - 1)).to_bytes(WORD, "big")
    if kind == "address":
        return b"\x00" * 12 + _as_address(value)
    if kind == "bool":
        return _uint_word(1 if _as_bool(value) else 0, 8)
    if kind == "bytes":
        payload = _as_fixed_bytes(value, abi_type)
        return payload.ljust(WORD, b"\x00")
    if kind == "function":
        return _as_function(value).ljust(WORD, b"\x00")
    if kind == "array":
        items = _as_sequence(value, abi_type)
        return _encode_sequence([abi_type.inner] * abi_type.size, items)
    if kind == "tuple":
        items = _as_sequence(value, abi_type)
        return _encode_sequence(list(abi_type.components), items)
    raise AbiError(f"{abi_type} is not a static type")


def _uint_word(value: int, bits: int) -> bytes:
    if value < 0 or value >= (1 << bits):
        raise AbiError(f"{value} does not fit in uint{bits}")
    return value.to_bytes(WORD, "big")


def _pad_right(payload: bytes) -> bytes:
    remainder = len(payload) % WORD
    if remainder == 0:
        return payload
    return payload + b"\x00" * (WORD - remainder)


def _as_uint(value: Any, abi_type: AbiType) -> int:
    if isinstance(value, bool):
        raise AbiError(f"bool is not a valid {abi_type} value")
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError as error:
            raise AbiError(f"cannot read {value!r} as an integer") from error
    if not isinstance(value, int):
        raise AbiError(f"expected an integer for {abi_type}, got {type(value).__name__}")
    if value < 0 or value >= (1 << abi_type.size):
        raise AbiError(f"{value} is out of range for {abi_type}")
    return value


def _as_int(value: Any, abi_type: AbiType) -> int:
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError as error:
            raise AbiError(f"cannot read {value!r} as an integer") from error
    if isinstance(value, bool) or not isinstance(value, int):
        raise AbiError(f"expected an integer for {abi_type}, got {type(value).__name__}")
    limit = 1 << (abi_type.size - 1)
    if value < -limit or value >= limit:
        raise AbiError(f"{value} is out of range for {abi_type}")
    return value


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    raise AbiError(f"expected a boolean, got {value!r}")


def _as_address(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)) and len(value) == 20:
        return bytes(value)
    if isinstance(value, str):
        text = value[2:] if value.startswith(("0x", "0X")) else value
        if re.fullmatch(r"[0-9a-fA-F]{40}", text):
            return bytes.fromhex(text)
        raise AbiError(f"{value!r} is not a 20-byte address")
    if isinstance(value, int) and 0 <= value < (1 << 160):
        return value.to_bytes(20, "big")
    raise AbiError(f"cannot read {value!r} as an address")


def _as_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        if value.startswith(("0x", "0X")):
            try:
                return bytes.fromhex(value[2:])
            except ValueError as error:
                raise AbiError(f"{value!r} is not valid hex") from error
        return value.encode("utf-8")
    raise AbiError(f"expected bytes or a string, got {type(value).__name__}")


def _as_function(value: Any) -> bytes:
    """Read a function value: 24 bytes of address and selector, as bytes or hex."""
    if isinstance(value, (bytes, bytearray)) and len(value) == 24:
        return bytes(value)
    if isinstance(value, str):
        text = value[2:] if value.startswith(("0x", "0X")) else value
        if re.fullmatch(r"[0-9a-fA-F]{48}", text):
            return bytes.fromhex(text)
        raise AbiError(
            f"{value!r} is not a function value: expected 24 bytes, the 20-byte address "
            "followed by the 4-byte selector"
        )
    raise AbiError(f"cannot read {value!r} as a function value")


def _as_fixed_bytes(value: Any, abi_type: AbiType) -> bytes:
    payload = _as_bytes(value)
    if len(payload) != abi_type.size:
        raise AbiError(f"expected {abi_type.size} bytes for {abi_type}, got {len(payload)}")
    return payload


def _as_sequence(value: Any, abi_type: AbiType) -> list[Any]:
    if isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise AbiError(f"expected a list for {abi_type}, got {type(value).__name__}")
    if abi_type.kind == "tuple" and len(items) != len(abi_type.components):
        raise AbiError(f"expected {len(abi_type.components)} tuple items, got {len(items)}")
    if abi_type.kind == "array" and abi_type.size is not None and len(items) != abi_type.size:
        raise AbiError(f"expected {abi_type.size} array items, got {len(items)}")
    return items


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


def decode(types: Sequence[AbiType], data: bytes) -> list[Any]:
    """Decode an ABI argument block. Raises :class:`AbiError` on malformed data."""
    return _decode_sequence(list(types), bytes(data))


def _decode_sequence(types: list[AbiType], data: bytes) -> list[Any]:
    head_size = sum(WORD if abi_type.is_dynamic else static_size(abi_type) for abi_type in types)
    if len(data) < head_size:
        raise AbiError(f"data is {len(data)} bytes, needs at least {head_size} for {len(types)} values")
    out: list[Any] = []
    cursor = 0
    for abi_type in types:
        if abi_type.is_dynamic:
            slot = data[cursor : cursor + WORD]
            cursor += WORD
            offset = int.from_bytes(slot, "big")
            if offset > len(data):
                raise AbiError(f"offset {offset} points past the end of {len(data)} bytes")
            out.append(_decode_dynamic(abi_type, data[offset:]))
        else:
            size = static_size(abi_type)
            chunk = data[cursor : cursor + size]
            if len(chunk) < size:
                raise AbiError(f"data ends inside a {abi_type} value")
            cursor += size
            out.append(_decode_static(abi_type, chunk))
    return out


def _decode_dynamic(abi_type: AbiType, data: bytes) -> Any:
    if abi_type.kind in ("bytes", "string"):
        if len(data) < WORD:
            raise AbiError("dynamic value is missing its length word")
        length = int.from_bytes(data[:WORD], "big")
        body = data[WORD : WORD + length]
        if len(body) != length:
            raise AbiError(f"declared length {length} exceeds the {len(body)} bytes available")
        return body.decode("utf-8", errors="replace") if abi_type.kind == "string" else body
    if abi_type.kind == "array":
        if abi_type.size is None:
            if len(data) < WORD:
                raise AbiError("array is missing its length word")
            length = int.from_bytes(data[:WORD], "big")
            if length > 100_000:
                raise AbiError(f"array length {length} is implausible")
            return _decode_sequence([abi_type.inner] * length, data[WORD:])
        return _decode_sequence([abi_type.inner] * abi_type.size, data)
    if abi_type.kind == "tuple":
        return _decode_sequence(list(abi_type.components), data)
    raise AbiError(f"{abi_type} is not a dynamic type")


def _decode_static(abi_type: AbiType, word: bytes) -> Any:
    kind = abi_type.kind
    if kind == "uint":
        value = int.from_bytes(word, "big")
        if value >= (1 << abi_type.size):
            raise AbiError(f"word does not fit in {abi_type}")
        return value
    if kind == "int":
        value = int.from_bytes(word, "big")
        if value >= (1 << 255):
            value -= 1 << 256
        limit = 1 << (abi_type.size - 1)
        if not (-limit <= value < limit):
            raise AbiError(f"word does not fit in {abi_type}")
        return value
    if kind == "address":
        return "0x" + word[12:].hex()
    if kind == "bool":
        value = int.from_bytes(word, "big")
        if value not in (0, 1):
            raise AbiError(f"word {value} is not a valid bool")
        return bool(value)
    if kind == "bytes":
        return word[: abi_type.size]
    if kind == "function":
        return word[:24]
    if kind == "array":
        return _decode_sequence([abi_type.inner] * abi_type.size, word)
    if kind == "tuple":
        return _decode_sequence(list(abi_type.components), word)
    raise AbiError(f"{abi_type} is not a static type")


# ---------------------------------------------------------------------------
# Presentation
# ---------------------------------------------------------------------------


def format_value(abi_type: AbiType, value: Any) -> str:
    """Render a decoded value the way a block explorer would."""
    if abi_type.kind == "address":
        return str(value)
    if abi_type.kind in ("bytes", "string", "function"):
        if isinstance(value, bytes):
            return "0x" + value.hex()
        return repr(value)
    if abi_type.kind == "bool":
        return "true" if value else "false"
    if abi_type.kind == "array":
        return "[" + ", ".join(format_value(abi_type.inner, item) for item in value) + "]"
    if abi_type.kind == "tuple":
        return "(" + ", ".join(
            format_value(component, item) for component, item in zip(abi_type.components, value)
        ) + ")"
    return str(value)


def to_json_value(abi_type: AbiType, value: Any) -> Any:
    """Convert a decoded value into something ``json.dumps`` accepts."""
    if abi_type.kind == "address":
        return str(value)
    if abi_type.kind in ("bytes", "function"):
        return "0x" + value.hex()
    if abi_type.kind == "array":
        return [to_json_value(abi_type.inner, item) for item in value]
    if abi_type.kind == "tuple":
        return [to_json_value(component, item) for component, item in zip(abi_type.components, value)]
    return value


def iter_words(data: bytes) -> Iterable[bytes]:
    """Yield 32-byte words of ``data``, padding the final partial word."""
    for offset in range(0, len(data), WORD):
        chunk = data[offset : offset + WORD]
        yield chunk.ljust(WORD, b"\x00")
