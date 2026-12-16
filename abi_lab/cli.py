"""Command line interface for abi_lab."""

from __future__ import annotations

import argparse
import json
import sys

from .abi import (
    AbiError,
    canonical_signature,
    encode,
    encode_call,
    format_value,
    parse_signature,
    parse_type,
    to_json_value,
)
from .gas import report as gas_report
from .keccak import keccak256
from .selectors import Registry, selector_of


def _parse_calldata(text: str) -> bytes:
    cleaned = text.strip().replace(" ", "").replace("\n", "")
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) % 2 != 0:
        raise AbiError("hex input has an odd number of digits")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as error:
        raise AbiError(f"not valid hex: {error}") from error


def _cmd_keccak(args: argparse.Namespace) -> int:
    payload = _parse_calldata(args.value) if args.hex else args.value.encode("utf-8")
    print("0x" + keccak256(payload).hex())
    return 0


def _cmd_selector(args: argparse.Namespace) -> int:
    name, types = parse_signature(args.signature)
    print("0x" + selector_of(args.signature))
    print(f"canonical signature: {canonical_signature(name, types)}", file=sys.stderr)
    return 0


def _cmd_encode(args: argparse.Namespace) -> int:
    name, types = parse_signature(args.signature)
    values = json.loads(args.args)
    if not isinstance(values, list):
        raise AbiError("--args must be a JSON array")
    body = encode(types, values)
    if args.no_selector:
        print("0x" + body.hex())
    else:
        print("0x" + (encode_call(args.signature, values)).hex())
    if args.verbose:
        print(f"signature: {canonical_signature(name, types)}", file=sys.stderr)
        print(f"selector:  0x{selector_of(args.signature)}", file=sys.stderr)
        print(f"arguments: {len(body)} bytes, {len(body) // 32} words", file=sys.stderr)
    return 0


def _cmd_decode(args: argparse.Namespace) -> int:
    registry = Registry.load()
    call = registry.decode(_parse_calldata(args.calldata))
    if args.json:
        print(json.dumps(registry.to_json(call), indent=2))
    else:
        print(call.render())
    return 0


def _cmd_gas(args: argparse.Namespace) -> int:
    report = gas_report(_parse_calldata(args.calldata), creates_contract=args.create)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
        return 0
    print(f"bytes          {report.total_bytes}")
    print(f"zero bytes     {report.zero_bytes} ({report.zero_share:.1%})")
    print(f"non-zero bytes {report.nonzero_bytes}")
    print(f"calldata gas   {report.calldata_gas} ({report.gas_per_byte:.2f} per byte)")
    print(f"intrinsic gas  {report.intrinsic_gas}")
    return 0


def _cmd_registry(args: argparse.Namespace) -> int:
    registry = Registry.load()
    entries = [entry for entry in registry if args.category is None or entry.category == args.category]
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "selector": "0x" + entry.selector,
                        "signature": entry.signature,
                        "category": entry.category,
                        "note": entry.note,
                    }
                    for entry in entries
                ],
                indent=2,
            )
        )
        return 0
    width = max((len(entry.signature) for entry in entries), default=0)
    for entry in sorted(entries, key=lambda item: (item.category, item.signature)):
        print(f"0x{entry.selector}  {entry.signature.ljust(width)}  {entry.category}")
    print(f"\n{len(entries)} entries", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="abi_lab",
        description="Keccak-256, ABI encoding/decoding, selector lookup and calldata gas, offline.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    keccak = subparsers.add_parser("keccak", help="Keccak-256 hash of text or hex bytes")
    keccak.add_argument("value")
    keccak.add_argument("--hex", action="store_true", help="treat the value as hex bytes")
    keccak.set_defaults(func=_cmd_keccak)

    selector = subparsers.add_parser("selector", help="4-byte selector for a signature")
    selector.add_argument("signature")
    selector.set_defaults(func=_cmd_selector)

    encode_cmd = subparsers.add_parser("encode", help="encode a call from a signature and JSON arguments")
    encode_cmd.add_argument("signature")
    encode_cmd.add_argument("--args", default="[]", help="JSON array of argument values")
    encode_cmd.add_argument("--no-selector", action="store_true", help="omit the 4-byte selector")
    encode_cmd.add_argument("--verbose", action="store_true")
    encode_cmd.set_defaults(func=_cmd_encode)

    decode = subparsers.add_parser("decode", help="decode calldata against the selector registry")
    decode.add_argument("calldata")
    decode.add_argument("--json", action="store_true")
    decode.set_defaults(func=_cmd_decode)

    gas = subparsers.add_parser("gas", help="calldata and intrinsic gas for a payload")
    gas.add_argument("calldata")
    gas.add_argument("--create", action="store_true", help="count the payload as a contract creation")
    gas.add_argument("--json", action="store_true")
    gas.set_defaults(func=_cmd_gas)

    registry = subparsers.add_parser("registry", help="list the known selectors")
    registry.add_argument("--category")
    registry.add_argument("--json", action="store_true")
    registry.set_defaults(func=_cmd_registry)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AbiError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as error:
        print(f"error: --args is not valid JSON ({error})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
