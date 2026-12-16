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
from .analyze import analyze_sample, render_report
from .events import EventRegistry
from .gas import report as gas_report
from .keccak import keccak256
from .rpc import Rpc, RpcError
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


def _cmd_events(args: argparse.Namespace) -> int:
    registry = EventRegistry.load()
    entries = [entry for entry in registry if args.category is None or entry.category == args.category]
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "topic": "0x" + entry.topic,
                        "signature": entry.signature,
                        "category": entry.category,
                        "indexed": list(entry.indexed),
                    }
                    for entry in entries
                ],
                indent=2,
            )
        )
        return 0
    width = max((len(entry.signature) for entry in entries), default=0)
    for entry in sorted(entries, key=lambda item: (item.category, item.signature)):
        print(f"0x{entry.topic[:12]}...  {entry.signature.ljust(width)}  {entry.indexed_count} indexed  {entry.category}")
    print(f"\n{len(entries)} events", file=sys.stderr)
    return 0


def _cmd_tx(args: argparse.Namespace) -> int:
    """Read one transaction from a public endpoint and decode it."""
    rpc = Rpc(endpoints=(args.rpc,) if args.rpc else None)
    transaction = rpc.get_transaction(args.hash)
    if transaction is None:
        print(f"error: transaction {args.hash} not found", file=sys.stderr)
        return 2
    receipt = rpc.get_receipt(args.hash)
    registry = Registry.load()
    events = EventRegistry.load()
    calldata = _parse_calldata(str(transaction.get("input") or "0x"))
    call = registry.decode(calldata) if len(calldata) >= 4 else None
    resolution = None
    if call is not None and not call.known and args.resolve:
        from .resolve import Resolver

        resolution = Resolver().resolve(calldata)
    payload = {
        "hash": transaction.get("hash"),
        "block": int(str(transaction.get("blockNumber") or "0x0"), 16),
        "from": transaction.get("from"),
        "to": transaction.get("to"),
        "value_wei": int(str(transaction.get("value") or "0x0"), 16),
        "gas_used": int(str((receipt or {}).get("gasUsed") or "0x0"), 16),
        "status": (receipt or {}).get("status"),
        "calldata_bytes": len(calldata),
        "call": registry.to_json(call) if call is not None else None,
        "resolved": (
            {
                "signature": resolution.signature,
                "candidates": resolution.candidates,
                "verified": resolution.verified,
                "note": resolution.note,
            }
            if resolution is not None
            else None
        ),
        "logs": [
            {
                "event": (decoded.entry.signature if decoded.entry else None),
                "address": decoded.address,
                "topic": "0x" + decoded.topic if decoded.topic else None,
            }
            for decoded in (events.decode(log) for log in (receipt or {}).get("logs") or [])
        ],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"transaction {payload['hash']}")
    print(f"  block    {payload['block']}")
    print(f"  from     {payload['from']}")
    print(f"  to       {payload['to']}")
    print(f"  value    {payload['value_wei']} wei")
    print(f"  gas used {payload['gas_used']}  status {payload['status']}")
    print("")
    if call is None:
        print("no calldata: a plain value transfer")
    else:
        print(call.render())
        if resolution is not None:
            print("")
            print(f"4byte: {resolution.signature or 'no signature fits these bytes'}"
                  f" ({resolution.candidates} candidates)")
    logs = payload["logs"]
    if logs:
        print("")
        print(f"{len(logs)} logs")
        for log in logs:
            print(f"  {log['event'] or 'unknown topic ' + str(log['topic'])}  at {log['address']}")
    return 0


def _cmd_block(args: argparse.Namespace) -> int:
    """Fetch a block, its receipts and its logs, then run the same analysis."""
    rpc = Rpc(endpoints=(args.rpc,) if args.rpc else None)
    number = rpc.block_number() if args.number == "latest" else int(args.number)
    block = rpc.get_block(number, full_transactions=True)
    transactions = block.get("transactions") or []
    if args.limit:
        transactions = transactions[: args.limit]
    hashes = [item["hash"] for item in transactions]
    receipts = rpc.get_receipts(hashes)
    receipt_map = {}
    for tx_hash, receipt in zip(hashes, receipts):
        if isinstance(receipt, dict):
            receipt_map[tx_hash] = {
                "gas_used": receipt.get("gasUsed"),
                "status": receipt.get("status"),
                "logs": [
                    {"address": log.get("address"), "topics": log.get("topics"), "data": log.get("data")}
                    for log in receipt.get("logs") or []
                ],
            }
    sample = {
        "chain_id": rpc.chain_id(),
        "recorded_at": "live",
        "endpoint": rpc.endpoint,
        "blocks": [
            {
                "number": int(block["number"], 16),
                "timestamp": int(block["timestamp"], 16),
                "gas_limit": int(block["gasLimit"], 16),
                "gas_used": int(block["gasUsed"], 16),
                "transactions": [
                    {key: item.get(key) for key in ("hash", "from", "to", "value", "gas", "input", "type")}
                    for item in transactions
                ],
                "receipts": receipt_map,
            }
        ],
        "resolved_selectors": {},
        "resolved_events": {},
    }
    report = analyze_sample(sample, Registry.load(), EventRegistry.load())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_report(report))
    return 0


def _cmd_sample(args: argparse.Namespace) -> int:
    from .analyze import load_sample

    sample = load_sample(args.sample)
    report = analyze_sample(sample, Registry.load(), EventRegistry.load())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_report(report))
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

    events = subparsers.add_parser("events", help="list the known event signatures")
    events.add_argument("--category")
    events.add_argument("--json", action="store_true")
    events.set_defaults(func=_cmd_events)

    tx = subparsers.add_parser("tx", help="read a live transaction and decode it (public RPC, read-only)")
    tx.add_argument("hash")
    tx.add_argument("--rpc", help="endpoint to use instead of the public defaults")
    tx.add_argument("--resolve", action="store_true", help="look an unknown selector up on 4byte.directory")
    tx.add_argument("--json", action="store_true")
    tx.set_defaults(func=_cmd_tx)

    block = subparsers.add_parser("block", help="fetch a live block and decode every transaction in it")
    block.add_argument("number", help="block number, or 'latest'")
    block.add_argument("--rpc", help="endpoint to use instead of the public defaults")
    block.add_argument("--limit", type=int, default=0, help="only the first N transactions")
    block.add_argument("--json", action="store_true")
    block.set_defaults(func=_cmd_block)

    sample = subparsers.add_parser("sample", help="run the analysis on a recorded sample, offline")
    sample.add_argument("--sample", default="data/chain_sample.json")
    sample.add_argument("--json", action="store_true")
    sample.set_defaults(func=_cmd_sample)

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
    except RpcError as error:
        print(f"error: {error}", file=sys.stderr)
        return 3
    except FileNotFoundError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
