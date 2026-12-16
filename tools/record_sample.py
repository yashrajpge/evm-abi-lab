"""Record a sample of real blocks into a JSON fixture.

The fixture is what makes the measurements reproducible offline: it holds the
transactions, their receipts and logs, plus the selector resolutions looked up
once at record time. Re-record it with a different block range and the same
analysis runs against that.

    python3 tools/record_sample.py --blocks 2 --out data/chain_sample.json

Read-only: it uses eth_blockNumber, eth_getBlockByNumber and
eth_getTransactionReceipt against free public endpoints, and the public 4byte
directory for selectors the registry does not know. No key, no account.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from abi_lab.events import EventRegistry
from abi_lab.rpc import Rpc
from abi_lab.resolve import EventResolver, Resolver
from abi_lab.selectors import Registry

SLIM_TX_KEYS = ("hash", "from", "to", "value", "gas", "input", "type", "nonce")


def slim_transaction(transaction: dict) -> dict:
    return {key: transaction.get(key) for key in SLIM_TX_KEYS}


def slim_receipt(receipt: dict) -> dict:
    return {
        "gas_used": receipt.get("gasUsed"),
        "status": receipt.get("status"),
        "logs": [
            {"address": log.get("address"), "topics": log.get("topics"), "data": log.get("data")}
            for log in receipt.get("logs") or []
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Record real blocks into a fixture for offline analysis.")
    parser.add_argument("--blocks", type=int, default=2, help="how many recent blocks to record")
    parser.add_argument("--out", default="data/chain_sample.json")
    parser.add_argument("--endpoint", action="append", help="RPC endpoint (repeatable); defaults to the public list")
    parser.add_argument("--no-resolve", action="store_true", help="skip 4byte lookups")
    parser.add_argument("--workers", type=int, default=2, help="parallel 4byte lookups")
    args = parser.parse_args(argv)

    rpc = Rpc(endpoints=tuple(args.endpoint) if args.endpoint else None)
    head = rpc.block_number()
    numbers = [head - offset for offset in range(args.blocks - 1, -1, -1)]
    registry = Registry.load()
    events = EventRegistry.load()

    blocks: list[dict] = []
    unknown_selectors: dict[str, bytes] = {}
    unknown_topics: dict[tuple[str, int], bytes] = {}
    for number in numbers:
        block = rpc.get_block(number, full_transactions=True)
        transactions = [slim_transaction(item) for item in block.get("transactions") or []]
        hashes = [item["hash"] for item in transactions]
        receipts = rpc.get_receipts(hashes)
        receipt_map: dict[str, dict] = {}
        failed = 0
        for tx_hash, receipt in zip(hashes, receipts):
            if isinstance(receipt, dict):
                receipt_map[tx_hash] = slim_receipt(receipt)
            else:
                failed += 1
        for transaction in transactions:
            data = str(transaction.get("input") or "0x").removeprefix("0x")
            if len(data) >= 8:
                selector = data[:8]
                if registry.lookup(selector) is None and selector not in unknown_selectors:
                    unknown_selectors[selector] = bytes.fromhex(data)
        blocks.append(
            {
                "number": int(block["number"], 16),
                "timestamp": int(block["timestamp"], 16),
                "gas_limit": int(block["gasLimit"], 16),
                "gas_used": int(block["gasUsed"], 16),
                "transactions": transactions,
                "receipts": receipt_map,
            }
        )
        for receipt in receipt_map.values():
            for log in receipt["logs"]:
                topics = log.get("topics") or []
                if not topics:
                    continue
                decoded = events.decode(log)
                if decoded.entry is None and decoded.error is None:
                    key = (decoded.topic, len(topics) - 1)
                    if key not in unknown_topics:
                        unknown_topics[key] = decoded.data
        log_count = sum(len(item["logs"]) for item in receipt_map.values())
        print(
            f"block {number}: {len(transactions)} transactions, {len(receipt_map)} receipts,"
            f" {log_count} logs" + (f", {failed} receipt errors" if failed else ""),
            file=sys.stderr,
        )

    resolved: dict[str, dict] = {}
    if not args.no_resolve and unknown_selectors:
        resolver = Resolver(sleep=0.0)
        items = sorted(unknown_selectors.items())

        def look_up(item: tuple[str, bytes]) -> tuple[str, object]:
            selector, calldata = item
            return selector, resolver.resolve(calldata)

        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            for selector, resolution in pool.map(look_up, items):
                done += 1
                resolved[selector] = {
                    "signature": resolution.signature,
                    "candidates": resolution.candidates,
                    "verified": resolution.verified,
                    "trivial": resolution.trivial,
                    "note": resolution.note,
                }
                print(
                    f"  [{done}/{len(items)}] 0x{selector} -> {resolution.signature or 'unresolved'}"
                    f"{' (trivial)' if resolution.trivial else ''}",
                    file=sys.stderr,
                )
        print(f"4byte: {resolver.lookups} lookups, {resolver.errors} errors", file=sys.stderr)

    resolved_events: dict[str, dict] = {}
    if not args.no_resolve and unknown_topics:
        event_resolver = EventResolver()
        topics_items = sorted(unknown_topics.items())

        def look_up_topic(item: tuple[tuple[str, int], bytes]) -> tuple[tuple[str, int], object]:
            key, data = item
            return key, event_resolver.resolve(key[0], key[1], data)

        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            for key, resolution in pool.map(look_up_topic, topics_items):
                done += 1
                topic, indexed_count = key
                resolved_events[f"{topic}:{indexed_count}"] = {
                    "topic": topic,
                    "indexed_count": indexed_count,
                    "signature": resolution.signature,
                    "indexed": list(resolution.indexed),
                    "candidates": resolution.candidates,
                    "verified": resolution.verified,
                    "ambiguous": resolution.ambiguous,
                    "note": resolution.note,
                }
                print(
                    f"  topic [{done}/{len(topics_items)}] 0x{topic[:8]} -> {resolution.signature or 'unresolved'}"
                    f"{' (ambiguous mask)' if resolution.ambiguous else ''}",
                    file=sys.stderr,
                )
        print(f"4byte events: {event_resolver.lookups} lookups, {event_resolver.errors} errors", file=sys.stderr)

    sample = {
        "chain_id": rpc.chain_id(),
        "recorded_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endpoint": rpc.endpoints[0],
        "blocks": blocks,
        "resolved_selectors": resolved,
        "resolved_events": resolved_events,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sample, indent=1), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size / 1e6:.2f} MB)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
