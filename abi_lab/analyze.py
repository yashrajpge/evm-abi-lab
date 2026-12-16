"""Measuring a recorded sample of real blocks.

Everything here runs offline on a sample recorded by ``tools/record_sample.py``.
The point is to hold the decoder against the chain rather than against fixtures:
for every transaction, decode the calldata, re-encode what came back, and check
it reproduces the original bytes; price the calldata at the EIP-2028 rates and
check the result against the gas the transaction actually used; decode every log
and count what the registry could not name.

The report keeps the misses: unknown selectors with their counts, topics with no
known event, transactions whose bytes did not survive the round trip.
"""

from __future__ import annotations

import json
import statistics
from dataclasses import dataclass, field
from typing import Any, Optional

from .abi import AbiError, decode, encode, parse_signature
from .events import EventRegistry, entry_from
from .gas import intrinsic_gas, report as gas_report
from .selectors import Registry


def load_sample(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _to_int(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    return int(value)


def _input_bytes(transaction: dict) -> bytes:
    raw = str(transaction.get("input") or "0x").removeprefix("0x")
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return b""


@dataclass
class CallStat:
    selector: str
    signature: Optional[str]
    count: int = 0
    gas: list[int] = field(default_factory=list)

    @property
    def median_gas(self) -> int:
        return int(statistics.median(self.gas)) if self.gas else 0


def analyze_sample(sample: dict, registry: Registry, events: EventRegistry) -> dict:
    resolved = sample.get("resolved_selectors") or {}
    resolved_events = sample.get("resolved_events") or {}
    blocks = sample.get("blocks") or []

    totals = {
        "blocks": len(blocks),
        "transactions": 0,
        "with_calldata": 0,
        "contract_creations": 0,
        "receipts": 0,
    }
    decode_counts = {"registry": 0, "resolved": 0, "unknown_selector": 0, "decode_failed": 0}
    resolution_counts = {"verified": 0, "trivial": 0, "unresolved": 0}
    reencode = {"checked": 0, "mismatched": 0, "trailing": 0, "other": 0, "examples": []}
    gas_check = {"with_receipt": 0, "intrinsic_violations": 0, "violation_examples": [], "shares": []}
    exact_base_transfers = 0

    log_counts = {
        "total": 0,
        "decoded": 0,
        "resolved": 0,
        "resolved_ambiguous": 0,
        "unknown_topic": 0,
        "decode_failed": 0,
        "ambiguous_shape": 0,
    }
    event_counts: dict[str, int] = {}
    unknown_topics: dict[str, int] = {}
    unknown_selectors: dict[str, int] = {}
    calls: dict[str, CallStat] = {}

    for block in blocks:
        receipts = block.get("receipts") or {}
        for transaction in block.get("transactions") or []:
            totals["transactions"] += 1
            calldata = _input_bytes(transaction)
            receipt = receipts.get(transaction.get("hash") or "")
            gas_used = _to_int(receipt.get("gas_used")) if isinstance(receipt, dict) else 0
            if isinstance(receipt, dict):
                gas_check["with_receipt"] += 1
                totals["receipts"] += 1

            if not calldata:
                if transaction.get("to") is None:
                    totals["contract_creations"] += 1
                if gas_used == 21000:
                    exact_base_transfers += 1
                continue
            totals["with_calldata"] += 1

            selector = calldata[:4].hex()
            types: Optional[list] = None
            args: Optional[list] = None
            signature: Optional[str] = None

            entry = registry.lookup(selector) if len(calldata) >= 4 else None
            if entry is not None:
                try:
                    args = registry.decode(calldata).args
                    types = list(entry.types)
                    signature = entry.signature
                    decode_counts["registry"] += 1
                except AbiError:
                    decode_counts["decode_failed"] += 1
            elif len(calldata) >= 4:
                record = resolved.get(selector)
                if record and record.get("verified") and record.get("signature"):
                    try:
                        _name, parsed = parse_signature(record["signature"])
                        args = decode(parsed, calldata[4:])
                        types = list(parsed)
                        signature = record["signature"]
                        decode_counts["resolved"] += 1
                        resolution_counts["trivial" if record.get("trivial") else "verified"] += 1
                    except (AbiError, ValueError):
                        decode_counts["decode_failed"] += 1
                        resolution_counts["unresolved"] += 1
                else:
                    decode_counts["unknown_selector"] += 1
                    resolution_counts["unresolved"] += 1
                    unknown_selectors[selector] = unknown_selectors.get(selector, 0) + 1

            if types is not None and args is not None:
                reencode["checked"] += 1
                try:
                    reencoded = encode(types, args)
                except (AbiError, ValueError, TypeError, OverflowError):
                    reencoded = None
                if reencoded != calldata[4:]:
                    reencode["mismatched"] += 1
                    trailing = bool(reencoded is not None and calldata[4:].startswith(reencoded))
                    reencode["trailing" if trailing else "other"] += 1
                    if len(reencode["examples"]) < 5:
                        reencode["examples"].append(
                            {
                                "tx": transaction.get("hash"),
                                "signature": signature,
                                "calldata_bytes": len(calldata),
                                "argument_bytes": len(reencoded) if reencoded is not None else None,
                                "trailing": trailing,
                            }
                        )
                stat = calls.setdefault(selector, CallStat(selector=selector, signature=signature))
                stat.count += 1
                if gas_used:
                    stat.gas.append(gas_used)

            if gas_used:
                intrinsic = intrinsic_gas(calldata, creates_contract=transaction.get("to") is None)
                if intrinsic > gas_used:
                    gas_check["intrinsic_violations"] += 1
                    if len(gas_check["violation_examples"]) < 5:
                        gas_check["violation_examples"].append(
                            {"tx": transaction.get("hash"), "intrinsic": intrinsic, "gas_used": gas_used}
                        )
                calldata_gas = gas_report(calldata).calldata_gas
                if gas_used > 0:
                    gas_check["shares"].append(calldata_gas / gas_used)

            for log in (receipt.get("logs") if isinstance(receipt, dict) else None) or []:
                log_counts["total"] += 1
                decoded_log = events.decode(log)
                if decoded_log.known:
                    log_counts["decoded"] += 1
                    event_counts[decoded_log.entry.signature] = event_counts.get(decoded_log.entry.signature, 0) + 1
                    continue
                record = None
                if decoded_log.entry is None:
                    key = f"{decoded_log.topic}:{len(decoded_log.topics) - 1}"
                    record = resolved_events.get(key)
                if record and record.get("signature"):
                    entry = entry_from(record["signature"], record.get("indexed") or [])
                    decoded_resolved = events.decode_with(log, entry)
                    if decoded_resolved.known:
                        log_counts["resolved"] += 1
                        if record.get("ambiguous"):
                            log_counts["resolved_ambiguous"] += 1
                        signature = decoded_resolved.entry.signature
                        event_counts[signature] = event_counts.get(signature, 0) + 1
                        continue
                if decoded_log.entry is None and decoded_log.error is None:
                    log_counts["unknown_topic"] += 1
                    unknown_topics[decoded_log.topic] = unknown_topics.get(decoded_log.topic, 0) + 1
                else:
                    log_counts["decode_failed"] += 1
                    if decoded_log.candidates > 1:
                        log_counts["ambiguous_shape"] += 1

    shares = gas_check.pop("shares")
    gas_summary = {
        "with_receipt": gas_check["with_receipt"],
        "intrinsic_violations": gas_check["intrinsic_violations"],
        "violation_examples": gas_check["violation_examples"],
        "median_calldata_share": round(statistics.median(shares), 4) if shares else 0.0,
        "mean_calldata_share": round(statistics.fmean(shares), 4) if shares else 0.0,
        "p90_calldata_share": round(sorted(shares)[int(len(shares) * 0.9)], 4) if shares else 0.0,
        "exact_base_transfers": exact_base_transfers,
    }

    top_calls = sorted(calls.values(), key=lambda stat: stat.count, reverse=True)[:15]
    return {
        "chain_id": sample.get("chain_id"),
        "recorded_at": sample.get("recorded_at"),
        "endpoint": sample.get("endpoint"),
        "block_numbers": [block.get("number") for block in blocks],
        "totals": totals,
        "decode": decode_counts,
        "resolution": resolution_counts,
        "reencode": reencode,
        "gas": gas_summary,
        "logs": log_counts,
        "top_events": sorted(event_counts.items(), key=lambda item: item[1], reverse=True)[:12],
        "top_unknown_topics": sorted(unknown_topics.items(), key=lambda item: item[1], reverse=True)[:10],
        "top_unknown_selectors": sorted(unknown_selectors.items(), key=lambda item: item[1], reverse=True)[:10],
        "top_calls": [
            {
                "selector": "0x" + stat.selector,
                "signature": stat.signature,
                "count": stat.count,
                "median_gas": stat.median_gas,
            }
            for stat in top_calls
        ],
    }


def render_report(report: dict) -> str:
    totals = report["totals"]
    decode = report["decode"]
    gas = report["gas"]
    logs = report["logs"]
    lines: list[str] = []
    lines.append(f"blocks {report['block_numbers']}  recorded {report['recorded_at']}")
    lines.append("")
    lines.append(f"transactions            {totals['transactions']}")
    lines.append(f"  with calldata         {totals['with_calldata']}")
    lines.append(f"  contract creations    {totals['contract_creations']}")
    lines.append(f"  receipts available    {totals['receipts']}")
    decoded_total = decode["registry"] + decode["resolved"]
    share = f"{decoded_total / totals['with_calldata']:.1%}" if totals["with_calldata"] else "n/a"
    lines.append("")
    lines.append(f"calldata decoded        {decoded_total} of {totals['with_calldata']}  ({share})")
    lines.append(f"  from the registry     {decode['registry']}")
    lines.append(f"  resolved via 4byte    {decode['resolved']}")
    lines.append(f"  unknown selector      {decode['unknown_selector']}")
    lines.append(f"  decode failed         {decode['decode_failed']}")
    lines.append("")
    lines.append(f"re-encode check         {report['reencode']['checked'] - report['reencode']['mismatched']}"
                 f" of {report['reencode']['checked']} reproduced the original calldata")
    if report["reencode"]["mismatched"]:
        lines.append(f"  of which              {report['reencode']['trailing']} carried extra bytes after the arguments,"
                     f" {report['reencode']['other']} differed some other way")
    lines.append(f"intrinsic gas check     {gas['with_receipt'] - gas['intrinsic_violations']}"
                 f" of {gas['with_receipt']} transactions used at least their intrinsic gas")
    lines.append(f"calldata share of gas   median {gas['median_calldata_share']:.1%}, mean {gas['mean_calldata_share']:.1%},"
                 f" p90 {gas['p90_calldata_share']:.1%}")
    lines.append(f"bare 21,000 transfers   {gas['exact_base_transfers']}")
    lines.append("")
    lines.append(f"logs                    {logs['total']}")
    log_total = logs["decoded"] + logs["resolved"]
    if logs["total"]:
        lines.append(f"  decoded               {log_total}  ({log_total / logs['total']:.1%})")
    lines.append(f"  from the registry     {logs['decoded']}")
    lines.append(f"  resolved via 4byte    {logs['resolved']} (indexed positions inferred, {logs['resolved_ambiguous']} ambiguous)")
    lines.append(f"  unknown topic         {logs['unknown_topic']}")
    lines.append(f"  decode failed         {logs['decode_failed']} (ambiguous shape {logs['ambiguous_shape']})")
    if report["top_events"]:
        lines.append("")
        lines.append("most common decoded events")
        for signature, count in report["top_events"]:
            lines.append(f"  {count:5d}  {signature}")
    if report["top_calls"]:
        lines.append("")
        lines.append("most common calls, with the median gas used")
        for item in report["top_calls"]:
            signature = item["signature"] or item["selector"]
            lines.append(f"  {item['count']:5d}  {item['median_gas']:>8d} gas  {signature}")
    if report["top_unknown_selectors"]:
        lines.append("")
        lines.append("selectors that stayed unknown")
        for selector, count in report["top_unknown_selectors"]:
            lines.append(f"  {count:5d}  0x{selector}")
    if report["top_unknown_topics"]:
        lines.append("")
        lines.append("topics with no known event")
        for topic, count in report["top_unknown_topics"]:
            lines.append(f"  {count:5d}  0x{topic}")
    return "\n".join(lines)
