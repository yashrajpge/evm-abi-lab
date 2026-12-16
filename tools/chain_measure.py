"""Run the block analysis on a recorded sample and print the numbers.

    python3 tools/chain_measure.py           # the committed sample
    python3 tools/chain_measure.py --json    # the same numbers, machine-readable

Offline: it reads data/chain_sample.json and makes no network calls.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from abi_lab.analyze import analyze_sample, load_sample, render_report
from abi_lab.events import EventRegistry
from abi_lab.selectors import Registry

DEFAULT_SAMPLE = Path(__file__).resolve().parent.parent / "data" / "chain_sample.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure a recorded block sample offline.")
    parser.add_argument("--sample", default=str(DEFAULT_SAMPLE))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    sample = load_sample(args.sample)
    report = analyze_sample(sample, Registry.load(), EventRegistry.load())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
