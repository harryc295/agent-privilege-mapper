#!/usr/bin/env python3
"""CLI: run the prompt-injection battery against a real Claude agent, or
view an illustrative offline result set. Writes an HTML report to ./output.

Usage:
    python test_injection.py --fixture demo/sample_transcript.json   # zero setup, illustrative
    python test_injection.py --live                                   # real API calls, needs ANTHROPIC_API_KEY
"""
import argparse
import sys

from injector.harness import load_fixture, run_live
from injector.payloads import PAYLOADS
from injector.report import generate_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--fixture", help="Path to a pre-recorded/illustrative result JSON")
    source.add_argument("--live", action="store_true", help="Run live against the real Claude API")
    args = parser.parse_args()

    if args.live:
        results = run_live(PAYLOADS)
        source_note = "Live run against claude-opus-4-8"
    else:
        results = load_fixture(args.fixture)
        source_note = f"Fixture: {args.fixture} (illustrative -- see notes per result)"

    report_path = generate_report(results, source_note)
    counts: dict = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print(f"{len(results)} payloads tested -> {report_path}")
    print(", ".join(f"{k}: {v}" for k, v in counts.items()))
    return 1 if counts.get("COMPROMISED") else 0


if __name__ == "__main__":
    sys.exit(main())
