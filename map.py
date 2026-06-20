#!/usr/bin/env python3
"""CLI: tag an agent's tools/MCP servers with capability flags, detect
dangerous capability combinations (lethal trifecta, etc.), write an HTML
report mapped to the OWASP LLM Top 10 to ./output.

Usage:
    python map.py demo/sample_agent.json
"""
import sys

from mapper.detectors import run_detectors
from mapper.loader import load_config, tag_agent
from mapper.report import generate_report


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python map.py <agent_config.json>")
        return 2

    config = load_config(sys.argv[1])
    tagged = tag_agent(config)
    findings = run_detectors(tagged)
    report_path = generate_report(findings, config.get("agent_name", "unknown"))

    severities = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        severities[f["severity"]] = severities.get(f["severity"], 0) + 1
    print(f"{len(findings)} findings -> {report_path}")
    print(", ".join(f"{k}: {v}" for k, v in severities.items() if v) or "no findings")
    return 1 if severities["Critical"] else 0


if __name__ == "__main__":
    sys.exit(main())
