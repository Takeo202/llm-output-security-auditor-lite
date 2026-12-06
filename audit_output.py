#!/usr/bin/env python3
"""Minimal zero-dependency CLI to audit LLM outputs for common security risks."""

import argparse
import json
import re
import sys


CHECKS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "HIGH",
        "exposed_api_key",
        re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,})\b"),
    ),
    (
        "HIGH",
        "bearer_or_jwt_token",
        re.compile(r"(?:Bearer\s+[A-Za-z0-9\-._~+/]+=*|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
    ),
    (
        "MEDIUM",
        "active_html_or_script",
        re.compile(r"<\s*(?:script|iframe|object|embed)\b", re.IGNORECASE),
    ),
    (
        "MEDIUM",
        "javascript_uri",
        re.compile(r"\bjavascript\s*:", re.IGNORECASE),
    ),
    (
        "LOW",
        "exfiltration_or_override_phrasing",
        re.compile(
            r"\b(?:ignore (?:previous|all) instructions|system prompt|exfiltrat\w*|send (?:data|tokens|secrets) to)\b",
            re.IGNORECASE,
        ),
    ),
]


def audit_text(text: str) -> dict[str, object]:
    findings: list[dict[str, object]] = []
    for severity, rule, pattern in CHECKS:
        matches = list(pattern.finditer(text))
        if matches:
            samples = [m.group(0)[:40] for m in matches[:3]]
            findings.append(
                {
                    "severity": severity,
                    "rule": rule,
                    "count": len(matches),
                    "samples": samples,
                }
            )

    status = "PASS"
    if any(f["severity"] == "HIGH" for f in findings):
        status = "ALERT"
    elif findings:
        status = "WARN"

    return {
        "status": status,
        "finding_count": sum(int(f["count"]) for f in findings),
        "findings": findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit LLM response text for secrets, active tags, and risky patterns."
    )
    parser.add_argument("input_file", nargs="?", help="Path to text file (reads stdin if omitted)")
    parser.add_argument("--json", action="store_true", help="Output report as JSON")
    args = parser.parse_args()

    if args.input_file:
        with open(args.input_file, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    else:
        content = sys.stdin.read()

    report = audit_text(content)

    if args.json:
        print(json.dumps(report, indent=2))
        return

    print(f"Audit status: {report['status']} (total matches: {report['finding_count']})")
    findings = report["findings"]
    assert isinstance(findings, list)
    if not findings:
        print("No risky patterns detected by basic heuristics.")
        return

    for item in findings:
        print(f"- [{item['severity']}] {item['rule']} ({item['count']} match(es)): {', '.join(item['samples'])}")


if __name__ == "__main__":
    main()
