"""Command line entry point for tfplanvet."""

from __future__ import annotations

import argparse
import sys
from typing import List

from .plan import PlanError, load_plan
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tfplanvet",
        description=(
            "Static review of a Terraform plan JSON: destructive changes, public "
            "ingress, wildcard IAM, unencrypted storage and secrets in the plan."
        ),
    )
    parser.add_argument("plan", nargs="?", help="plan JSON from `terraform show -json tfplan`")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<34} {RULE_SEVERITY[rule]}")
        return 0

    if not args.plan:
        parser.error("the following arguments are required: plan")

    try:
        changes = load_plan(args.plan)
    except PlanError as exc:
        print(f"tfplanvet: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"tfplanvet: cannot read {args.plan}: {exc}", file=sys.stderr)
        return 2

    findings = analyse(changes)
    if args.format == "json":
        print(render_json(findings, len(changes)))
    else:
        print(render_text(findings, len(changes)))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
