"""CLI: jwt-forensics inspect <token|file> [--format text|json] [--now EPOCH]"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import TokenReport, inspect


def render_text(r: TokenReport) -> str:
    lines = [f"jwt-forensics: {r.token_prefix} -> {len(r.findings)} finding(s)"]
    lines.append(f"  header: {json.dumps(r.header, ensure_ascii=False, sort_keys=True)}")
    lines.append(f"  payload: {json.dumps(r.payload, ensure_ascii=False, sort_keys=True)}")
    for f in r.findings:
        lines.append(f"  {f.severity:8} {f.code}: {f.detail}")
    for note in r.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="jwt-forensics")
    ap.add_argument("token", help="JWT string, or path to a file containing it")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--now", type=int, help="epoch seconds for time-claim evaluation (default: system time)")
    args = ap.parse_args(argv)

    token = args.token
    try:
        if os.path.isfile(token):
            with open(token, encoding="utf-8") as fh:
                token = fh.read().strip()
        report = inspect(token, now=args.now)
    except (OSError, ValueError) as exc:
        print(f"jwt-forensics: error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
