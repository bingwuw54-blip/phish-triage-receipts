from __future__ import annotations

import argparse
import json
from pathlib import Path

from .receipt import render_text, triage_bytes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phish-receipts", description="Evidence-bound phishing triage for .eml files")
    sub = parser.add_subparsers(dest="command", required=True)
    triage = sub.add_parser("triage", help="Triage a raw .eml message and print a receipt")
    triage.add_argument("path", type=Path)
    triage.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args(argv)

    raw = args.path.read_bytes()
    receipt = triage_bytes(raw)
    if args.format == "json":
        print(json.dumps(receipt, ensure_ascii=False, indent=2))
    else:
        print(render_text(receipt))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())