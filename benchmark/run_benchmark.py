#!/usr/bin/env python3
"""Run the synthetic smoke-test corpus and write benchmark/results.json."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phish_receipts import triage_bytes  # noqa: E402


def main() -> int:
    manifest_path = ROOT / "benchmark" / "manifest.json"
    if not manifest_path.exists():
        from fixtures.generate_fixtures import build as build_fixtures

        build_fixtures()
    manifest = json.loads(manifest_path.read_text())
    rows = []
    tp = fp = fn = tn = 0
    for case in manifest["cases"]:
        raw = (ROOT / case["path"]).read_bytes()
        receipt = triage_bytes(raw)
        flagged = receipt["verdict"] != "likely_legitimate"
        positive = case["label"] == "phishing"
        if positive and flagged:
            tp += 1
        elif positive and not flagged:
            fn += 1
        elif not positive and flagged:
            fp += 1
        else:
            tn += 1
        rows.append(
            {
                "id": case["id"],
                "label": case["label"],
                "verdict": receipt["verdict"],
                "risk_score": receipt["risk_score"],
                "flagged": flagged,
                "signals": [s["rule"] for s in receipt["signals"]],
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / len(rows) if rows else 0.0

    results = {
        "corpus": manifest.get("corpus", "synthetic smoke tests"),
        "n": len(rows),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
        "rows": rows,
    }
    out = ROOT / "benchmark" / "results.json"
    out.write_text(json.dumps(results, indent=2) + "\n")
    print(f"{len(rows)} cases -> precision={precision:.3f} recall={recall:.3f} f1={f1:.3f} fpr={fpr:.3f} acc={accuracy:.3f}")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())