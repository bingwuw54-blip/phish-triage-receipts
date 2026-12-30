from __future__ import annotations

from .parser import ParsedEmail, parse_email
from .rules import THRESHOLDS, Signal, evaluate, verdict_for

SCHEMA = "phish-triage-receipt/1.0"
TOOL = "phish-triage-receipts 0.1.0"


def build_receipt(parsed: ParsedEmail) -> dict:
    signals = evaluate(parsed)
    verdict, score = verdict_for(signals)
    notes: list[str] = []
    if not parsed.auth_results:
        notes.append("No Authentication-Results header present; SPF/DKIM/DMARC were not evaluated.")
    if not parsed.from_addr:
        notes.append("No parseable From address present.")
    if not parsed.urls:
        notes.append("No HTTP(S) URLs extracted from the message.")
    return {
        "schema": SCHEMA,
        "tool": TOOL,
        "message": {
            "message_id": parsed.message_id,
            "subject": parsed.subject,
            "from": parsed.from_header,
            "from_addr": parsed.from_addr,
            "reply_to": parsed.reply_to_addr,
            "return_path": parsed.return_path,
            "date": parsed.date,
        },
        "verdict": verdict,
        "risk_score": score,
        "thresholds": THRESHOLDS,
        "signals": [s.to_dict() for s in signals],
        "counts": {
            "urls": len(parsed.urls),
            "attachments": len(parsed.attachments),
            "signals": len(signals),
        },
        "notes": notes,
    }


def triage_bytes(raw: bytes | str) -> dict:
    return build_receipt(parse_email(raw))


def render_text(receipt: dict) -> str:
    lines = [
        f"Verdict: {receipt['verdict']} (risk score {receipt['risk_score']})",
        f"Subject: {receipt['message'].get('subject') or '(none)'}",
        f"From: {receipt['message'].get('from') or '(none)'}",
    ]
    if receipt["signals"]:
        lines.append("Signals:")
        for s in receipt["signals"]:
            lines.append(f"  - [{s['rule']}] (+{s['weight']}) {s['title']}")
            lines.append(f"      evidence: {s['evidence']}")
    else:
        lines.append("Signals: none")
    for note in receipt.get("notes", []):
        lines.append(f"Note: {note}")
    return "\n".join(lines)