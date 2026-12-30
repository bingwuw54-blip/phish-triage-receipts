import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phish_receipts import triage_bytes  # noqa: E402


class PhishReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (ROOT / "benchmark" / "manifest.json").exists():
            from fixtures.generate_fixtures import build as build_fixtures

            build_fixtures()

    def _read(self, rel: str) -> bytes:
        return (ROOT / rel).read_bytes()

    def test_phishing_fixture_scores_and_rules(self):
        receipt = triage_bytes(self._read("fixtures/phish/phish_paypal_auth_fail.eml"))
        self.assertEqual(receipt["schema"], "phish-triage-receipt/1.0")
        self.assertEqual(receipt["verdict"], "likely_phishing")
        rules = {s["rule"] for s in receipt["signals"]}
        self.assertTrue({"P001", "P002", "P003", "P008", "P009", "P010"}.issubset(rules))
        self.assertGreaterEqual(receipt["risk_score"], 10)

    def test_benign_fixture_is_clean(self):
        receipt = triage_bytes(self._read("fixtures/benign/benign_paypal_receipt.eml"))
        self.assertEqual(receipt["verdict"], "likely_legitimate")
        self.assertEqual(receipt["risk_score"], 0)
        self.assertEqual(receipt["signals"], [])

    def test_low_signal_benign_stays_legitimate(self):
        receipt = triage_bytes(self._read("fixtures/benign/benign_shortlink_marketing.eml"))
        self.assertEqual(receipt["verdict"], "likely_legitimate")
        self.assertEqual(receipt["risk_score"], 1)
        self.assertEqual([s["rule"] for s in receipt["signals"]], ["P012"])

    def test_attachment_and_urgency(self):
        receipt = triage_bytes(self._read("fixtures/phish/phish_attachment_js.eml"))
        rules = {s["rule"] for s in receipt["signals"]}
        self.assertIn("P014", rules)
        self.assertIn("P016", rules)
        self.assertEqual(receipt["counts"]["attachments"], 1)

    def test_url_anchor_mismatch(self):
        receipt = triage_bytes(self._read("fixtures/phish/phish_microsoft_lookalike.eml"))
        mismatch = [s for s in receipt["signals"] if s["rule"] == "P009"]
        self.assertEqual(len(mismatch), 1)
        self.assertIn("login.microsoftonline.com", mismatch[0]["evidence"])

    def test_cli_json_output(self):
        proc = subprocess.run(
            [sys.executable, "-m", "phish_receipts", "triage", "fixtures/phish/phish_dhl_parcel.eml", "--format", "json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["verdict"], "likely_phishing")
        self.assertGreater(data["risk_score"], 0)


if __name__ == "__main__":
    unittest.main()