#!/usr/bin/env python3
"""Generate the synthetic smoke-test corpus for phish-triage-receipts.

Every message here is synthetic. Domains such as *.xyz, *.top and IP
literals use reserved or deliberately fake values; no real phishing
infrastructure is referenced.
"""
from __future__ import annotations

import json
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHISH_DIR = ROOT / "fixtures" / "phish"
BENIGN_DIR = ROOT / "fixtures" / "benign"
MANIFEST = ROOT / "benchmark" / "manifest.json"


def make_message(
    *,
    subject: str,
    from_header: str,
    to_header: str = "analyst@example.com",
    reply_to: str | None = None,
    return_path: str | None = None,
    auth_results: str | None = None,
    body: str,
    html: str | None = None,
    attachments: list[tuple[str, str, bytes]] | None = None,
    date_minute: int = 0,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_header
    msg["To"] = to_header
    msg["Subject"] = subject
    msg["Date"] = format_datetime(datetime(2026, 12, 30, 8, date_minute, 0, tzinfo=timezone.utc))
    msg["Message-ID"] = f"<fixture-{date_minute}@example.invalid>"
    if reply_to is not None:
        msg["Reply-To"] = reply_to
    if return_path is not None:
        msg["Return-Path"] = return_path
    if auth_results is not None:
        msg["Authentication-Results"] = auth_results
    msg.set_content(body)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    for filename, subtype, payload in attachments or []:
        maintype = "application"
        msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=filename)
    return msg


def build() -> list[dict]:
    cases: list[dict] = []

    def add(label: str, name: str, msg: EmailMessage) -> None:
        folder = PHISH_DIR if label == "phishing" else BENIGN_DIR
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{name}.eml"
        path.write_bytes(msg.as_bytes())
        cases.append(
            {
                "id": name,
                "label": label,
                "path": str(path.relative_to(ROOT)),
            }
        )

    # ---------------------------------------------------------------- phishing
    add(
        "phishing",
        "phish_paypal_auth_fail",
        make_message(
            subject="Your PayPal account will be suspended",
            from_header='"PayPal" <security@paypal-account-verify.xyz>',
            reply_to="recovery@mail-recovery.top",
            return_path="<bounce@paypal-account-verify.xyz>",
            auth_results="mx.example.net; spf=fail; dkim=fail; dmarc=fail",
            body=(
                "Your PayPal account will be suspended within 24 hours. "
                "Verify your account now: http://paypal-account-verify.xyz/login"
            ),
            html=(
                '<p>Your PayPal account will be suspended within 24 hours.</p>'
                '<p><a href="http://192.0.2.15/login">paypal.com/verify</a></p>'
            ),
            date_minute=1,
        ),
    )
    add(
        "phishing",
        "phish_microsoft_lookalike",
        make_message(
            subject="Microsoft 365 password expires today",
            from_header='"Microsoft 365" <notices@micros0ft-login.com>',
            return_path="<bounce@micros0ft-login.com>",
            auth_results="mx.example.net; spf=softfail; dkim=none; dmarc=fail",
            body=(
                "Your Microsoft 365 password expires today. "
                "Click here to confirm your password at https://microsoft-login.com/verify"
            ),
            html='<p><a href="https://microsoft-login.com/verify">login.microsoftonline.com</a></p>',
            date_minute=2,
        ),
    )
    add(
        "phishing",
        "phish_dhl_parcel",
        make_message(
            subject="DHL parcel on hold - customs fee required",
            from_header='"DHL Express" <tracking@dhl-track.xyz>',
            return_path="<bounce@dhl-track.xyz>",
            auth_results="mx.example.net; spf=fail; dkim=none; dmarc=fail",
            body=(
                "Your parcel is on hold. Pay the customs fee within 24 hours: "
                "http://dhl-track.xyz/pay"
            ),
            date_minute=3,
        ),
    )
    add(
        "phishing",
        "phish_ceo_giftcard",
        make_message(
            subject="Quick favor",
            from_header='"Richard CEO" <richard.ceo@corp-finance.top>',
            reply_to="richard.ceo.assistant@gmail.com",
            return_path="<richard.ceo@corp-finance.top>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body=(
                "I need a favor. Please buy gift cards for a client and send me the codes "
                "within 24 hours. Keep this between us."
            ),
            date_minute=4,
        ),
    )
    add(
        "phishing",
        "phish_appleid_credential",
        make_message(
            subject="Your Apple ID has been locked",
            from_header='"Apple Support" <no-reply@appleid-verify-support.com>',
            return_path="<bounce@appleid-verify-support.com>",
            auth_results="mx.example.net; spf=fail; dkim=fail; dmarc=fail",
            body=(
                "Your Apple ID has been locked. Verify your account at "
                "https://appleid-verify-support.com/unlock"
            ),
            html='<p><a href="https://appleid-verify-support.com/unlock">appleid.apple.com</a></p>',
            date_minute=5,
        ),
    )
    add(
        "phishing",
        "phish_invoice_html_link",
        make_message(
            subject="Outstanding invoice #INV-8821",
            from_header='"Billing" <billing@invoice-portal.top>',
            return_path="<billing@invoice-portal.top>",
            auth_results="mx.example.net; spf=pass; dkim=none; dmarc=fail",
            body="Please review your outstanding invoice at https://invoice-portal.top/view",
            html=(
                '<p>Review your invoice: '
                '<a href="https://invoice-portal.top/view">https://portal.trustedbilling.com/invoice</a></p>'
            ),
            date_minute=6,
        ),
    )
    add(
        "phishing",
        "phish_attachment_js",
        make_message(
            subject="Payroll update requires immediate action",
            from_header='"HR Payroll" <payroll@company-payroll.com>',
            return_path="<bounce@company-payroll.com>",
            auth_results="mx.example.net; spf=fail; dkim=fail; dmarc=fail",
            body=(
                "Immediate action required: open the attached form to confirm your bank details "
                "for the next payroll run."
            ),
            attachments=[("salary_update.pdf.js", "javascript", b"// synthetic fixture\n")],
            date_minute=7,
        ),
    )
    add(
        "phishing",
        "phish_hsbc_punycode",
        make_message(
            subject="HSBC security alert",
            from_header='"HSBC" <alerts@xn--hsbc-bank-9d4c.com>',
            return_path="<bounce@xn--hsbc-bank-9d4c.com>",
            auth_results="mx.example.net; spf=fail; dkim=none; dmarc=fail",
            body=(
                "We detected a new payee. Verify your identity at "
                "https://xn--hsbc-bank-9d4c.com/verify"
            ),
            date_minute=8,
        ),
    )
    add(
        "phishing",
        "phish_shortener_urgency",
        make_message(
            subject="Account notice",
            from_header='"Account Team" <no-reply@secure-notice.support>',
            return_path="<bounce@secure-notice.support>",
            auth_results="mx.example.net; spf=fail; dkim=none; dmarc=none",
            body=(
                "Immediate action required: verify your identity at "
                "https://bit.ly/3xYzAb before your account is closed."
            ),
            date_minute=9,
        ),
    )
    add(
        "phishing",
        "phish_replyto_mismatch",
        make_message(
            subject="Unusual sign-in on your account",
            from_header='"Bank of America" <alerts@bankofamerica.com>',
            reply_to="help@secure-bank-mail.xyz",
            return_path="<alerts@bankofamerica.com>",
            auth_results="mx.example.net; spf=pass; dkim=fail; dmarc=fail",
            body=(
                "We noticed an unusual sign-in. Verify your identity at "
                "https://bankofamerica.com.secure-bank-mail.xyz/verify"
            ),
            html=(
                '<p><a href="https://bankofamerica.com.secure-bank-mail.xyz/verify">'
                "bankofamerica.com</a></p>"
            ),
            date_minute=10,
        ),
    )
    add(
        "phishing",
        "phish_userinfo_url",
        make_message(
            subject="A document was shared with you",
            from_header='"Google Docs" <share@google-docs-notify.com>',
            return_path="<bounce@google-docs-notify.com>",
            auth_results="mx.example.net; spf=fail; dkim=none; dmarc=fail",
            body=(
                "A document was shared with you: "
                "https://accounts.google.com@evil.example/share"
            ),
            date_minute=11,
        ),
    )
    add(
        "phishing",
        "phish_tax_refund",
        make_message(
            subject="Your tax refund is ready",
            from_header='"Tax Refund" <refund@irs-gov-refund.top>',
            return_path="<bounce@mailer-123.example>",
            auth_results="mx.example.net; spf=softfail; dkim=none; dmarc=fail",
            body=(
                "Your tax refund is ready. Verify your account within 48 hours: "
                "https://irs-gov-refund.top/claim"
            ),
            date_minute=12,
        ),
    )

    # ----------------------------------------------------------------- benign
    add(
        "benign",
        "benign_paypal_receipt",
        make_message(
            subject="Receipt for your payment to Acme Store",
            from_header='"PayPal" <service@paypal.com>',
            return_path="<bounce@paypal.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body=(
                "You sent $25.00 to Acme Store. View transaction details: "
                "https://www.paypal.com/activity"
            ),
            date_minute=21,
        ),
    )
    add(
        "benign",
        "benign_microsoft_invoice",
        make_message(
            subject="Your Microsoft monthly invoice",
            from_header='"Microsoft" <microsoft@microsoft.com>',
            return_path="<bounce@microsoft.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body="Your monthly invoice is available at https://account.microsoft.com/billing",
            attachments=[("Invoice_2026.pdf", "pdf", b"%PDF-1.4 synthetic fixture\n")],
            date_minute=22,
        ),
    )
    add(
        "benign",
        "benign_google_alert",
        make_message(
            subject="New sign-in on Windows",
            from_header='"Google" <no-reply@accounts.google.com>',
            return_path="<no-reply@accounts.google.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body=(
                "A new sign-in on Windows was detected for your Google Account. "
                "If this was not you, review your activity at https://myaccount.google.com/notifications"
            ),
            date_minute=23,
        ),
    )
    add(
        "benign",
        "benign_github_notification",
        make_message(
            subject="You were mentioned in a pull request",
            from_header='"GitHub" <notifications@github.com>',
            return_path="<bounce@github.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body="Someone mentioned you in a pull request: https://github.com/example/project/pull/1",
            date_minute=24,
        ),
    )
    add(
        "benign",
        "benign_internal_report",
        make_message(
            subject="Draft Q4 review for your comments",
            from_header='"Alice Chen" <alice.chen@contoso-internal.com>',
            reply_to="alice.chen@contoso-internal.com",
            return_path="<alice.chen@contoso-internal.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body="Please review the attached draft before Friday and send me your comments.",
            attachments=[("Q4_review.pdf", "pdf", b"%PDF-1.4 synthetic fixture\n")],
            date_minute=25,
        ),
    )
    add(
        "benign",
        "benign_it_password_notice",
        make_message(
            subject="Your password expires in 5 days",
            from_header='"IT Service Desk" <it@contoso-internal.com>',
            return_path="<it@contoso-internal.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body=(
                "Your password expires in 5 days. Visit "
                "https://intranet.contoso-internal.com/password to change it."
            ),
            date_minute=26,
        ),
    )
    add(
        "benign",
        "benign_newsletter_security",
        make_message(
            subject="Security Weekly issue 142: tabletop exercises",
            from_header='"Security Weekly" <news@securityweekly.com>',
            return_path="<news@securityweekly.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body=(
                "This week: how incident response teams rehearse ransomware tabletop exercises. "
                "Read more: https://securityweekly.com/issues/142"
            ),
            date_minute=27,
        ),
    )
    add(
        "benign",
        "benign_hsbc_statement",
        make_message(
            subject="Your monthly statement is ready",
            from_header='"HSBC" <statements@hsbc.com>',
            return_path="<statements@hsbc.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body="Your monthly statement is ready: https://www.hsbc.com/statements",
            date_minute=28,
        ),
    )
    add(
        "benign",
        "benign_amazon_order",
        make_message(
            subject="Your order has shipped",
            from_header='"Amazon" <shipment-tracking@amazon.com>',
            return_path="<shipment-tracking@amazon.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body="Your order has shipped. Track your package at https://www.amazon.com/orders",
            date_minute=29,
        ),
    )
    add(
        "benign",
        "benign_shortlink_marketing",
        make_message(
            subject="Webinar registration is open",
            from_header='"Acme Events" <events@acme-events.com>',
            return_path="<events@acme-events.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body="Join our webinar on Thursday. Register here: https://bit.ly/acme-webinar",
            date_minute=30,
        ),
    )
    add(
        "benign",
        "benign_security_article_quote",
        make_message(
            subject="Workshop notes: spotting phishing language",
            from_header='"Workshop Notes" <notes@workshop.example>',
            return_path="<notes@workshop.example>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body=(
                "In the training lab we reviewed a sample email that told recipients to "
                "'verify your account within 24 hours'. It was a teaching example, not a real request."
            ),
            date_minute=31,
        ),
    )
    add(
        "benign",
        "benign_treasury_notice",
        make_message(
            subject="Wire transfer completed",
            from_header='"Contoso Treasury" <treasury@contoso-internal.com>',
            return_path="<treasury@contoso-internal.com>",
            auth_results="mx.example.net; spf=pass; dkim=pass; dmarc=pass",
            body="Your wire transfer of $1,200.00 has been completed. Reference: TRX-4471.",
            date_minute=32,
        ),
    )

    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps({"corpus": "synthetic smoke tests", "cases": cases}, indent=2) + "\n")
    return cases


if __name__ == "__main__":
    built = build()
    print(f"Wrote {len(built)} fixtures and {MANIFEST}")