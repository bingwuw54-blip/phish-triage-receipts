from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .parser import EMAIL_RE, ParsedEmail, host_of, is_ip_literal, root_domain


@dataclass
class Signal:
    rule: str
    title: str
    weight: int
    field: str
    evidence: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "title": self.title,
            "weight": self.weight,
            "field": self.field,
            "evidence": self.evidence,
        }


THRESHOLDS = {"likely_phishing": 6, "suspicious": 3}

BRANDS: dict[str, str] = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "icloud": "icloud.com",
    "amazon": "amazon.com",
    "google": "google.com",
    "github": "github.com",
    "hsbc": "hsbc.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
}

FREE_MAIL = {
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "mail.com",
    "gmx.com",
    "163.com",
    "qq.com",
    "126.com",
}

SHORTENERS = {
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "top",
    "xyz",
    "click",
    "zip",
    "mov",
    "work",
    "support",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "loan",
    "win",
    "bid",
    "review",
    "stream",
    "download",
    "racing",
    "quest",
}

RISKY_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".com",
    ".pif",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".hta",
    ".ps1",
    ".msi",
    ".jar",
    ".lnk",
    ".iso",
    ".img",
    ".dll",
    ".apk",
}

URGENCY_PHRASES = [
    "verify your account",
    "verify your identity",
    "account will be suspended",
    "account has been suspended",
    "within 24 hours",
    "within 48 hours",
    "urgent action",
    "immediate action required",
    "click here to confirm",
    "confirm your password",
    "update your payment information",
    "wire transfer",
    "gift card",
    "failure to comply",
    "your account will be closed",
    "unusual sign-in",
]

_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "4": "a"})


def _norm_label(label: str) -> str:
    return label.lower().translate(_CONFUSABLES).replace("-", "").replace("_", "").replace(".", "")


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _lookalike_brand(domain: str) -> tuple[str, str] | None:
    domain = domain.lower().strip(".")
    if not domain:
        return None
    for brand, official in BRANDS.items():
        if domain == official or domain.endswith("." + official):
            continue
        label = domain.split(".")[0]
        norm = _norm_label(label)
        if norm == brand or brand in norm:
            return brand, official
        if len(brand) >= 5 and _edit_distance(norm, brand) <= 1:
            return brand, official
    return None


def _display_brand(display: str) -> tuple[str, str] | None:
    norm = re.sub(r"[^a-z0-9]", "", display.lower())
    if not norm:
        return None
    for brand, official in BRANDS.items():
        if brand in norm:
            return brand, official
    return None


def evaluate(parsed: ParsedEmail) -> list[Signal]:
    signals: list[Signal] = []

    def add(rule: str, title: str, weight: int, field: str, evidence: str) -> None:
        signals.append(Signal(rule, title, weight, field, evidence))

    auth = parsed.auth_results.lower()
    if auth:
        m = re.search(r"\bspf\s*=\s*(fail|softfail|permerror)", auth)
        if m:
            add("P001", "SPF authentication did not pass", 2, "Authentication-Results", f"spf={m.group(1)}")
        m = re.search(r"\bdkim\s*=\s*(fail|permerror|temperror)", auth)
        if m:
            add("P002", "DKIM signature verification failed", 2, "Authentication-Results", f"dkim={m.group(1)}")
        m = re.search(r"\bdmarc\s*=\s*fail", auth)
        if m:
            add("P003", "DMARC policy failed", 3, "Authentication-Results", "dmarc=fail")

    if parsed.from_domain and parsed.reply_to_domain and parsed.reply_to_domain != parsed.from_domain:
        add(
            "P004",
            "Reply-To domain differs from From domain",
            1,
            "Reply-To",
            f"From domain {parsed.from_domain} != Reply-To domain {parsed.reply_to_domain}",
        )

    if (
        parsed.reply_to_domain
        and parsed.reply_to_domain in FREE_MAIL
        and parsed.from_domain
        and parsed.from_domain not in FREE_MAIL
    ):
        add(
            "P015",
            "Reply-To points to a free-mail account",
            1,
            "Reply-To",
            f"{parsed.reply_to_addr} uses free-mail domain {parsed.reply_to_domain}",
        )

    if parsed.from_domain and parsed.return_path_domain:
        if root_domain(parsed.return_path_domain) != root_domain(parsed.from_domain):
            add(
                "P005",
                "Return-Path domain differs from From domain",
                1,
                "Return-Path",
                f"From {parsed.from_domain} vs Return-Path {parsed.return_path_domain}",
            )

    if parsed.from_display:
        email_in_display = EMAIL_RE.search(parsed.from_display)
        if email_in_display and email_in_display.group(0).lower() != parsed.from_addr:
            add(
                "P006",
                "Display name contains a different email address",
                2,
                "From",
                f"display name contains {email_in_display.group(0)}, envelope From is {parsed.from_addr}",
            )
        brand_hit = _display_brand(parsed.from_display)
        if brand_hit:
            brand, official = brand_hit
            if not (parsed.from_domain == official or parsed.from_domain.endswith("." + official)):
                add(
                    "P006",
                    "Display name impersonates a known brand",
                    2,
                    "From",
                    f"display name '{parsed.from_display}' references {brand}, but domain is {parsed.from_domain or '(missing)'}",
                )

    if parsed.from_domain:
        tld = parsed.from_domain.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            add("P007", "Sender domain uses a high-abuse TLD", 1, "From", f".{tld} in {parsed.from_domain}")
        lookalike = _lookalike_brand(parsed.from_domain)
        if lookalike:
            brand, official = lookalike
            add(
                "P008",
                "Sender domain appears to impersonate a known brand",
                2,
                "From",
                f"{parsed.from_domain} resembles {brand} ({official})",
            )

    userinfo: list[str] = []
    ip_urls: list[str] = []
    short_urls: list[str] = []
    puny_urls: list[str] = []
    mismatched: list[str] = []

    for item in parsed.urls:
        url = item["url"]
        anchor = item.get("anchor", "")
        try:
            p = urlparse(url)
        except ValueError:
            continue
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            continue
        if p.username:
            userinfo.append(url)
        if is_ip_literal(host):
            ip_urls.append(url)
        if host in SHORTENERS or root_domain(host) in SHORTENERS:
            short_urls.append(url)
        if host.startswith("xn--"):
            puny_urls.append(url)
        if anchor:
            anchor_domain_match = re.search(r"\b([a-z0-9][a-z0-9.-]*\.[a-z]{2,})\b", anchor.lower())
            if anchor_domain_match:
                anchor_domain = anchor_domain_match.group(1).strip(".")
                if anchor_domain != host and not host.endswith("." + anchor_domain):
                    mismatched.append(f"anchor '{anchor_domain}' -> href host '{host}'")
            elif anchor.lower().startswith(("http://", "https://")):
                anchor_host = host_of(anchor)
                if anchor_host and anchor_host != host:
                    mismatched.append(f"anchor URL host '{anchor_host}' -> href host '{host}'")

    if userinfo:
        add("P011", "URL contains embedded userinfo", 2, "body", userinfo[0][:160])
    if ip_urls:
        add("P010", "URL points to an IP address literal", 2, "body", ip_urls[0][:160])
    if short_urls:
        add("P012", "URL uses a link shortener", 1, "body", short_urls[0][:160])
    if puny_urls:
        add("P013", "URL uses punycode/IDN host", 1, "body", puny_urls[0][:160])
    if mismatched:
        add("P009", "Visible link text does not match destination host", 2, "body", mismatched[0][:200])

    risky = [name for name in parsed.attachments if any(name.lower().endswith(ext) for ext in RISKY_EXTENSIONS)]
    if risky:
        add("P014", "Attachment has a high-risk executable extension", 3, "attachments", ", ".join(risky)[:200])

    haystack = parsed.body_text.lower()
    hits = [phrase for phrase in URGENCY_PHRASES if phrase in haystack]
    if hits:
        add("P016", "Message uses urgency or credential-harvesting language", 1, "body", ", ".join(hits[:5]))

    signals.sort(key=lambda s: (-s.weight, s.rule))
    return signals


def verdict_for(signals: list[Signal]) -> tuple[str, int]:
    score = sum(s.weight for s in signals)
    if score >= THRESHOLDS["likely_phishing"]:
        return "likely_phishing", score
    if score >= THRESHOLDS["suspicious"]:
        return "suspicious", score
    return "likely_legitimate", score