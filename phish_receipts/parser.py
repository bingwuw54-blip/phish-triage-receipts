from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s<>'\")]+", re.IGNORECASE)


class _AnchorParser(HTMLParser):
    """Extract (href, anchor_text) pairs and visible text from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[dict[str, str]] = []
        self.text_chunks: list[str] = []
        self._href: str | None = None
        self._anchor_chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in {"script", "style"}:
            self._skip_depth += 1
        if tag == "a":
            attrs_dict = {k.lower(): (v or "") for k, v in attrs}
            self._href = attrs_dict.get("href", "")
            self._anchor_chunks = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in {"script", "style"} and self._skip_depth:
            self._skip_depth -= 1
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._anchor_chunks).split())
            self.anchors.append({"href": self._href, "anchor": text})
            self._href = None
            self._anchor_chunks = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        text = data.strip()
        if not text:
            return
        self.text_chunks.append(text)
        if self._href is not None:
            self._anchor_chunks.append(data)


def _decode_part(part) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


@dataclass
class ParsedEmail:
    message_id: str = ""
    subject: str = ""
    from_header: str = ""
    from_display: str = ""
    from_addr: str = ""
    from_domain: str = ""
    reply_to_header: str = ""
    reply_to_addr: str = ""
    reply_to_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    auth_results: str = ""
    date: str = ""
    body_text: str = ""
    body_html: str = ""
    urls: list[dict[str, str]] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)


def domain_of(addr: str) -> str:
    if not addr or "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(".")


def parse_email(raw: bytes | str) -> ParsedEmail:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    from_header = str(msg.get("From", "") or "").strip()
    display, from_addr = parseaddr(from_header)
    display = str(display or "").strip()
    from_addr = str(from_addr or "").strip().lower()

    reply_to_header = str(msg.get("Reply-To", "") or "").strip()
    _, reply_to_addr = parseaddr(reply_to_header)
    reply_to_addr = str(reply_to_addr or "").strip().lower()

    return_path = str(msg.get("Return-Path", "") or "").strip()
    return_path = return_path.strip("<>")
    _, return_path_addr = parseaddr(return_path)
    return_path_addr = str(return_path_addr or "").strip().lower()

    auth_values = [str(v) for v in (msg.get_all("Authentication-Results", []) or [])]

    body_text_parts: list[str] = []
    body_html_parts: list[str] = []
    attachments: list[str] = []
    anchors: list[dict[str, str]] = []
    html_text_parts: list[str] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            if filename:
                attachments.append(str(filename))
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            body_text_parts.append(_decode_part(part))
        elif ctype == "text/html":
            html = _decode_part(part)
            body_html_parts.append(html)
            parser = _AnchorParser()
            try:
                parser.feed(html)
            except Exception:
                pass
            anchors.extend(parser.anchors)
            html_text_parts.append(" ".join(parser.text_chunks))

    body_text = "\n".join(p for p in body_text_parts if p).strip()
    body_html = "\n".join(p for p in body_html_parts if p).strip()
    if not body_text and html_text_parts:
        body_text = " ".join(" ".join(html_text_parts).split())

    urls: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in anchors:
        href = item["href"].strip()
        if href.lower().startswith(("http://", "https://")):
            key = (href, item.get("anchor", ""))
            if key not in seen:
                seen.add(key)
                urls.append({"url": href, "anchor": item.get("anchor", "")})
    for match in URL_RE.finditer(body_text + "\n" + body_html):
        url = match.group(0).rstrip(".,;)")
        if url.lower().startswith(("http://", "https://")):
            key = (url, "")
            if all(url != u["url"] for u in urls):
                urls.append({"url": url, "anchor": ""})

    return ParsedEmail(
        message_id=str(msg.get("Message-ID", "") or "").strip(),
        subject=str(msg.get("Subject", "") or "").strip(),
        from_header=from_header,
        from_display=display,
        from_addr=from_addr,
        from_domain=domain_of(from_addr),
        reply_to_header=reply_to_header,
        reply_to_addr=reply_to_addr,
        reply_to_domain=domain_of(reply_to_addr),
        return_path=return_path,
        return_path_domain=domain_of(return_path_addr),
        auth_results="; ".join(auth_values),
        date=str(msg.get("Date", "") or "").strip(),
        body_text=body_text,
        body_html=body_html,
        urls=urls,
        attachments=attachments,
    )


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def root_domain(domain: str) -> str:
    domain = (domain or "").lower().strip(".")
    parts = [p for p in domain.split(".") if p]
    if len(parts) <= 2:
        return domain
    # Handle common two-part public suffixes used in fixtures.
    if ".".join(parts[-2:]) in {"co.uk", "com.hk", "com.cn", "com.au", "co.jp"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def host_of(url: str) -> str:
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""