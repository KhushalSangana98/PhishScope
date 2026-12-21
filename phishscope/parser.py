"""Parse .eml / .msg files into a simple structure the other modules use."""
from __future__ import annotations

import hashlib
import email
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    md5: str
    sha256: str
    data: bytes = field(repr=False, default=b"")


@dataclass
class ParsedEmail:
    message: EmailMessage
    subject: str
    from_display: str
    from_addr: str
    reply_to: str
    return_path: str
    to: list
    date: str
    message_id: str
    text_body: str
    html_body: str
    attachments: list
    raw_headers: list  # list of (name, value)

    def header_all(self, name: str) -> list:
        name = name.lower()
        return [v for k, v in self.raw_headers if k.lower() == name]

    def header(self, name: str) -> str:
        vals = self.header_all(name)
        return vals[0] if vals else ""


def _addr(value: str) -> str:
    return parseaddr(value or "")[1].lower().strip()


def _body_parts(msg: EmailMessage):
    text, html = "", ""
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        if disp == "attachment":
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if not isinstance(content, str):
            continue
        if ctype == "text/plain" and not text:
            text = content
        elif ctype == "text/html" and not html:
            html = content
    return text, html


def _attachments(msg: EmailMessage) -> list:
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disp = (part.get_content_disposition() or "").lower()
        if not filename and disp != "attachment":
            continue
        data = part.get_payload(decode=True) or b""
        out.append(
            Attachment(
                filename=filename or "(no name)",
                content_type=part.get_content_type(),
                size=len(data),
                md5=hashlib.md5(data).hexdigest(),
                sha256=hashlib.sha256(data).hexdigest(),
                data=data,
            )
        )
    return out


def parse_eml_bytes(raw: bytes) -> ParsedEmail:
    msg = email.message_from_bytes(raw, policy=policy.default)
    text, html = _body_parts(msg)
    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    to = [a for _, a in getaddresses([str(msg.get("To", ""))]) if a]
    return ParsedEmail(
        message=msg,
        subject=str(msg.get("Subject", "")),
        from_display=from_display,
        from_addr=from_addr.lower().strip(),
        reply_to=_addr(str(msg.get("Reply-To", ""))),
        return_path=_addr(str(msg.get("Return-Path", ""))),
        to=to,
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        text_body=text,
        html_body=html,
        attachments=_attachments(msg),
        raw_headers=[(k, str(v)) for k, v in msg.items()],
    )


def parse_msg_bytes(raw: bytes) -> ParsedEmail:
    """Parse an Outlook .msg file by converting it to an RFC 822 message."""
    import tempfile
    import os

    try:
        import extract_msg
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("Install extract-msg to read .msg files") from exc

    with tempfile.NamedTemporaryFile(suffix=".msg", delete=False) as tmp:
        tmp.write(raw)
        path = tmp.name
    try:
        m = extract_msg.Message(path)
        headers = str(m.header or "")
        body = (m.body or "")
        html = m.htmlBody.decode("utf-8", "replace") if m.htmlBody else ""
        msg = EmailMessage()
        # Rebuild headers when the transport headers survived
        if headers.strip():
            base = email.message_from_string(headers, policy=policy.default)
            for k, v in base.items():
                msg[k] = v
        else:
            msg["From"] = m.sender or ""
            msg["To"] = m.to or ""
            msg["Subject"] = m.subject or ""
            msg["Date"] = str(m.date or "")
        msg.set_content(body or " ")
        if html:
            msg.add_alternative(html, subtype="html")
        for att in m.attachments:
            data = att.data if isinstance(att.data, (bytes, bytearray)) else b""
            name = att.longFilename or att.shortFilename or "attachment"
            msg.add_attachment(
                bytes(data), maintype="application", subtype="octet-stream", filename=name
            )
        m.close()
        return parse_eml_bytes(msg.as_bytes())
    finally:
        os.unlink(path)


def parse_email(raw: bytes, filename: str = "") -> ParsedEmail:
    if filename.lower().endswith(".msg"):
        return parse_msg_bytes(raw)
    return parse_eml_bytes(raw)
