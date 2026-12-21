"""Body content analysis: urgency, credential requests, hidden HTML tricks, forms."""
from __future__ import annotations

import re

from bs4 import BeautifulSoup

from .findings import Section
from .parser import ParsedEmail

URGENCY = [
    r"urgent", r"immediately", r"within 24 hours", r"expires? (?:today|in)", r"final notice",
    r"account (?:will be|has been) (?:suspended|locked|disabled|closed)", r"act now",
    r"verify (?:your|now)", r"action required", r"last warning", r"password (?:expires|will expire)",
]
CREDENTIAL = [
    r"confirm your (?:password|identity|account)", r"sign in to (?:keep|restore|verify)",
    r"update your (?:payment|billing|account)", r"login (?:to|here)", r"reset your password",
    r"enter your (?:credentials|password)", r"security alert",
]
MONEY = [r"wire transfer", r"gift cards?", r"invoice (?:attached|overdue)", r"payment (?:failed|overdue)", r"bank details", r"change (?:of )?bank"]


def analyze_body(mail: ParsedEmail) -> Section:
    s = Section()
    soup = BeautifulSoup(mail.html_body, "html.parser") if mail.html_body else None
    visible = soup.get_text(" ", strip=True) if soup else ""
    text = f"{mail.subject} {mail.text_body} {visible}".lower()
    s.data["length"] = len(text)

    def hits(patterns):
        return [p for p in patterns if re.search(p, text)]

    urg = hits(URGENCY)
    if urg:
        s.add("body", "Urgency or threat language", "Pressure tactics are used to rush the reader.", min(6 + 3 * len(urg), 15), "T1566", ", ".join(sorted({re.sub(r'[^a-z0-9 ]', '', u) for u in urg}))[:140])
    cred = hits(CREDENTIAL)
    if cred:
        s.add("body", "Credential or account request", "The message asks the reader to sign in or confirm account details.", min(8 + 3 * len(cred), 16), "T1598.003", ", ".join(sorted({re.sub(r'[^a-z0-9 ]', '', c) for c in cred}))[:140])
    mon = hits(MONEY)
    if mon:
        s.add("body", "Payment or gift card request", "Typical of invoice fraud and business email compromise.", 10, "T1566", ", ".join(sorted({re.sub(r'[^a-z0-9 ]', '', m) for m in mon}))[:140])

    if soup is not None:
        if soup.find("form"):
            action = (soup.find("form").get("action") or "")[:120]
            s.add("body", "HTML form embedded in the email", "Forms inside emails are used to harvest credentials directly.", 18, "T1056.003", action)
        for tag in soup.find_all(style=re.compile(r"display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden", re.I)):
            if tag.get_text(strip=True):
                s.add("body", "Hidden text in HTML", "Invisible text is used to slip past spam filters.", 8, "T1027", tag.get_text(" ", strip=True)[:100])
                break
        if soup.find("script"):
            s.add("body", "Script tag in email body", "Emails should not contain scripts.", 12, "T1059.007", "<script>")
        if soup.find("iframe"):
            s.add("body", "Iframe in email body", "Iframes can load remote content or phishing pages.", 12, "T1566.002", "<iframe>")
        imgs = soup.find_all("img")
        real_imgs = [i for i in imgs if not (i.get("width", "") in ("1", "0") and i.get("height", "") in ("1", "0"))]
        if len(real_imgs) >= 1 and len(visible) < 40:
            s.add("body", "Image-only email", "Very little text with images only can hide wording from filters.", 6, "T1027", f"{len(real_imgs)} image(s), {len(visible)} text chars")
        for img in imgs:
            w, h = img.get("width", ""), img.get("height", "")
            if w in ("1", "0") and h in ("1", "0"):
                s.add("body", "Tracking pixel", "A 1x1 image confirms the message was opened.", 3, "T1598", (img.get("src") or "")[:100])
                break

    if len(text.strip()) < 25 and not mail.attachments:
        s.add("body", "Almost empty message", "Very short bodies are common in malicious link or attachment lures.", 4, evidence=text.strip()[:60])
    return s
