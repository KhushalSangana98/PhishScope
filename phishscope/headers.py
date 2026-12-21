"""Header and authentication analysis: SPF, DKIM, DMARC, routing, sender mismatches."""
from __future__ import annotations

import ipaddress
import re
from email.utils import parsedate_to_datetime

import tldextract

from .findings import Section
from .parser import ParsedEmail

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

IP_RE = re.compile(r"\[?(\b(?:\d{1,3}\.){3}\d{1,3}\b)\]?")
FREE_MAIL = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "proton.me", "protonmail.com", "mail.com", "gmx.com", "yandex.com",
}


def domain_of(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].lower().strip(">")


def registered_domain(host: str) -> str:
    ext = _extract(host)
    return ".".join(p for p in (ext.domain, ext.suffix) if p)


def _auth_result(auth_header: str, method: str) -> str:
    m = re.search(rf"\b{method}\s*=\s*([a-z]+)", auth_header, re.I)
    return m.group(1).lower() if m else ""


_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
)]


def _is_public(ip: str) -> bool:
    """True for routable addresses. Documentation ranges (TEST-NET) count as public so demos work."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in _NON_PUBLIC)


def analyze_headers(mail: ParsedEmail) -> Section:
    s = Section()

    auth = " ".join(mail.header_all("Authentication-Results"))
    received_spf = mail.header("Received-SPF")
    spf = _auth_result(auth, "spf") or (received_spf.split()[0].lower() if received_spf else "")
    dkim = _auth_result(auth, "dkim")
    dmarc = _auth_result(auth, "dmarc")
    s.data["auth"] = {"spf": spf or "none", "dkim": dkim or "none", "dmarc": dmarc or "none"}

    if spf in ("fail", "softfail"):
        s.add("header", f"SPF {spf}", "The sending server is not authorized by the sender's domain.", 15 if spf == "fail" else 8, "T1566", f"spf={spf}")
    elif spf == "pass":
        s.add("header", "SPF pass", "Sending server is authorized for the envelope domain.", -3, evidence="spf=pass")
    elif not spf:
        s.add("header", "No SPF result", "No SPF result found in the headers.", 4, evidence="spf=none")

    if dkim in ("fail", "none", "") and dkim != "pass":
        pts = 10 if dkim == "fail" else 5
        s.add("header", "DKIM missing or failed", "The message is not cryptographically signed by the sender's domain.", pts, "T1566", f"dkim={dkim or 'none'}")
    elif dkim == "pass":
        s.add("header", "DKIM pass", "Signature is valid.", -3, evidence="dkim=pass")

    if dmarc == "fail":
        s.add("header", "DMARC fail", "The message failed the sender domain's DMARC policy.", 15, "T1566", "dmarc=fail")
    elif dmarc == "pass":
        s.add("header", "DMARC pass", "Passed the sender domain's DMARC policy.", -3, evidence="dmarc=pass")
    elif not dmarc:
        s.add("header", "No DMARC result", "No DMARC result found in the headers.", 3, evidence="dmarc=none")

    from_dom = domain_of(mail.from_addr)
    rt_dom = domain_of(mail.return_path)
    rp_dom = domain_of(mail.reply_to)

    if rp_dom and from_dom and registered_domain(rp_dom) != registered_domain(from_dom):
        pts = 18 if rp_dom in FREE_MAIL else 12
        s.add("header", "Reply-To differs from From", "Replies would go to a different domain than the visible sender, a common credential-phishing and BEC trick.", pts, "T1566.002", f"From={mail.from_addr}  Reply-To={mail.reply_to}")

    if rt_dom and from_dom and registered_domain(rt_dom) != registered_domain(from_dom):
        s.add("header", "Return-Path differs from From", "The envelope sender is on a different domain than the visible sender.", 10, "T1566", f"From={mail.from_addr}  Return-Path={mail.return_path}")

    # Display name pretending to be a brand or an email address
    disp = mail.from_display.strip()
    if "@" in disp and domain_of(disp.lower()) != from_dom:
        s.add("header", "Display name contains a different email address", "The visible name shows an address that is not the real sender.", 15, "T1566", f"Display={disp}  Actual={mail.from_addr}")
    brands = ["microsoft", "office 365", "paypal", "apple", "amazon", "google", "docusign", "dhl", "fedex", "bank", "netflix", "linkedin", "it support", "helpdesk", "hr "]
    low = disp.lower()
    hit = next((b for b in brands if b in low), None)
    if hit:
        brand_key = hit.strip().split()[0]
        if brand_key not in from_dom:
            s.add("header", "Display name impersonates a brand", f"The display name mentions '{hit.strip()}' but the sending domain is {from_dom or 'unknown'}.", 12, "T1656", f"Display={disp}  Domain={from_dom}")

    # Routing hops
    received = mail.header_all("Received")
    hops, origin_ip = [], ""
    for r in reversed(received):  # oldest first
        ips = [i for i in IP_RE.findall(r) if _is_public(i)]
        hops.append({"raw": " ".join(r.split())[:220], "ips": ips})
        if ips and not origin_ip:
            origin_ip = ips[0]
    s.data["hops"] = hops
    s.data["origin_ip"] = origin_ip
    if not received:
        s.add("header", "No Received headers", "Routing headers are missing, which can mean they were stripped.", 5, evidence="no Received headers")
    elif origin_ip:
        s.add("header", "Originating public IP found", f"First public IP in the delivery chain is {origin_ip}. Check its reputation.", 0, evidence=origin_ip)

    # Timestamp sanity: Date header vs first Received timestamp
    try:
        sent = parsedate_to_datetime(mail.date)
        if received:
            last_ts = received[0].rsplit(";", 1)[-1].strip()
            recv = parsedate_to_datetime(last_ts)
            delta = abs((recv - sent).total_seconds())
            if delta > 3 * 24 * 3600:
                s.add("header", "Date header far from delivery time", "The Date header and delivery time differ by days, which suggests a forged Date.", 6, evidence=f"Date={mail.date}")
    except Exception:
        pass

    xm = mail.header("X-Mailer") or mail.header("User-Agent")
    if xm:
        s.data["mailer"] = xm
        if re.search(r"phpmailer|swiftmailer|mass mail|bulk|sendblaster|king mailer", xm, re.I):
            s.add("header", "Bulk or scripted mailer", "The message was sent with a mass-mailing library, common in phishing kits.", 8, "T1566", f"X-Mailer={xm}")

    s.data["from_domain"] = from_dom
    return s
