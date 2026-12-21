"""URL extraction and link analysis: mismatches, lookalikes, shorteners, IP URLs, punycode."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .findings import Section
from .headers import registered_domain
from .parser import ParsedEmail

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}
RISKY_TLDS = {"xyz", "top", "click", "icu", "work", "support", "country", "gq", "tk", "ml", "ga", "cf", "zip", "mov"}
BRANDS = ["microsoft", "office365", "outlook", "paypal", "apple", "amazon", "google", "docusign", "dropbox", "linkedin", "netflix", "dhl", "fedex", "sharepoint", "onedrive"]
CONFUSABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "$": "s"})


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host)) or bool(re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host))


def extract_links(mail: ParsedEmail):
    """Return list of (href, visible_text)."""
    links, seen = [], set()
    if mail.html_body:
        soup = BeautifulSoup(mail.html_body, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.lower().startswith(("http://", "https://")):
                links.append((href, a.get_text(" ", strip=True)))
                seen.add(href)
    # Bare URLs in plain text, or in HTML text outside anchors. Text inside an <a> is only what the
    # link displays (often a decoy like portal.office.com), so it must not become an IOC.
    html_outside_links = ""
    if mail.html_body:
        stripped = BeautifulSoup(mail.html_body, "html.parser")
        for a in stripped.find_all("a"):
            a.decompose()
        html_outside_links = stripped.get_text(" ")
    for source in (mail.text_body, html_outside_links):
        for u in URL_RE.findall(source or ""):
            u = u.rstrip(".,;")
            if u not in seen:
                links.append((u, ""))
                seen.add(u)
    return links


def lookalike_of(host: str):
    """Return the brand a hostname imitates, or None."""
    reg = registered_domain(host)
    label = reg.split(".")[0] if reg else host
    plain = label.translate(CONFUSABLE).replace("-", "")
    for brand in BRANDS:
        if brand in plain and label != brand:
            return brand
        if label != brand and len(label) > 4 and _distance(plain, brand) == 1:
            return brand
    return None


def _distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 1:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def analyze_links(mail: ParsedEmail) -> Section:
    s = Section()
    links = extract_links(mail)
    s.data["links"] = []
    domains = []
    for href, text in links:
        host = host_of(href)
        info = {"url": href, "defanged": defang(href), "host": host, "text": text, "flags": []}
        s.data["links"].append(info)
        if not host:
            continue
        reg = registered_domain(host)
        domains.append(reg or host)

        # Visible text shows one domain, href goes to another
        m = re.search(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})", text.lower())
        if m:
            shown = registered_domain(m.group(1))
            if shown and reg and shown != reg:
                info["flags"].append("text/href mismatch")
                s.add("link", "Link text does not match destination", f"The link displays {m.group(1)} but goes to {host}.", 20, "T1566.002", f"{text}  ->  {defang(href)}")

        if _is_ip(host):
            info["flags"].append("ip url")
            s.add("link", "URL uses a raw IP address", "Legitimate services rarely link to bare IP addresses.", 15, "T1566.002", defang(href))
        if host in SHORTENERS or reg in SHORTENERS:
            info["flags"].append("shortener")
            s.add("link", "URL shortener used", "The real destination is hidden behind a shortener.", 8, "T1566.002", defang(href))
        if "xn--" in host:
            info["flags"].append("punycode")
            s.add("link", "Punycode (internationalized) domain", "Punycode can hide lookalike characters in a domain name.", 15, "T1566.002", host)
        if "@" in href.split("//", 1)[-1].split("/")[0]:
            info["flags"].append("userinfo")
            s.add("link", "URL contains an @ sign before the host", "Text before the @ is ignored by browsers and used to disguise the real host.", 12, "T1566.002", defang(href))
        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            info["flags"].append("risky tld")
            s.add("link", f"Domain uses a high-abuse TLD (.{tld})", "These TLDs are heavily used for throwaway phishing domains.", 6, "T1583.001", host)
        brand = lookalike_of(host)
        if brand:
            info["flags"].append("lookalike")
            s.add("link", f"Lookalike domain imitating {brand}", f"{host} resembles {brand} but is not the real domain.", 22, "T1583.001", host)
        if host.count(".") >= 4:
            info["flags"].append("many subdomains")
            s.add("link", "Excessive subdomains", "Long subdomain chains are used to push the real domain out of view.", 5, evidence=host)
        if urlparse(href).scheme == "http":
            s.add("link", "Link is not HTTPS", "The link uses unencrypted HTTP.", 3, evidence=defang(href))

    s.data["domains"] = sorted(set(d for d in domains if d))
    return s
