"""Orchestrates every module, builds the score, verdict, IOC list and ATT&CK summary."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .attachments import analyze_attachments
from .body import analyze_body
from .headers import analyze_headers
from .intel import enrich
from .links import analyze_links, defang
from .parser import ParsedEmail, parse_email

ATTACK_NAMES = {
    "T1566": "Phishing",
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1598.003": "Spearphishing for Information (link)",
    "T1204.002": "User Execution: Malicious File",
    "T1056.003": "Web Portal Capture",
    "T1583": "Acquire Infrastructure",
    "T1583.001": "Acquire Infrastructure: Domains",
    "T1656": "Impersonation",
    "T1027": "Obfuscated Files or Information",
    "T1027.002": "Software Packing / Archive",
    "T1027.013": "Encrypted/Encoded File",
    "T1036.007": "Double File Extension",
    "T1036.008": "Masquerade File Type",
    "T1059.005": "Visual Basic (macro)",
    "T1059.007": "JavaScript",
    "T1105": "Ingress Tool Transfer",
    "T1598": "Phishing for Information",
    "T1598.003": "Phishing for Information: Spearphishing Link",
}

ACTIONS = {
    "malicious": [
        "Block the sender address and sender domain at the email gateway.",
        "Block the listed URLs and domains on the proxy/DNS filter.",
        "Search all mailboxes for the same sender, subject or attachment hash and purge them.",
        "Check who opened the email or clicked the links; reset credentials and review sign-ins for those users.",
        "If an attachment was opened, isolate the host and run an EDR scan.",
        "Escalate to L2 and record the IOCs in the ticket.",
    ],
    "suspicious": [
        "Do not open links or attachments; keep the email quarantined for now.",
        "Check the sender domain and originating IP reputation.",
        "Ask the recipient whether they expected this email.",
        "Escalate to L2 if the user interacted with it or if more indicators appear.",
    ],
    "benign": [
        "No malicious indicators found. Confirm with the user if they still have doubts.",
        "Close the ticket with a short note of the checks performed.",
    ],
}


@dataclass
class Result:
    mail: ParsedEmail
    filename: str
    score: int
    verdict: str
    confidence: str
    findings: list
    iocs: dict
    attack: list
    headers: object = field(repr=False, default=None)
    links: object = field(repr=False, default=None)
    body: object = field(repr=False, default=None)
    attachments: object = field(repr=False, default=None)
    intel: object = field(repr=False, default=None)
    actions: list = field(default_factory=list)
    summary: str = ""


def verdict_for(score: int):
    if score >= 55:
        return "malicious"
    if score >= 25:
        return "suspicious"
    return "benign"


def collect_iocs(mail, h, l, a) -> dict:
    ips = [h.data["origin_ip"]] if h.data.get("origin_ip") else []
    domains = []
    for d in l.data.get("domains", []):
        try:  # raw IP hosts belong with the IPs, not the domains
            ipaddress.ip_address(d)
            if d not in ips:
                ips.append(d)
        except ValueError:
            domains.append(d)
    sd = h.data.get("from_domain")
    if sd and sd not in domains:
        domains.insert(0, sd)
    return {
        "sender": mail.from_addr,
        "reply_to": mail.reply_to if mail.reply_to != mail.from_addr else "",
        "ips": ips,
        "domains": domains,
        "urls": [defang(x["url"]) for x in l.data.get("links", [])],
        "hashes": [x["sha256"] for x in a.data.get("attachments", [])],
        "filenames": [x["filename"] for x in a.data.get("attachments", [])],
    }


def _summary(res_verdict, findings, iocs, mail) -> str:
    titles = []
    for f in findings:
        if f.points >= 12 and f.title.lower() not in titles:
            titles.append(f.title.lower())
    reasons = "; ".join(titles[:4]) or "no strong indicators"
    who = mail.from_addr or "an unknown sender"
    return f"Email from {who} with subject \"{mail.subject[:80]}\" was assessed as {res_verdict}. Key reasons: {reasons}."


def analyze(raw: bytes, filename: str = "email.eml", use_online: bool = True) -> Result:
    mail = parse_email(raw, filename)
    h = analyze_headers(mail)
    l = analyze_links(mail)
    b = analyze_body(mail)
    a = analyze_attachments(mail)
    iocs = collect_iocs(mail, h, l, a)
    intel = enrich({"ips": iocs["ips"], "domains": iocs["domains"], "hashes": iocs["hashes"]}, use_online=use_online)

    findings = h.findings + l.findings + b.findings + a.findings + intel.findings
    findings.sort(key=lambda f: f.points, reverse=True)

    # Cap repeated link findings so one email with many links does not explode the score.
    score, seen = 0, {}
    for f in findings:
        key = (f.category, f.title)
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 2 and f.points > 0:
            continue
        score += f.points
    score = max(0, min(100, score))

    verdict = verdict_for(score)
    positives = [f for f in findings if f.points > 0]
    categories = {f.category for f in positives if f.points >= 8}
    confidence = "High" if (score >= 70 or score <= 10) and (len(categories) >= 2 or score <= 10) else "Medium"
    if verdict == "suspicious":
        confidence = "Medium" if len(categories) >= 2 else "Low"

    ids = []
    for f in positives:
        if f.attack and f.attack not in ids:
            ids.append(f.attack)
    # Drop a parent technique when a more specific sub-technique is already listed (T1566 vs T1566.002)
    ids = [i for i in ids if not any(o.startswith(i + ".") for o in ids)]
    attack = [{"id": i, "name": ATTACK_NAMES.get(i, "")} for i in ids]

    return Result(
        mail=mail, filename=filename, score=score, verdict=verdict, confidence=confidence,
        findings=findings, iocs=iocs, attack=attack,
        headers=h, links=l, body=b, attachments=a, intel=intel,
        actions=ACTIONS[verdict], summary=_summary(verdict, findings, iocs, mail),
    )
