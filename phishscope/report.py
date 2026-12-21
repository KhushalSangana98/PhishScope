"""Generate a self-contained HTML report (and a PDF if WeasyPrint is installed)."""
from __future__ import annotations

from datetime import datetime

from jinja2 import Environment, select_autoescape

TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>PhishScope report</title>
<style>
 body{font-family:Arial,Helvetica,sans-serif;color:#1c1c1c;margin:32px auto;max-width:880px;line-height:1.5;font-size:14px}
 h1{font-size:24px;margin:0 0 4px} h2{font-size:16px;margin:26px 0 8px;border-bottom:1px solid #ddd;padding-bottom:4px}
 .muted{color:#666;font-size:12px}
 .verdict{padding:14px 18px;border-radius:8px;margin:14px 0}
 .malicious{background:#fdecea;border:1px solid #e0766d} .suspicious{background:#fff4e0;border:1px solid #e3a33c} .benign{background:#e9f6ec;border:1px solid #6dbb80}
 .verdict b{font-size:20px;text-transform:capitalize}
 table{border-collapse:collapse;width:100%;margin:6px 0} th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e5e5e5;vertical-align:top;font-size:13px}
 th{color:#555;font-weight:600;background:#fafafa}
 code{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
 .pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px}
 .high{background:#fdecea;color:#a12a20} .medium{background:#fff4e0;color:#8a5a00} .info{background:#e9f6ec;color:#1d6a35}
 .bar{height:10px;background:#eee;border-radius:5px;overflow:hidden;margin-top:6px}.bar i{display:block;height:100%;background:#d9534f}
 ul,ol{margin:6px 0 6px 20px;padding:0}
</style></head><body>
<h1>PhishScope phishing analysis report</h1>
<div class="muted">Generated {{ now }} &middot; File: {{ r.filename }} &middot; Attachments were hashed only, never opened or executed.</div>

<div class="verdict {{ r.verdict }}">
 <b>{{ r.verdict }}</b> &nbsp; risk score {{ r.score }}/100 &middot; {{ r.confidence }} confidence
 <div class="bar"><i style="width:{{ r.score }}%"></i></div>
 <div style="margin-top:8px">{{ r.summary }}</div>
</div>

<h2>Email overview</h2>
<table>
<tr><th style="width:160px">Subject</th><td>{{ r.mail.subject }}</td></tr>
<tr><th>From (display)</th><td>{{ r.mail.from_display }}</td></tr>
<tr><th>From address</th><td><code>{{ r.mail.from_addr }}</code></td></tr>
<tr><th>Reply-To</th><td><code>{{ r.mail.reply_to or '-' }}</code></td></tr>
<tr><th>Return-Path</th><td><code>{{ r.mail.return_path or '-' }}</code></td></tr>
<tr><th>To</th><td>{{ r.mail.to | join(', ') }}</td></tr>
<tr><th>Date</th><td>{{ r.mail.date }}</td></tr>
<tr><th>Message-ID</th><td><code>{{ r.mail.message_id }}</code></td></tr>
</table>

<h2>Authentication</h2>
<table><tr><th>SPF</th><th>DKIM</th><th>DMARC</th><th>Originating public IP</th></tr>
<tr><td>{{ r.headers.data.auth.spf }}</td><td>{{ r.headers.data.auth.dkim }}</td><td>{{ r.headers.data.auth.dmarc }}</td><td><code>{{ r.headers.data.origin_ip or 'not found' }}</code></td></tr></table>

<h2>Findings</h2>
<table><tr><th>Level</th><th>Finding</th><th>Evidence</th><th>Points</th><th>ATT&amp;CK</th></tr>
{% for f in r.findings %}
<tr><td><span class="pill {{ f.level() }}">{{ f.level() }}</span></td>
<td><b>{{ f.title }}</b><br><span class="muted">{{ f.detail }}</span></td>
<td><code>{{ f.evidence }}</code></td><td>{{ '%+d' % f.points }}</td><td>{{ f.attack }}</td></tr>
{% endfor %}</table>

<h2>MITRE ATT&amp;CK mapping</h2>
{% if r.attack %}<ul>{% for t in r.attack %}<li><b>{{ t.id }}</b> {{ t.name }}</li>{% endfor %}</ul>{% else %}<p>No techniques mapped.</p>{% endif %}

<h2>Indicators of compromise</h2>
<table>
<tr><th style="width:160px">Sender</th><td><code>{{ r.iocs.sender }}</code></td></tr>
{% if r.iocs.reply_to %}<tr><th>Reply-To</th><td><code>{{ r.iocs.reply_to }}</code></td></tr>{% endif %}
<tr><th>IPs</th><td>{% for i in r.iocs.ips %}<code>{{ i }}</code> {% else %}none{% endfor %}</td></tr>
<tr><th>Domains</th><td>{% for d in r.iocs.domains %}<code>{{ d }}</code> {% else %}none{% endfor %}</td></tr>
<tr><th>URLs (defanged)</th><td>{% for u in r.iocs.urls %}<code>{{ u }}</code><br>{% else %}none{% endfor %}</td></tr>
<tr><th>Attachment hashes</th><td>{% for a in r.attachments.data.attachments %}<code>{{ a.filename }}</code><br>SHA256 <code>{{ a.sha256 }}</code><br>MD5 <code>{{ a.md5 }}</code><br>{% else %}none{% endfor %}</td></tr>
</table>

<h2>Threat intelligence</h2>
<p class="muted">Email intel score (highest IOC average): <b>{{ r.intel.data.overall if r.intel.data.overall is not none else 'no data' }}{{ '/100' if r.intel.data.overall is not none else '' }}</b>
 &middot; Local feeds: {{ r.intel.data.feeds | join(', ') or 'none' }}
 &middot; Online sources: {{ r.intel.data.active_sources | join(', ') or 'none (offline mode)' }}</p>
<p class="muted">Each source is scaled to 0-100 and averaged per IOC. Blocklists that do not list an IOC are left out of its average rather than counted as clean.</p>
<table><tr><th>Indicator</th><th>Average</th><th>Source results (score / 100)</th></tr>
{% for x in r.intel.data.results %}<tr><td><code>{{ x.value }}</code> ({{ x.kind }})</td>
<td><b>{{ x.average if x.average is not none else '-' }}</b> {{ x.label }}{% if x.n %}<br><span class="muted">{{ x.n }} source{{ 's' if x.n != 1 else '' }}, max {{ x.max }}</span>{% endif %}</td>
<td>{% for o in x.sources %}{{ o.source }}: {{ o.score if o.score is not none else '-' }} &middot; {{ o.detail }}{% if o.cached %} (cached){% endif %}<br>{% endfor %}</td></tr>{% endfor %}
</table>

<h2>Recommended actions</h2>
<ol>{% for a in r.actions %}<li>{{ a }}</li>{% endfor %}</ol>

<h2>Ticket note</h2>
<pre style="background:#f6f6f6;padding:12px;border-radius:6px;white-space:pre-wrap;font-size:12px">{{ ticket }}</pre>
<p class="muted">Automated analysis is advisory. A human analyst makes the final call.</p>
</body></html>"""

_env = Environment(autoescape=select_autoescape(["html"]))


def intel_line(r) -> str:
    d = r.intel.data
    if d.get("overall") is None:
        return "no intel data for the IOCs"
    worst = max((e for e in d["results"] if e["average"] is not None), key=lambda e: e["average"])
    n = worst["n"]
    return (f"highest IOC average {d['overall']}/100 ({worst['value']}, {n} source{'s' if n != 1 else ''}); "
            f"{d['rated_iocs']} of {len(d['results'])} IOCs rated")


def ticket_note(r) -> str:
    techs = ", ".join(t["id"] for t in r.attack) or "none"
    top = []
    for f in r.findings:
        if f.points >= 12 and f.title not in top:
            top.append(f.title)
    top = top[:5]
    return (
        "PHISHING ANALYSIS\n"
        f"Sender: {r.mail.from_addr}  Subject: {r.mail.subject[:90]}\n"
        f"Verdict: {r.verdict.upper()} (score {r.score}/100, {r.confidence} confidence)\n"
        f"SPF/DKIM/DMARC: {r.headers.data['auth']['spf']}/{r.headers.data['auth']['dkim']}/{r.headers.data['auth']['dmarc']}\n"
        f"Key findings: {'; '.join(top) or 'none'}\n"
        f"Threat intel: {intel_line(r)}\n"
        f"ATT&CK: {techs}\n"
        f"IOCs: domains={', '.join(r.iocs['domains']) or 'none'}; ips={', '.join(r.iocs['ips']) or 'none'}; hashes={len(r.iocs['hashes'])}\n"
        f"Action: {r.actions[0]}\n"
        f"Escalate to L2: {'Yes' if r.verdict == 'malicious' else 'No'}"
    )


def render_html(r) -> str:
    return _env.from_string(TEMPLATE).render(r=r, ticket=ticket_note(r), now=datetime.now().strftime("%Y-%m-%d %H:%M"))


def render_pdf(r):
    """Return PDF bytes, or None if WeasyPrint (and its system libraries) is not available."""
    try:
        from weasyprint import HTML
    except Exception:
        return None
    try:
        return HTML(string=render_html(r)).write_pdf()
    except Exception:
        return None
