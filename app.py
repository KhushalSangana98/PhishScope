"""PhishScope web UI, styled as a SOC analyst console.  Run with:  python -m streamlit run app.py"""
import hashlib
import os
from datetime import datetime
from html import escape

import pandas as pd
import streamlit as st

from phishscope.analyzer import analyze
from phishscope.intel import env_file_status, source_status
from phishscope.report import render_html, render_pdf, ticket_note

st.set_page_config(page_title="PhishScope | Email threat analysis", page_icon="🛡️", layout="wide")


def _load_streamlit_secrets():
    """On Streamlit Community Cloud, API keys live in the app's Secrets, not in a .env file.
    Copy them into the environment so the intel module finds them. Values are never displayed."""
    try:
        for k in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "VT_DAILY_LIMIT", "ABUSEIPDB_DAILY_LIMIT"):
            if k in st.secrets and not os.getenv(k):
                os.environ[k] = str(st.secrets[k])
    except Exception:  # no secrets configured (normal on a laptop)
        pass


_load_streamlit_secrets()

# ---------- look and feel ----------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Inter:wght@400;500;600&display=swap');
:root{--bg:#070b14;--panel:#0e1626;--panel2:#121c30;--line:#1f2c45;--text:#d7e3f4;--muted:#7f8ea8;
--cyan:#22d3ee;--red:#f43f5e;--amber:#f59e0b;--green:#22c55e;--mono:'JetBrains Mono',Consolas,monospace}
html,body,[class*="css"]{font-family:'Inter',system-ui,sans-serif}
.stApp{background:radial-gradient(1200px 500px at 80% -10%,rgba(34,211,238,.07),transparent 60%),var(--bg)}
#MainMenu,footer{visibility:hidden}
header[data-testid="stHeader"]{background:transparent}
[data-testid="stAppDeployButton"],.stAppDeployButton{display:none !important}
.block-container{padding-top:1.2rem;max-width:1280px}
section[data-testid="stSidebar"]{background:#09101d;border-right:1px solid var(--line)}
[data-testid="stSidebarHeader"]{height:0;min-height:0;padding:0;margin:0}
[data-testid="stLogoSpacer"]{display:none}
[data-testid="stSidebarCollapseButton"]{position:absolute;top:14px;right:12px;z-index:5}
[data-testid="stSidebarUserContent"]{padding-top:18px;padding-bottom:14px !important;min-height:calc(100vh - 8px);box-sizing:border-box;display:flex;flex-direction:column}
[data-testid="stSidebarUserContent"]>div{flex:1;display:flex;flex-direction:column}
[data-testid="stSidebarUserContent"] [data-testid="stVerticalBlock"]{flex:1}
[data-testid="stSidebarUserContent"] [data-testid="stVerticalBlock"]>div:has(.ps-credit){margin-top:auto}
.ps-credit{display:flex;align-items:center;gap:10px;border-top:1px solid var(--line);padding:14px 0 6px}
.ps-av{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;font-family:var(--mono);font-size:12px;
 color:var(--cyan);border:1px solid rgba(34,211,238,.5);background:rgba(34,211,238,.1);flex:none}
.ps-credit .l{font-family:var(--mono);font-size:10px;letter-spacing:1.4px;color:var(--muted)}
.ps-credit .n{font-size:14px;color:#fff;font-weight:500}
.src-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;font-family:var(--mono);font-size:12px;color:var(--text);padding:2px 0}
.ioc-card{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:14px 16px;margin-bottom:12px}
.ioc-head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.ioc-val{font-family:var(--mono);font-size:14px;color:#fff;word-break:break-all}
.ioc-avg{font-family:var(--mono);font-size:22px;font-weight:600}
.ioc-bar{height:6px;border-radius:3px;background:#1f2c45;overflow:hidden;margin:10px 0 8px}
.ioc-bar i{display:block;height:100%}
.src-t{width:100%;border-collapse:collapse;font-size:12px}
.src-t td{padding:6px 8px;border-top:1px solid var(--line);vertical-align:top}
.src-t td:first-child{font-family:var(--mono);color:#fff;width:150px}
.src-t td:nth-child(2){font-family:var(--mono);width:60px;text-align:right}
.src-t td:last-child{color:var(--muted)}
.ps-top{display:flex;justify-content:space-between;align-items:center;border:1px solid var(--line);background:var(--panel);
 border-radius:12px;padding:14px 20px;margin-bottom:16px}
.ps-brand{display:flex;align-items:center;gap:12px}
.ps-logo{width:38px;height:38px;border-radius:9px;display:grid;place-items:center;background:rgba(34,211,238,.12);
 border:1px solid rgba(34,211,238,.4);color:var(--cyan);font-size:20px}
.ps-title{font-weight:600;font-size:20px;letter-spacing:.3px;color:#fff}
.ps-sub{font-family:var(--mono);font-size:11px;color:var(--muted);letter-spacing:1.5px}
.ps-meta{font-family:var(--mono);font-size:12px;color:var(--muted);text-align:right;line-height:1.6}
.ps-meta b{color:var(--cyan);font-weight:600}
.ps-card{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:16px 18px;height:100%;min-height:124px}
.chip.sm{font-size:10px;padding:1px 6px;letter-spacing:.3px}
.ps-label{font-family:var(--mono);font-size:11px;letter-spacing:1.4px;color:var(--muted);text-transform:uppercase;margin-bottom:6px}
.ps-val{font-family:var(--mono);font-size:18px;color:#fff;word-break:break-all}
.ps-verdict{display:flex;gap:24px;align-items:center;border-radius:14px;padding:20px 24px;border:1px solid;margin-bottom:16px}
.ps-v-malicious{background:linear-gradient(90deg,rgba(244,63,94,.14),rgba(244,63,94,.03));border-color:rgba(244,63,94,.55)}
.ps-v-suspicious{background:linear-gradient(90deg,rgba(245,158,11,.14),rgba(245,158,11,.03));border-color:rgba(245,158,11,.55)}
.ps-v-benign{background:linear-gradient(90deg,rgba(34,197,94,.12),rgba(34,197,94,.03));border-color:rgba(34,197,94,.5)}
.ps-vword{font-family:var(--mono);font-size:30px;font-weight:600;letter-spacing:2px}
.ps-vtext{color:var(--text);font-size:14px;line-height:1.6;margin-top:6px}
.chip{display:inline-block;font-family:var(--mono);font-size:11px;padding:2px 9px;border-radius:6px;border:1px solid;letter-spacing:.5px;white-space:nowrap}
.c-red{color:#fda4af;border-color:rgba(244,63,94,.5);background:rgba(244,63,94,.12)}
.c-amber{color:#fcd34d;border-color:rgba(245,158,11,.5);background:rgba(245,158,11,.12)}
.c-green{color:#86efac;border-color:rgba(34,197,94,.45);background:rgba(34,197,94,.1)}
.c-cyan{color:#a5f3fc;border-color:rgba(34,211,238,.45);background:rgba(34,211,238,.1)}
.c-gray{color:#a9b6cc;border-color:var(--line);background:var(--panel2)}
.pipe{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0 6px}
.pipe-step{flex:1;min-width:120px;border:1px solid var(--line);background:var(--panel);border-radius:10px;padding:10px 12px}
.pipe-step .n{font-family:var(--mono);font-size:11px;color:var(--muted);letter-spacing:1px}
.pipe-step .s{font-size:14px;color:#fff;margin-top:2px}
.pipe-bar{height:3px;border-radius:2px;margin-top:8px}
.f-row{display:grid;grid-template-columns:84px minmax(0,1fr) 70px;gap:14px;align-items:start;border:1px solid var(--line);
 background:var(--panel);border-radius:10px;padding:12px 14px;margin-bottom:8px;border-left-width:3px}
.f-high{border-left-color:var(--red)}.f-medium{border-left-color:var(--amber)}.f-info{border-left-color:var(--green)}
.f-title{color:#fff;font-weight:500;font-size:14px}
.f-detail{color:var(--muted);font-size:13px;margin-top:2px}
.f-ev{font-family:var(--mono);font-size:12px;color:#a5f3fc;background:#08111f;border:1px solid var(--line);border-radius:6px;
 padding:5px 8px;margin-top:7px;word-break:break-all}
.f-pts{font-family:var(--mono);font-size:15px;text-align:right;color:#fff}
.hop{display:flex;gap:12px;align-items:flex-start;margin:0 0 10px}
.hop .dot{width:26px;height:26px;border-radius:50%;flex:none;display:grid;place-items:center;font-family:var(--mono);font-size:11px;
 color:var(--cyan);border:1px solid rgba(34,211,238,.5);background:rgba(34,211,238,.08)}
.hop .txt{font-family:var(--mono);font-size:12px;color:var(--text);background:var(--panel);border:1px solid var(--line);
 border-radius:8px;padding:8px 10px;word-break:break-all;flex:1}
.kv{display:grid;grid-template-columns:170px minmax(0,1fr);gap:0;border:1px solid var(--line);border-radius:10px;overflow:hidden}
.kv div{padding:9px 12px;border-bottom:1px solid var(--line);font-size:13px}
.kv div:nth-child(odd){color:var(--muted);font-family:var(--mono);font-size:11px;letter-spacing:1px;text-transform:uppercase;background:var(--panel2)}
.kv div:nth-child(even){font-family:var(--mono);color:#fff;word-break:break-all;background:var(--panel)}
.empty{border:1px dashed #2a3a5c;border-radius:14px;padding:34px;text-align:center;background:rgba(14,22,38,.6)}
.empty h3{color:#fff;font-weight:600;margin:6px 0}
.empty p{color:var(--muted)}
.steps{display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin-top:18px}
.steps span{font-family:var(--mono);font-size:12px;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:6px 12px;background:var(--panel)}
.stTabs [data-baseweb="tab-list"]{gap:4px;border-bottom:1px solid var(--line)}
.stTabs button[role="tab"]{padding:8px 14px}
.stTabs button[role="tab"] p{font-family:var(--mono);font-size:12px;letter-spacing:1.2px;text-transform:uppercase}
div[data-testid="stFileUploader"] section{background:var(--panel);border:1px dashed #2a3a5c}
.stButton>button[kind="primary"]{font-family:var(--mono);letter-spacing:1.5px;font-weight:600;width:100%}
.sb-h{font-family:var(--mono);font-size:11px;letter-spacing:1.5px;color:var(--muted);margin:14px 0 6px}
.sb-row{display:flex;justify-content:space-between;font-family:var(--mono);font-size:12px;color:var(--text);padding:3px 0}
.dot-on{color:var(--green)}.dot-off{color:#475569}
</style>
""", unsafe_allow_html=True)

VERDICT_COLOR = {"malicious": "#f43f5e", "suspicious": "#f59e0b", "benign": "#22c55e"}
LEVEL_CHIP = {"high": ("c-red", "HIGH"), "medium": ("c-amber", "MED"), "info": ("c-green", "INFO")}


def chip(text, cls):
    return f"<span class='chip {cls}'>{escape(str(text))}</span>"


def auth_chip(label, value):
    v = (value or "none").lower()
    cls = "c-green" if v == "pass" else "c-red" if v in ("fail", "softfail") else "c-amber"
    return chip(f"{label} {v.upper()}", cls + " sm")


def gauge(score, color):
    """Semi-circle risk gauge as inline SVG."""
    import math
    angle = math.pi * (1 - score / 100)
    x, y = 90 + 70 * math.cos(angle), 90 - 70 * math.sin(angle)
    large = 0
    return f"""<svg width="180" height="110" viewBox="0 0 180 110" role="img" aria-label="Risk score {score} of 100">
<path d="M20 90 A70 70 0 0 1 160 90" fill="none" stroke="#1f2c45" stroke-width="12" stroke-linecap="round"/>
<path d="M20 90 A70 70 0 {large} 1 {x:.1f} {y:.1f}" fill="none" stroke="{color}" stroke-width="12" stroke-linecap="round"/>
<text x="90" y="82" text-anchor="middle" font-family="JetBrains Mono,monospace" font-size="30" font-weight="600" fill="#fff">{score}</text>
<text x="90" y="102" text-anchor="middle" font-family="JetBrains Mono,monospace" font-size="10" fill="#7f8ea8" letter-spacing="2">RISK / 100</text>
</svg>"""


def card(label, value_html):
    return f"<div class='ps-card'><div class='ps-label'>{escape(label)}</div><div class='ps-val'>{value_html}</div></div>"


def kv_table(rows):
    cells = "".join(f"<div>{escape(k)}</div><div>{escape(str(v) or '-')}</div>" for k, v in rows)
    return f"<div class='kv'>{cells}</div>"


# ---------- sidebar ----------
with st.sidebar:
    st.markdown("<div class='ps-title' style='font-size:17px'>🛡️ PhishScope</div><div class='ps-sub'>EMAIL THREAT ANALYSIS</div>", unsafe_allow_html=True)
    st.markdown("<div class='sb-h'>EVIDENCE</div>", unsafe_allow_html=True)
    up = st.file_uploader("Drop a .eml or .msg file", type=["eml", "msg"], label_visibility="collapsed")
    use_sample = st.checkbox("Use a built-in sample")
    sample = None
    if use_sample:
        choice = st.selectbox("Sample", ["samples/phishing_sample.eml", "samples/legit_sample.eml"], label_visibility="collapsed")
        sample = (open(choice, "rb").read(), choice.split("/")[-1])
    run = st.button("RUN ANALYSIS", type="primary")

    st.markdown("<div class='sb-h'>THREAT INTEL</div>", unsafe_allow_html=True)
    use_online = st.toggle("Online lookups", value=False,
                           help="Needs free API keys in .env. Sends IPs, domains and hashes to third parties. "
                                "Keep off for real company email unless your policy allows it.")
    rows = ["<div class='sb-row'><span>Analysis engine</span><span class='dot-on'>● 5/5 online</span></div>"]
    for name, ready in source_status():
        if name == "Local feeds":
            state, cls = "ready", "dot-on"
        elif not ready:
            continue  # sources without a key are not shown
        elif not use_online:
            state, cls = "off", "dot-off"
        else:
            state, cls = "ready", "dot-on"
        rows.append(f"<div class='src-row'><span>{escape(name)}</span><span class='{cls}'>● {state}</span></div>")
    st.markdown("<div class='sb-h'>INTEL SOURCES</div>" + "".join(rows), unsafe_allow_html=True)
    envs = env_file_status()
    keys_ready = any(ready for name, ready in source_status() if name != "Local feeds")
    if not keys_ready:
        if envs["lookalikes"]:
            hint = f"Found {', '.join(envs['lookalikes'])}: rename it to .env to use your API keys."
            st.markdown(f"<div style='font-size:11px;color:#f59e0b;margin-top:6px'>{escape(hint)}</div>", unsafe_allow_html=True)
        elif envs["exists"]:
            st.markdown("<div style='font-size:11px;color:#f59e0b;margin-top:6px'>.env found, but no key in it has a value. "
                        "Put each key right after the = sign, then click RUN ANALYSIS again.</div>", unsafe_allow_html=True)
        else:
            st.markdown("<div style='font-size:11px;color:#7f8ea8;margin-top:6px'>Offline mode: running on local feeds only.</div>", unsafe_allow_html=True)
    elif not use_online:
        st.markdown("<div style='font-size:11px;color:#7f8ea8;margin-top:6px'>Switch on Online lookups to query the intel sources. "
                    "Every IOC is checked; VirusTotal lookups are paced at 4 per minute.</div>", unsafe_allow_html=True)
    st.markdown("<div class='sb-h'>SAFETY</div><div style='font-size:12px;color:#7f8ea8'>Attachments are hashed and inspected statically. Nothing is opened or executed.</div>", unsafe_allow_html=True)
    st.markdown("<div class='ps-credit'><div class='ps-av'>KS</div><div><div class='l'>DEVELOPED BY</div>"
                "<div class='n'>Khushal Sangana</div></div></div>", unsafe_allow_html=True)

if run:
    if sample:
        st.session_state["raw"], st.session_state["name"] = sample
    elif up is not None:
        st.session_state["raw"], st.session_state["name"] = up.getvalue(), up.name
    else:
        st.session_state.pop("raw", None)
        st.sidebar.error("Upload an email file or tick the sample box first.")

# ---------- top bar ----------
has_case = "raw" in st.session_state
case_id = hashlib.sha256(st.session_state["raw"]).hexdigest()[:10].upper() if has_case else "----------"
st.markdown(f"""
<div class='ps-top'>
 <div class='ps-brand'><div class='ps-logo'>⛨</div>
  <div><div class='ps-title'>PhishScope</div><div class='ps-sub'>SOC // PHISHING EMAIL TRIAGE CONSOLE</div></div></div>
 <div class='ps-meta'>CASE <b>PS-{case_id}</b><br>{datetime.now().strftime('%Y-%m-%d %H:%M')} · MODE {'ONLINE' if use_online else 'OFFLINE'}</div>
</div>""", unsafe_allow_html=True)

if not has_case:
    st.markdown("""
<div class='empty'>
 <div style='font-size:38px'>📨</div>
 <h3>No evidence loaded</h3>
 <p>Upload a suspicious <code>.eml</code> or <code>.msg</code> file in the sidebar, or tick the built-in sample, then run the analysis.</p>
 <div class='steps'><span>01 PARSE</span><span>02 HEADERS</span><span>03 LINKS</span><span>04 BODY</span><span>05 ATTACHMENTS</span><span>06 INTEL</span><span>07 VERDICT</span></div>
</div>""", unsafe_allow_html=True)
    st.stop()

try:
    msg = ("Analyzing and querying threat intel... VirusTotal's free tier allows 4 lookups per minute, "
           "so emails with many links can take a minute or two." if use_online else "Analyzing...")
    with st.spinner(msg):
        r = analyze(st.session_state["raw"], st.session_state["name"], use_online=use_online)
except Exception as exc:
    st.error(f"Could not analyze this file: {type(exc).__name__}: {exc}")
    st.stop()

color = VERDICT_COLOR[r.verdict]

# ---------- verdict panel ----------
st.markdown(f"""
<div class='ps-verdict ps-v-{r.verdict}'>
 <div>{gauge(r.score, color)}</div>
 <div style='flex:1'>
  <div class='ps-label'>Verdict</div>
  <div class='ps-vword' style='color:{color}'>{r.verdict.upper()}</div>
  <div style='margin-top:6px'>{chip(r.confidence.upper() + ' CONFIDENCE', 'c-gray')} {chip('ESCALATE TO L2' if r.verdict == 'malicious' else 'NO ESCALATION', 'c-red' if r.verdict == 'malicious' else 'c-gray')}</div>
  <div class='ps-vtext'>{escape(r.summary)}</div>
 </div>
</div>""", unsafe_allow_html=True)

# ---------- KPI cards ----------
a = r.headers.data["auth"]
c = st.columns(4)
c[0].markdown(card("Authentication", f"<div style='display:flex;flex-direction:column;gap:4px;align-items:flex-start'>{auth_chip('SPF', a['spf'])}{auth_chip('DKIM', a['dkim'])}{auth_chip('DMARC', a['dmarc'])}</div>"), unsafe_allow_html=True)
c[1].markdown(card("Sender domain", f"<span style='font-size:15px'>{escape(r.headers.data.get('from_domain') or 'unknown')}</span>"), unsafe_allow_html=True)
c[2].markdown(card("Origin IP", escape(r.headers.data["origin_ip"] or "not found")), unsafe_allow_html=True)
ov = r.intel.data["overall"]
if ov is None:
    intel_html = "n/a<div style='font-size:11px;color:#7f8ea8;margin-top:6px'>no intel data</div>"
else:
    icol = "#f43f5e" if ov >= 70 else "#f59e0b" if ov >= 40 else "#22c55e"
    intel_html = (f"<span style='color:{icol}'>{ov}</span><span style='font-size:12px;color:#7f8ea8'> / 100</span>"
                  f"<div style='font-size:11px;color:#7f8ea8;margin-top:6px'>highest IOC average · {r.intel.data['rated_iocs']} of {len(r.intel.data['results'])} IOCs rated</div>")
c[3].markdown(card("Threat intel score", intel_html), unsafe_allow_html=True)

# ---------- pipeline strip ----------
cats = [("01", "Headers", "header"), ("02", "Links", "link"), ("03", "Body", "body"), ("04", "Attachments", "attachment"), ("05", "Threat intel", "intel")]
steps = []
for num, label, cat in cats:
    pts = sum(f.points for f in r.findings if f.category == cat and f.points > 0)
    hits = sum(1 for f in r.findings if f.category == cat and f.points > 0)
    col = "#f43f5e" if pts >= 25 else "#f59e0b" if pts > 0 else "#22c55e"
    status = f"{hits} hit{'s' if hits != 1 else ''} · +{pts}" if hits else "clean"
    steps.append(f"<div class='pipe-step'><div class='n'>{num} {label.upper()}</div><div class='s'>{status}</div><div class='pipe-bar' style='background:{col}'></div></div>")
st.markdown(f"<div class='pipe'>{''.join(steps)}</div>", unsafe_allow_html=True)

# ---------- detail tabs ----------
tabs = st.tabs(["Findings", "Headers", "Links", "Attachments", "Threat intel", "IOCs", "Report"])

with tabs[0]:
    # Merge repeated findings (same title) into one row with all their evidence; hide 0-point notes
    groups = {}
    for f in r.findings:
        if f.points == 0:
            continue
        g = groups.setdefault(f.title, {"f": f, "n": 0, "ev": []})
        g["n"] += 1
        if f.evidence and f.evidence not in g["ev"]:
            g["ev"].append(f.evidence)
    left, right = st.columns([2.2, 1])
    with left:
        html_rows = []
        for g in groups.values():
            f = g["f"]
            cls, word = LEVEL_CHIP[f.level()]
            tag = chip(f.attack, "c-cyan") if f.attack else ""
            ev = "".join(f"<div class='f-ev'>{escape(e)}</div>" for e in g["ev"][:3])
            times = f"<div style='font-size:11px;color:#7f8ea8'>×{g['n']}</div>" if g["n"] > 1 else ""
            html_rows.append(
                f"<div class='f-row f-{f.level()}'><div>{chip(word, cls)}<div style='margin-top:6px'>{tag}</div></div>"
                f"<div><div class='f-title'>{escape(f.title)}</div><div class='f-detail'>{escape(f.detail)}</div>{ev}</div>"
                f"<div class='f-pts'>{f.points:+d}{times}</div></div>")
        st.markdown("".join(html_rows) or "<div class='ps-card'>No findings.</div>", unsafe_allow_html=True)
    with right:
        attack = "".join(f"<div style='margin:0 0 8px'>{chip(t['id'], 'c-cyan')} <span style='font-size:13px'>{escape(t['name'])}</span></div>" for t in r.attack) or "<span style='color:#7f8ea8'>No techniques mapped</span>"
        st.markdown(f"<div class='ps-card'><div class='ps-label'>MITRE ATT&amp;CK</div>{attack}</div>", unsafe_allow_html=True)
        st.write("")
        acts = "".join(f"<div style='display:flex;gap:10px;margin:0 0 8px;font-size:13px'><span style='font-family:var(--mono);color:var(--cyan)'>{i:02d}</span><span>{escape(x)}</span></div>" for i, x in enumerate(r.actions, 1))
        st.markdown(f"<div class='ps-card'><div class='ps-label'>Response playbook</div>{acts}</div>", unsafe_allow_html=True)

with tabs[1]:
    m = r.mail
    left, right = st.columns([1, 1])
    with left:
        st.markdown("<div class='ps-label'>Sender analysis</div>", unsafe_allow_html=True)
        rows = [
            ("Subject", m.subject), ("Display name", m.from_display), ("From", m.from_addr),
            ("Reply-To", m.reply_to if m.reply_to != m.from_addr else ""),
            ("Return-Path", m.return_path if m.return_path != m.from_addr else ""),
            ("To", ", ".join(m.to)), ("Date", m.date), ("Message-ID", m.message_id),
            ("X-Mailer", r.headers.data.get("mailer", "")),
        ]
        st.markdown(kv_table([(k, v) for k, v in rows if v]), unsafe_allow_html=True)
    with right:
        st.markdown("<div class='ps-label'>Delivery path (oldest hop first)</div>", unsafe_allow_html=True)
        hops = r.headers.data["hops"]
        if hops:
            st.markdown("".join(f"<div class='hop'><div class='dot'>{i}</div><div class='txt'>{escape(h['raw'])}</div></div>" for i, h in enumerate(hops, 1)), unsafe_allow_html=True)
        else:
            st.markdown("<div class='ps-card'>No Received headers found.</div>", unsafe_allow_html=True)
    with st.expander("Raw headers"):
        st.code("\n".join(f"{k}: {v}" for k, v in m.raw_headers), language=None)

with tabs[2]:
    links = r.links.data["links"]
    if links:
        st.dataframe(pd.DataFrame([{"Displayed text": x["text"] or "(bare URL)", "Real destination (defanged)": x["defanged"],
                                    "Flags": ", ".join(x["flags"]) or "clean"} for x in links]), width="stretch", hide_index=True)
    else:
        st.info("No links found in this email.")

with tabs[3]:
    atts = r.attachments.data["attachments"]
    if atts:
        st.dataframe(pd.DataFrame([{"File": x["filename"], "Detected type": x["detected"],
                                    "Flags": ", ".join(x["flags"]) or "clean", "SHA256": x["sha256"]} for x in atts]), width="stretch", hide_index=True)
    else:
        st.info("No attachments.")

with tabs[4]:
    d = r.intel.data
    active = ["Local feeds"] + d["active_sources"]
    usage = d.get("usage") or {}
    usage_txt = "  ·  used today: " + ", ".join(f"{k} {v['used']}/{v['limit']}" for k, v in usage.items()) if usage else ""
    st.caption("Sources: " + ", ".join(active)
               + ("" if d["active_sources"] else " (online lookups off)")
               + "  ·  each IOC's score is the average of the sources that rated it" + usage_txt)
    res = sorted(d["results"], key=lambda e: -1 if e["average"] is None else e["average"], reverse=True)
    if not res:
        st.info("No indicators to look up.")
    for e in res:
        avg = e["average"]
        col = "#7f8ea8" if avg is None else "#f43f5e" if avg >= 70 else "#f59e0b" if avg >= 40 else "#22c55e"
        lab_cls = {"malicious": "c-red", "suspicious": "c-amber", "low risk": "c-amber", "clean": "c-green"}.get(e["label"], "c-gray")
        meta = f"{e['n']} source{'s' if e['n'] != 1 else ''} rated · max {e['max']}" if e["n"] else "no source had data"
        src_rows = ""
        for o in e["sources"]:
            if o.get("score") is None and not o.get("error"):
                continue  # e.g. "not listed" in a local feed: not part of the average, so not shown
            sc = "-" if o.get("score") is None else str(o["score"])
            sc_col = "#7f8ea8" if o.get("score") is None else "#f43f5e" if o["score"] >= 70 else "#f59e0b" if o["score"] >= 40 else "#22c55e"
            cached = " (cached)" if o.get("cached") else ""
            src_rows += (f"<tr><td>{escape(o['source'])}</td>"
                         f"<td style='color:{sc_col}'>{sc}</td><td>{escape(o['detail'])}{cached}</td></tr>")
        st.markdown(f"""
<div class='ioc-card'>
 <div class='ioc-head'>
  <div>{chip(e['kind'].upper(), 'c-cyan')} <span class='ioc-val'>{escape(e['value'])}</span></div>
  <div style='display:flex;align-items:center;gap:10px'>{chip(e['label'].upper(), lab_cls)}
   <span class='ioc-avg' style='color:{col}'>{'-' if avg is None else avg}</span><span style='color:#7f8ea8;font-size:12px'>avg / 100</span></div>
 </div>
 <div class='ioc-bar'><i style='width:{avg or 0}%;background:{col}'></i></div>
 <div style='font-size:12px;color:#7f8ea8;margin-bottom:6px'>{meta}</div>
 {f"<table class='src-t'>{src_rows}</table>" if src_rows else ""}
</div>""", unsafe_allow_html=True)

with tabs[5]:
    i = r.iocs
    lines = [f"sender      {i['sender']}"] + ([f"reply-to    {i['reply_to']}"] if i["reply_to"] else [])
    lines += [f"ip          {x}" for x in i["ips"]] + [f"domain      {x}" for x in i["domains"]]
    lines += [f"url         {x}" for x in i["urls"]] + [f"sha256      {h}  ({n})" for h, n in zip(i["hashes"], i["filenames"])]
    st.caption("Defanged and ready to paste into a ticket or blocklist request.")
    st.code("\n".join(lines), language=None)

with tabs[6]:
    st.caption("Ticket note")
    st.code(ticket_note(r), language=None)
    d1, d2, _ = st.columns([1, 1, 2])
    d1.download_button("Download HTML report", render_html(r), file_name=f"PS-{case_id}_report.html", mime="text/html")
    pdf = render_pdf(r)
    if pdf:
        d2.download_button("Download PDF report", pdf, file_name=f"PS-{case_id}_report.pdf", mime="application/pdf")
    else:
        d2.caption("PDF needs WeasyPrint. Print the HTML report to PDF instead.")
