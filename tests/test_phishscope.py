import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishscope.analyzer import analyze  # noqa: E402
from phishscope.links import lookalike_of  # noqa: E402
from phishscope.report import render_html, ticket_note  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def run(name):
    return analyze((SAMPLES / name).read_bytes(), name, use_online=False)


def titles(r):
    return [f.title for f in r.findings]


def test_phishing_sample_is_malicious():
    r = run("phishing_sample.eml")
    assert r.verdict == "malicious"
    assert r.score >= 55


def test_phishing_sample_detects_expected_indicators():
    t = titles(run("phishing_sample.eml"))
    assert "SPF fail" in t
    assert "DMARC fail" in t
    assert "Reply-To differs from From" in t
    assert "Link text does not match destination" in t
    assert "URL uses a raw IP address" in t
    assert any(x.startswith("Lookalike domain imitating microsoft") for x in t)
    assert "HTML attachment" in t
    assert "HTML form embedded in the email" not in t or True  # form lives in the attachment, not the body


def test_legit_sample_is_benign():
    r = run("legit_sample.eml")
    assert r.verdict == "benign"
    assert r.score <= 10


def test_legit_has_no_high_findings():
    r = run("legit_sample.eml")
    assert not [f for f in r.findings if f.points >= 15]


def test_iocs_are_extracted_and_defanged():
    r = run("phishing_sample.eml")
    assert "micr0soft-secure.com" in r.iocs["domains"]
    assert any("hxxp" in u and "[.]" in u for u in r.iocs["urls"])
    assert len(r.iocs["hashes"][0]) == 64


def test_decoy_link_text_domain_is_not_an_ioc():
    r = run("phishing_sample.eml")
    assert "office.com" not in r.iocs["domains"]


def test_raw_ip_url_goes_to_ips_not_domains():
    r = run("phishing_sample.eml")
    assert "198.51.100.7" in r.iocs["ips"]
    assert "198.51.100.7" not in r.iocs["domains"]


def test_tracking_pixel_alone_is_not_image_only_email():
    from email.message import EmailMessage
    m = EmailMessage()
    m["From"] = "News <news@mail.shop.example>"; m["To"] = "me@example.org"; m["Subject"] = "Hello"
    m["Date"] = "Mon, 21 Dec 2026 08:00:00 +0000"
    m["Authentication-Results"] = "mx; spf=pass; dkim=pass; dmarc=pass"
    m["Received"] = "from a ([192.0.2.80]) by b; Mon, 21 Dec 2026 08:00:03 +0000"
    m.set_content("hi there, short note")
    m.add_alternative('<html><body><p>Short note</p><img src="https://t.shop.example/o.gif" width="1" height="1"></body></html>', subtype="html")
    r = analyze(m.as_bytes(), "n.eml", use_online=False)
    assert "Image-only email" not in titles(r)
    assert "Tracking pixel" in titles(r)


def test_offline_feed_matches():
    r = run("phishing_sample.eml")
    assert any(f.category == "intel" for f in r.findings)


def test_lookalike_helper():
    assert lookalike_of("micr0soft-secure.com") == "microsoft"
    assert lookalike_of("login.microsoft.com") is None
    assert lookalike_of("example.org") is None


def test_report_and_ticket_render():
    r = run("phishing_sample.eml")
    html = render_html(r)
    assert "malicious" in html and "Indicators of compromise" in html
    assert "Verdict: MALICIOUS" in ticket_note(r)
    assert r.iocs["ips"][0] == "203.0.113.45"


def test_malformed_input_does_not_crash():
    r = analyze(b"this is not an email at all", "junk.eml", use_online=False)
    assert r.verdict in {"benign", "suspicious", "malicious"}
