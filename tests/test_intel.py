"""Intel tests with faked HTTP responses, so no network or API keys are needed."""
import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import phishscope.intel as intel  # noqa: E402

ALL_KEYS = ["VT_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "GREYNOISE_API_KEY", "PULSEDIVE_API_KEY", "ABUSECH_AUTH_KEY"]


class Resp:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Isolated cache and feeds, all keys set."""
    monkeypatch.setattr(intel, "CACHE_PATH", tmp_path / "cache.sqlite")
    monkeypatch.setattr(intel.Cache.__init__, "__defaults__", (tmp_path / "cache.sqlite",))
    empty = tmp_path / "feeds"
    empty.mkdir()
    monkeypatch.setattr(intel.OfflineFeeds.__init__, "__defaults__", (empty,))
    monkeypatch.setattr(intel, "load_env", lambda *a, **k: None)
    for k in ALL_KEYS:
        monkeypatch.setenv(k, "test-key")
    return tmp_path


def fake_bad_ip(monkeypatch):
    def get(url, **kw):
        if "virustotal" in url:
            return Resp({"data": {"attributes": {"last_analysis_stats": {"malicious": 6, "suspicious": 0, "harmless": 60, "undetected": 24}}}})
        if "abuseipdb" in url:
            return Resp({"data": {"abuseConfidenceScore": 90, "totalReports": 120, "countryCode": "RO"}})
        if "otx" in url:
            return Resp({"pulse_info": {"count": 3}})
        if "greynoise" in url:
            return Resp({"classification": "malicious", "riot": False, "noise": True})
        if "pulsedive" in url:
            return Resp({"risk": "high"})
        raise AssertionError(url)

    def post(url, **kw):
        if "urlhaus" in url:
            return Resp({"query_status": "ok", "urls": [{"url_status": "online"}, {"url_status": "offline"}]})
        if "threatfox" in url:
            return Resp({"query_status": "no_result", "data": "Your search did not yield any results"})
        raise AssertionError(url)

    monkeypatch.setattr(intel.requests, "get", get)
    monkeypatch.setattr(intel.requests, "post", post)


def test_env_file_ignores_comments_and_blanks(tmp_path, monkeypatch):
    for k in ALL_KEYS:
        monkeypatch.delenv(k, raising=False)
    f = tmp_path / ".env"
    f.write_text("VT_API_KEY=            # virustotal.com\nOTX_API_KEY=abc123   # otx\nPULSEDIVE_API_KEY=\n")
    intel.load_env(f)
    import os
    assert "VT_API_KEY" not in os.environ
    assert os.environ["OTX_API_KEY"] == "abc123"
    assert "PULSEDIVE_API_KEY" not in os.environ


def test_env_file_from_windows_notepad(tmp_path, monkeypatch):
    for k in ALL_KEYS:
        monkeypatch.delenv(k, raising=False)
    import os
    bom = tmp_path / "bom.env"
    bom.write_bytes("\ufeffVT_API_KEY=key1\r\nOTX_API_KEY=key2\r\n".encode("utf-8"))
    intel.load_env(bom)
    assert os.environ["VT_API_KEY"] == "key1" and os.environ["OTX_API_KEY"] == "key2"
    for k in ALL_KEYS:
        monkeypatch.delenv(k, raising=False)
    u16 = tmp_path / "u16.env"
    u16.write_bytes("ABUSEIPDB_API_KEY=key3\r\n".encode("utf-16"))
    intel.load_env(u16)
    assert os.environ["ABUSEIPDB_API_KEY"] == "key3"


def test_normalizers():
    assert intel.vt_score(0) == 0 and intel.vt_score(1) == 30 and intel.vt_score(6) == 80 and intel.vt_score(20) == 100
    assert intel.otx_score(0) == 0 and intel.otx_score(3) == 55 and intel.otx_score(50) == 75


def test_average_of_all_sources_for_bad_ip(env, monkeypatch):
    fake_bad_ip(monkeypatch)
    s = intel.enrich({"ips": ["198.51.100.77"]})
    e = s.data["results"][0]
    by = {x["source"]: x for x in e["sources"]}
    # VT 80, AbuseIPDB 90, OTX 55, GreyNoise 90, Pulsedive 75, URLhaus 100.
    # ThreatFox and the local feed did not list it, so they are left out instead of counting as 0.
    assert by["ThreatFox"]["score"] is None and by["Local feed"]["score"] is None
    assert e["n"] == 6
    assert e["average"] == round((80 + 90 + 55 + 90 + 75 + 100) / 6)
    assert e["max"] == 100 and e["label"] == "malicious"
    assert s.data["overall"] == e["average"]
    assert any(f.title == "IOC rated malicious by threat intel" and f.points == 30 for f in s.findings)


def test_clean_answers_count_as_zero(env, monkeypatch):
    def get(url, **kw):
        if "virustotal" in url:
            return Resp({"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}})
        if "abuseipdb" in url:
            return Resp({"data": {"abuseConfidenceScore": 0, "totalReports": 0, "countryCode": "US"}})
        if "otx" in url:
            return Resp({"pulse_info": {"count": 0}})
        if "greynoise" in url:
            return Resp({"classification": "benign", "riot": True, "name": "Google"})
        if "pulsedive" in url:
            return Resp({"risk": "none"})
        raise AssertionError(url)
    monkeypatch.setattr(intel.requests, "get", get)
    monkeypatch.setattr(intel.requests, "post", lambda url, **kw: Resp({"query_status": "no_results"}))
    e = intel.enrich({"ips": ["8.8.8.8"]}).data["results"][0]
    assert e["average"] == 0 and e["n"] == 5 and e["label"] == "clean"


def test_failed_sources_are_excluded_not_zeroed(env, monkeypatch):
    def get(url, **kw):
        if "abuseipdb" in url:
            return Resp({"data": {"abuseConfidenceScore": 80, "totalReports": 9, "countryCode": "NL"}})
        if "virustotal" in url:
            return Resp({}, status=429)  # rate limited
        raise requests.ConnectionError("down")
    monkeypatch.setattr(intel.requests, "get", get)
    monkeypatch.setattr(intel.requests, "post", lambda url, **kw: (_ for _ in ()).throw(requests.Timeout()))
    e = intel.enrich({"ips": ["198.51.100.9"]}).data["results"][0]
    errors = [x for x in e["sources"] if x.get("error")]
    assert any("rate limited" in x["detail"] for x in errors)
    assert e["n"] == 1 and e["average"] == 80


def test_hash_sources(env, monkeypatch):
    h = "a" * 64

    def get(url, **kw):
        if "virustotal" in url:
            return Resp({}, status=404)
        if "otx" in url:
            return Resp({"pulse_info": {"count": 0}})
        raise AssertionError(url)

    def post(url, **kw):
        if "mb-api" in url:
            return Resp({"query_status": "ok", "data": [{"signature": "AgentTesla"}]})
        if "threatfox" in url:
            return Resp({"query_status": "ok", "data": [{"confidence_level": 75, "threat_type": "payload", "malware_printable": "AgentTesla"}]})
        raise AssertionError(url)

    monkeypatch.setattr(intel.requests, "get", get)
    monkeypatch.setattr(intel.requests, "post", post)
    e = intel.enrich({"hashes": [h]}).data["results"][0]
    by = {x["source"]: x["score"] for x in e["sources"]}
    assert by == {"Local feed": None, "VirusTotal": 0, "AlienVault OTX": 0, "ThreatFox": 75, "MalwareBazaar": 100}
    assert e["average"] == round((0 + 0 + 75 + 100) / 4)


def test_cache_prevents_second_call(env, monkeypatch):
    calls = []

    def get(url, **kw):
        calls.append(url)
        return Resp({"data": {"abuseConfidenceScore": 50, "totalReports": 1, "countryCode": "DE"}})
    for k in ALL_KEYS:
        if k != "ABUSEIPDB_API_KEY":
            monkeypatch.delenv(k)
    monkeypatch.setattr(intel.requests, "get", get)
    intel.enrich({"ips": ["198.51.100.10"]})
    second = intel.enrich({"ips": ["198.51.100.10"]})
    assert len(calls) == 1
    assert second.data["results"][0]["sources"][1].get("cached")


def test_offline_only_uses_local_feed(env, monkeypatch, tmp_path):
    feeds = tmp_path / "feeds"
    (feeds / "x.txt").write_text("198.51.100.0/24\n")
    monkeypatch.setattr(intel.requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    s = intel.enrich({"ips": ["198.51.100.5", "192.0.2.1"]}, use_online=False)
    a, b = s.data["results"]
    assert a["average"] == 100 and b["average"] is None
    assert s.data["overall"] == 100 and s.data["active_sources"] == []
