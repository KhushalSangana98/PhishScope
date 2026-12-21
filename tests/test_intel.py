"""Intel tests with faked HTTP responses, so no network or API keys are needed."""
import os
import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import phishscope.intel as intel  # noqa: E402

ALL_KEYS = ["VT_API_KEY", "ABUSEIPDB_API_KEY"]
CLOCK = {"t": 0.0}
SLEPT = []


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
    """Isolated cache and feeds, both keys set."""
    monkeypatch.setattr(intel.Cache.__init__, "__defaults__", (tmp_path / "cache.sqlite",))
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    monkeypatch.setattr(intel.OfflineFeeds.__init__, "__defaults__", (feeds,))
    monkeypatch.setattr(intel, "load_env", lambda *a, **k: None)
    for k in ALL_KEYS:
        monkeypatch.setenv(k, "test-key")
    # Fake clock so pacing and retries are tested without real waiting
    CLOCK["t"] = 0.0
    SLEPT.clear()

    def fake_sleep(sec):
        SLEPT.append(sec)
        CLOCK["t"] += sec
    monkeypatch.setattr(intel, "SLEEP", fake_sleep)
    monkeypatch.setattr(intel, "RATE_LIMITERS", {"VirusTotal": intel.RateLimiter(4, clock=lambda: CLOCK["t"])})
    return tmp_path


def vt(bad):
    return Resp({"data": {"attributes": {"last_analysis_stats": {"malicious": bad, "suspicious": 0, "harmless": 60, "undetected": 30 - bad}}}})


def abuse(score):
    return Resp({"data": {"abuseConfidenceScore": score, "totalReports": score, "countryCode": "RO"}})


def test_only_two_online_sources():
    assert [s[0] for s in intel.SOURCES] == ["VirusTotal", "AbuseIPDB"]


def test_env_file_ignores_comments_and_blanks(tmp_path, monkeypatch):
    for k in ALL_KEYS:
        monkeypatch.delenv(k, raising=False)
    f = tmp_path / ".env"
    f.write_text("# comment\nVT_API_KEY=            # virustotal.com\nABUSEIPDB_API_KEY=abc123   # abuse\n")
    intel.load_env(f)
    assert "VT_API_KEY" not in os.environ
    assert os.environ["ABUSEIPDB_API_KEY"] == "abc123"


def test_env_file_from_windows_notepad(tmp_path, monkeypatch):
    for k in ALL_KEYS:
        monkeypatch.delenv(k, raising=False)
    bom = tmp_path / "bom.env"
    bom.write_bytes("\ufeffVT_API_KEY=key1\r\n".encode("utf-8"))
    intel.load_env(bom)
    assert os.environ["VT_API_KEY"] == "key1"
    monkeypatch.delenv("VT_API_KEY")
    u16 = tmp_path / "u16.env"
    u16.write_bytes("ABUSEIPDB_API_KEY=key3\r\n".encode("utf-16"))
    intel.load_env(u16)
    assert os.environ["ABUSEIPDB_API_KEY"] == "key3"


def test_vt_normalizer():
    assert [intel.vt_score(n) for n in (0, 1, 2, 4, 6, 20)] == [0, 30, 45, 60, 80, 100]


def test_bad_ip_average_of_both_sources(env, monkeypatch):
    monkeypatch.setattr(intel.requests, "get", lambda url, **kw: vt(6) if "virustotal" in url else abuse(90))
    s = intel.enrich({"ips": ["198.51.100.77"]})
    e = s.data["results"][0]
    by = {x["source"]: x["score"] for x in e["sources"]}
    assert by == {"Local feed": None, "VirusTotal": 80, "AbuseIPDB": 90}
    assert e["n"] == 2 and e["average"] == 85 and e["max"] == 90 and e["label"] == "malicious"
    assert s.data["overall"] == 85
    assert any(f.title == "IOC rated malicious by threat intel" and f.points == 30 for f in s.findings)


def test_clean_answers_count_as_zero(env, monkeypatch):
    monkeypatch.setattr(intel.requests, "get", lambda url, **kw: vt(0) if "virustotal" in url else abuse(0))
    e = intel.enrich({"ips": ["8.8.8.8"]}).data["results"][0]
    assert e["average"] == 0 and e["n"] == 2 and e["label"] == "clean"


def test_domain_and_hash_use_virustotal_only(env, monkeypatch):
    calls = []

    def get(url, **kw):
        calls.append(url)
        assert "abuseipdb" not in url  # AbuseIPDB only rates IPs
        return vt(3)
    monkeypatch.setattr(intel.requests, "get", get)
    s = intel.enrich({"domains": ["bad.example"], "hashes": ["a" * 64]})
    for e in s.data["results"]:
        assert e["n"] == 1 and e["average"] == 60
    assert len(calls) == 2


def test_failed_source_is_excluded_not_zeroed(env, monkeypatch):
    def get(url, **kw):
        if "virustotal" in url:
            return Resp({}, status=429)  # rate limited
        return abuse(80)
    monkeypatch.setattr(intel.requests, "get", get)
    e = intel.enrich({"ips": ["198.51.100.9"]}).data["results"][0]
    assert any("rate limited" in x["detail"] for x in e["sources"] if x.get("error"))
    assert e["n"] == 1 and e["average"] == 80


def test_local_feed_counts_when_listed(env, monkeypatch):
    (env / "feeds" / "x.txt").write_text("198.51.100.0/24\n")
    monkeypatch.setattr(intel.requests, "get", lambda url, **kw: vt(0) if "virustotal" in url else abuse(0))
    e = intel.enrich({"ips": ["198.51.100.5"]}).data["results"][0]
    assert e["n"] == 3 and e["average"] == round(100 / 3)


def test_cache_prevents_second_call(env, monkeypatch):
    calls = []
    monkeypatch.delenv("VT_API_KEY")

    def get(url, **kw):
        calls.append(url)
        return abuse(50)
    monkeypatch.setattr(intel.requests, "get", get)
    intel.enrich({"ips": ["198.51.100.10"]})
    second = intel.enrich({"ips": ["198.51.100.10"]})
    assert len(calls) == 1
    assert second.data["results"][0]["sources"][1].get("cached")


def test_offline_mode_makes_no_calls(env, monkeypatch):
    (env / "feeds" / "x.txt").write_text("198.51.100.0/24\n")
    monkeypatch.setattr(intel.requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    s = intel.enrich({"ips": ["198.51.100.5", "192.0.2.1"]}, use_online=False)
    a, b = s.data["results"]
    assert a["average"] == 100 and b["average"] is None
    assert s.data["overall"] == 100 and s.data["active_sources"] == []


def test_every_ioc_is_looked_up_and_virustotal_is_paced(env, monkeypatch):
    calls = []

    def get(url, **kw):
        calls.append((CLOCK["t"], url))
        return vt(0) if "virustotal" in url else abuse(0)
    monkeypatch.setattr(intel.requests, "get", get)
    s = intel.enrich({"ips": ["198.51.100.1"], "hashes": ["b" * 64],
                      "domains": [f"d{i}.example" for i in range(6)]})
    vt_calls = [(t, u) for t, u in calls if "virustotal" in u]
    assert len(vt_calls) == 8  # nothing skipped
    assert not any(x.get("error") for e in s.data["results"] for x in e["sources"])
    # never more than 4 VirusTotal calls inside any 60-second window
    times = sorted(t for t, _ in vt_calls)
    for i in range(len(times) - 4):
        assert times[i + 4] - times[i] >= 60
    assert s.data["usage"]["VirusTotal"]["used"] == 8


def test_rate_limited_lookup_is_retried_once(env, monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY")
    answers = [Resp({}, status=429), vt(5)]
    monkeypatch.setattr(intel.requests, "get", lambda url, **kw: answers.pop(0))
    e = intel.enrich({"ips": ["198.51.100.20"]}).data["results"][0]
    assert e["average"] == 80 and 20 in SLEPT


def test_daily_cap_stops_lookups(env, monkeypatch):
    monkeypatch.setenv("VT_DAILY_LIMIT", "2")
    monkeypatch.delenv("ABUSEIPDB_API_KEY")
    calls = []

    def get(url, **kw):
        calls.append(url)
        return vt(0)
    monkeypatch.setattr(intel.requests, "get", get)
    intel.enrich({"ips": ["198.51.100.1", "198.51.100.2", "198.51.100.3"]})
    assert len(calls) == 2
    s = intel.enrich({"ips": ["198.51.100.4"]})
    assert len(calls) == 2  # nothing more sent today
    assert any("daily limit reached" in x["detail"] for x in s.data["results"][0]["sources"])


def test_cache_hits_do_not_use_quota(env, monkeypatch):
    monkeypatch.setenv("VT_DAILY_LIMIT", "1")
    monkeypatch.delenv("ABUSEIPDB_API_KEY")
    monkeypatch.setattr(intel.requests, "get", lambda url, **kw: vt(0))
    intel.enrich({"ips": ["198.51.100.1"]})
    again = intel.enrich({"ips": ["198.51.100.1"]})  # cached, so still allowed at the limit
    src = again.data["results"][0]["sources"][1]
    assert src.get("cached") and not src.get("error")
