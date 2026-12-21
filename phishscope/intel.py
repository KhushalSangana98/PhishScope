"""Threat intelligence enrichment with per-IOC average scoring.

Every source's answer is converted to a score from 0 (clean) to 100 (malicious), and each
IOC gets the AVERAGE of the sources that gave an answer. The email's intel score is the
highest IOC average, because one bad indicator is enough to make an email dangerous.

Two kinds of source are treated differently:
  * Reputation sources (VirusTotal, AbuseIPDB) rate anything you ask about, so "clean" is a
    real answer and counts as 0 in the average.
  * Blocklists (the local feeds) only know about bad things. "Not listed" is NOT evidence of
    being clean, so it is left out of the average instead of counting as 0.

Both online sources are free and optional: each runs only if its key is set in .env.
Results are cached in SQLite for 24 hours so repeat lookups are instant and stay inside
free-tier rate limits.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

from .findings import Section

ROOT = Path(__file__).resolve().parent.parent
FEEDS_DIR = ROOT / "feeds"
CACHE_PATH = ROOT / "cache.sqlite"
TTL_SECONDS = 24 * 3600
TIMEOUT = 10

REPUTATION, BLOCKLIST = "reputation", "blocklist"


ENV_PATH = ROOT / ".env"


def _read_text_any(path: Path) -> str:
    """Read a text file whatever encoding Notepad saved it in (UTF-8, UTF-8 with BOM, UTF-16)."""
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig", errors="replace")


def env_file_status():
    """Where .env is expected, whether it exists, and which similar files exist (e.g. .env.txt)."""
    near = [p.name for p in ROOT.glob(".env*") if p.name != ".env" and p.name != ".env.example"]
    near += [p.name for p in ROOT.glob("env*") if p.is_file()]
    return {"path": str(ENV_PATH), "exists": ENV_PATH.exists(), "lookalikes": sorted(set(near))}


def load_env(path: Path = None) -> None:
    """Tiny .env reader so no extra dependency is needed."""
    path = path or ENV_PATH
    if not path.exists():
        return
    for line in _read_text_any(path).splitlines():
        line = line.strip()
        if line.lower().startswith("export "):
            line = line[7:].strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            v = v.strip()
            if v.startswith("#"):
                continue  # empty value followed by a comment
            v = v.split(" #")[0].split("\t#")[0].strip().strip('"').strip("'")
            if v:
                os.environ.setdefault(k.strip(), v)


def _key(*names):
    for n in names:
        if os.getenv(n):
            return os.environ[n]
    return ""


# ---------- quota protection ----------
# Every IOC is looked up; nothing is skipped per analysis. VirusTotal's free API allows 4 requests
# per minute, so its lookups are paced (queued and spread out) instead of failing as rate limited.
SLEEP = time.sleep  # replaced in tests


class RateLimiter:
    """Allows at most `per_minute` calls in any rolling 60 seconds; extra callers wait their turn.
    One instance is shared by every analysis in the app process, so visitors cannot burst past it."""

    def __init__(self, per_minute: int, clock=time.monotonic, sleep=None):
        self.per_minute, self.clock, self._sleep = per_minute, clock, sleep
        self.calls = deque()
        self.lock = threading.Lock()

    def wait(self) -> None:
        with self.lock:
            while True:
                now = self.clock()
                while self.calls and now - self.calls[0] >= 60:
                    self.calls.popleft()
                if len(self.calls) < self.per_minute:
                    self.calls.append(now)
                    return
                (self._sleep or SLEEP)(60 - (now - self.calls[0]) + 0.1)


RATE_LIMITERS = {"VirusTotal": RateLimiter(4)}

# Lookups per UTC day, kept below the free daily quotas (VirusTotal 500, AbuseIPDB 1,000).
# Override with VT_DAILY_LIMIT / ABUSEIPDB_DAILY_LIMIT in .env or Streamlit Secrets.
DEFAULT_DAILY_LIMIT = {"VirusTotal": 300, "AbuseIPDB": 800}
DAILY_LIMIT_ENV = {"VirusTotal": "VT_DAILY_LIMIT", "AbuseIPDB": "ABUSEIPDB_DAILY_LIMIT"}
# Order of lookups (and who goes first if the daily cap is reached): IPs, attachment hashes, domains.
LOOKUP_PRIORITY = {"ip": 0, "hash": 1, "domain": 2}


def daily_limit(source: str) -> int:
    try:
        return int(os.getenv(DAILY_LIMIT_ENV.get(source, ""), "") or DEFAULT_DAILY_LIMIT.get(source, 500))
    except ValueError:
        return DEFAULT_DAILY_LIMIT.get(source, 500)


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


class Cache:
    def __init__(self, path: Path = CACHE_PATH):
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS cache (k TEXT PRIMARY KEY, v TEXT, ts REAL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS usage (day TEXT, source TEXT, n INTEGER, PRIMARY KEY (day, source))")

    def used_today(self, source: str) -> int:
        row = self.db.execute("SELECT n FROM usage WHERE day=? AND source=?", (_today(), source)).fetchone()
        return row[0] if row else 0

    def add_usage(self, source: str, n: int) -> None:
        self.db.execute("INSERT INTO usage VALUES (?,?,?) ON CONFLICT(day, source) DO UPDATE SET n = n + excluded.n",
                        (_today(), source, n))
        self.db.commit()

    def get(self, key: str):
        row = self.db.execute("SELECT v, ts FROM cache WHERE k=?", (key,)).fetchone()
        if row and time.time() - row[1] < TTL_SECONDS:
            return json.loads(row[0])
        return None

    def set(self, key: str, value) -> None:
        self.db.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)", (key, json.dumps(value), time.time()))
        self.db.commit()

    def close(self):
        self.db.close()


# ---------- offline feeds ----------

class OfflineFeeds:
    """Reads every *.txt file in ./feeds. One indicator per line: IP, CIDR or domain."""

    def __init__(self, directory: Path = FEEDS_DIR):
        self.nets, self.domains, self.names = [], set(), []
        if not directory.exists():
            return
        for f in sorted(directory.glob("*.txt")):
            self.names.append(f.name)
            for line in f.read_text(errors="ignore").splitlines():
                item = line.split(";")[0].split("#")[0].strip().lower()
                if not item:
                    continue
                try:
                    self.nets.append((ipaddress.ip_network(item, strict=False), f.name))
                except ValueError:
                    self.domains.add((item.lstrip("*."), f.name))

    def check_ip(self, ip: str):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, name in self.nets:
            if addr in net:
                return name
        return None

    def check_domain(self, domain: str):
        domain = domain.lower()
        for d, name in self.domains:
            if domain == d or domain.endswith("." + d):
                return name
        return None


# ---------- score normalization (each source -> 0..100) ----------

def vt_score(bad: int) -> int:
    """VirusTotal engines flagging malicious or suspicious."""
    if bad <= 0:
        return 0
    if bad <= 1:
        return 30
    if bad <= 2:
        return 45
    if bad <= 4:
        return 60
    if bad <= 9:
        return 80
    return 100


def _result(score, detail, kind):
    return {"score": score, "detail": detail, "kind": kind}


# ---------- source adapters: each returns a _result dict ----------

def _virustotal(ioc_type, value, key):
    path = {"ip": f"ip_addresses/{value}", "domain": f"domains/{value}", "hash": f"files/{value}"}[ioc_type]
    r = requests.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key}, timeout=TIMEOUT)
    if r.status_code == 404:
        return _result(0, "not seen by VirusTotal", REPUTATION)
    r.raise_for_status()
    stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values()) or 0
    return _result(vt_score(bad), f"{bad} of {total} engines flag it", REPUTATION)


def _abuseipdb(ioc_type, value, key):
    r = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": value, "maxAgeInDays": 90},
                     headers={"Key": key, "Accept": "application/json"}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()["data"]
    score = int(d.get("abuseConfidenceScore", 0))
    return _result(score, f"confidence {score}%, {d.get('totalReports', 0)} reports, {d.get('countryCode') or '?'}", REPUTATION)


# name, env variables, supported IOC types, adapter
SOURCES = [
    ("VirusTotal", ("VT_API_KEY",), {"ip", "domain", "hash"}, _virustotal),
    ("AbuseIPDB", ("ABUSEIPDB_API_KEY",), {"ip"}, _abuseipdb),
]


def source_status():
    """[(name, configured?)] for the UI."""
    load_env()
    return [("Local feeds", True)] + [(name, bool(_key(*envs))) for name, envs, _, _ in SOURCES]


def _friendly_error(exc) -> str:
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        code = exc.response.status_code
        if code == 429:
            return "rate limited (free tier), try again later"
        if code in (401, 403):
            return "key rejected, check .env"
        return f"HTTP {code}"
    if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
        return "network unavailable"
    return type(exc).__name__


def _average(sources):
    scores = [s["score"] for s in sources if not s.get("error") and s.get("score") is not None]
    if not scores:
        return None, None, 0
    return round(sum(scores) / len(scores)), max(scores), len(scores)


def intel_label(avg):
    if avg is None:
        return "no data"
    if avg >= 70:
        return "malicious"
    if avg >= 40:
        return "suspicious"
    if avg >= 15:
        return "low risk"
    return "clean"


def enrich(indicators: dict, use_online: bool = True) -> Section:
    """indicators = {"ips": [...], "domains": [...], "hashes": [...]}"""
    load_env()
    s = Section()
    feeds = OfflineFeeds()
    s.data["feeds"] = feeds.names
    active = [src for src in SOURCES if use_online and _key(*src[1])]
    s.data["online_enabled"] = bool(active)
    s.data["active_sources"] = [src[0] for src in active]

    iocs = [("ip", v) for v in indicators.get("ips", [])] + \
           [("domain", v) for v in indicators.get("domains", [])] + \
           [("hash", v) for v in indicators.get("hashes", [])]

    # One entry per IOC, starting with the local feed
    entries = []
    for ioc_type, value in iocs:
        srcs = []
        hit = feeds.check_ip(value) if ioc_type == "ip" else feeds.check_domain(value) if ioc_type == "domain" else None
        srcs.append({"source": "Local feed", "kind": BLOCKLIST, "score": 100 if hit else None,
                     "detail": f"listed in {hit}" if hit else "not listed"})
        entries.append({"kind": ioc_type, "value": value, "sources": srcs})

    # Online lookups: cache first, then the misses in parallel
    cache = Cache()
    try:
        jobs = []
        budget = {name: max(0, daily_limit(name) - cache.used_today(name)) for name, _, _, _ in active}
        for entry in sorted(entries, key=lambda e: LOOKUP_PRIORITY.get(e["kind"], 9)):
            for name, envs, types, fn in active:
                if entry["kind"] not in types:
                    continue
                ck = f"{name}:{entry['kind']}:{entry['value']}"
                cached = cache.get(ck)
                if cached is not None:  # cache hits are free and never count against the limits
                    cached.update(source=name, cached=True)
                    entry["sources"].append(cached)
                elif budget[name] > 0:
                    budget[name] -= 1
                    jobs.append((entry, name, fn, _key(*envs), ck))
                else:
                    entry["sources"].append({"source": name, "score": None, "error": True, "kind": "",
                                             "detail": "daily limit reached, protects the free quota"})
        for name, _, _, _ in active:
            n = sum(1 for j in jobs if j[1] == name)
            if n:
                cache.add_usage(name, n)
        s.data["usage"] = {name: {"used": cache.used_today(name), "limit": daily_limit(name)} for name, _, _, _ in active}

        def run(job):
            entry, name, fn, key, ck = job
            for attempt in (1, 2):
                if name in RATE_LIMITERS:
                    RATE_LIMITERS[name].wait()  # pace lookups to the free tier's per-minute limit
                try:
                    return job, fn(entry["kind"], entry["value"], key), None
                except requests.HTTPError as exc:
                    resp = exc.response
                    if attempt == 1 and resp is not None and resp.status_code == 429:
                        # Still rate limited (e.g. the same key is busy on another machine): wait once, retry
                        retry_after = (getattr(resp, "headers", None) or {}).get("Retry-After")
                        try:
                            SLEEP(min(float(retry_after or 20), 60))
                        except ValueError:
                            SLEEP(20)
                        continue
                    return job, None, exc
                except Exception as exc:  # never let one source break the analysis
                    return job, None, exc

        if jobs:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for (entry, name, fn, key, ck), res, exc in pool.map(run, jobs):
                    if exc is not None:
                        entry["sources"].append({"source": name, "score": None, "error": True, "kind": "",
                                                 "detail": f"lookup failed: {_friendly_error(exc)}"})
                    else:
                        cache.set(ck, res)
                        entry["sources"].append(dict(res, source=name))
    finally:
        cache.close()

    # Averages and findings
    for e in entries:
        e["average"], e["max"], e["n"] = _average(e["sources"])
        e["label"] = intel_label(e["average"])
        avg, n = e["average"], e["n"]
        if avg is None:
            continue
        flagged = [x["source"] for x in e["sources"] if (x.get("score") or 0) >= 40]
        ev = f"{e['value']}  avg {avg}/100 across {n} source{'s' if n != 1 else ''}"
        why = "Flagged by: " + ", ".join(flagged) if flagged else "Low scores from intel sources."
        if avg >= 70:
            s.add("intel", "IOC rated malicious by threat intel", why, 30, "T1583", ev)
        elif avg >= 40:
            s.add("intel", "IOC rated suspicious by threat intel", why, 18, "T1583", ev)
        elif avg >= 15:
            s.add("intel", "IOC has low-confidence intel hits", why, 8, "T1583", ev)

    s.data["results"] = entries
    rated = [e["average"] for e in entries if e["average"] is not None]
    s.data["overall"] = max(rated) if rated else None
    s.data["rated_iocs"] = len(rated)
    return s
