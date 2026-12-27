# PhishScope

![PhishScope: is this email a phish? Verdict, risk score and the evidence behind it](docs/screenshots/phishscope.jpg)

**Upload a suspicious email and get a verdict, a risk score and the evidence behind it.**

PhishScope is a free phishing email analyzer for SOC analysts. It reads `.eml` and `.msg` files, explains every point in the score, extracts the IOCs, maps the findings to MITRE ATT&CK and writes the report.

> **Safe by design:** attachments are only hashed and inspected statically. They are never opened or executed.

[See it work](#see-it-work) · [Run it](#run-it) · [What it checks](#what-it-checks) · [How the score works](#how-the-score-works) · [Limits](#limits)

## What you get

- **A verdict you can explain:** benign, suspicious or malicious, with a score out of 100
- **The evidence:** every finding shows the points it added and why
- **IOCs:** IPs, domains and file hashes, ready to block or search for
- **MITRE ATT&CK mapping** and a response playbook
- **A report:** HTML always, PDF where your system supports it
- **Offline by default:** no API keys needed

## See it work

| Malicious email | Findings with evidence |
|---|---|
| ![Malicious verdict with a risk score of 100](docs/screenshots/verdict.png) | ![Findings, ATT&CK mapping and response playbook](docs/screenshots/findings.png) |

| Header analysis | Legitimate email |
|---|---|
| ![Sender mismatches and delivery path](docs/screenshots/headers.png) | ![Benign verdict with passing SPF, DKIM and DMARC](docs/screenshots/benign.png) |

The screenshots use the two built-in sample emails, which are fake.

## Run it

```bash
git clone https://github.com/KhushalSangana98/PhishScope.git
cd PhishScope
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

These commands are for Windows. On Mac or Linux, use `source .venv/bin/activate` for the fourth line.

Tick **Use a built-in sample** and select **Run analysis** to try it without an email of your own.

Prefer the command line?

```bash
python cli.py samples/phishing_sample.eml --no-online --out report.html
```

## What it checks

| Area | Examples |
|---|---|
| **Headers** | SPF, DKIM and DMARC results, Reply-To and Return-Path mismatches, display-name impersonation, delivery hops, originating IP, scripted mailers |
| **Links** | Text that doesn't match the destination, raw-IP URLs, shorteners, punycode, `@` tricks, lookalike brand domains, high-abuse TLDs |
| **Body** | Urgency and threats, credential requests, payment and gift-card asks, embedded forms, scripts, iframes, hidden text, tracking pixels |
| **Attachments** | Dangerous and macro-enabled types, HTML attachments, double extensions, content that doesn't match the extension, VBA in Office files, executables inside archives, SHA256 and MD5 |
| **Threat intel** | Local feeds offline, plus optional VirusTotal and AbuseIPDB |

## How the score works

Each finding adds or subtracts points, and the total is capped at 100.

| Score | Verdict |
|---|---|
| 0 to 24 | Benign |
| 25 to 54 | Suspicious |
| 55 and up | Malicious |

- Passing SPF, DKIM and DMARC takes a few points off, so a normal authenticated email stays low.
- A repeated finding counts at most twice, so one noisy email can't inflate the score.
- The weights are plain numbers in the module files, so you can tune them.

## Threat intel

**Offline (default).** Put any `.txt` list of IPs, CIDRs or domains in `feeds/`, one per line, with `#` for comments. `feeds/sample_blocklist.txt` holds fake demo entries. Free real lists include Spamhaus DROP, FireHOL, the Tor exit node list and the abuse.ch feeds.

**Online (optional).** Copy `.env.example` to `.env` and add a VirusTotal key, an AbuseIPDB key, or both. A source without a key is skipped, and a failed lookup never stops the analysis.

> **Privacy:** online lookups send IPs, domains and hashes to third parties. Don't enable them for real company email unless your policy allows it.

<details>
<summary><b>How sources are scored and averaged</b></summary>

<br>

| Source | Type | IOCs | Score (0 to 100) |
|---|---|---|---|
| Local feeds | Blocklist | IP, domain | Listed = 100 |
| VirusTotal | Reputation | IP, domain, hash | Engines flagging: 0→0, 1→30, 2→45, 3-4→60, 5-9→80, 10+→100 |
| AbuseIPDB | Reputation | IP | Abuse confidence score as it is |

- Each IOC gets the average of the sources that answered.
- A clean answer from a reputation source counts as 0. A blocklist that doesn't list the IOC is left out, because "not listed" is not proof of clean. Failed lookups are left out too.
- The email's threat intel score is its highest IOC average, since one bad indicator is enough.
- That average adds to the verdict: 70+ adds 30 points, 40 to 69 adds 18, and 15 to 39 adds 8.
- The highest single-source score is shown next to every average, because averaging can hide one strong signal.

</details>

<details>
<summary><b>Rate limits, caching and online hosting</b></summary>

<br>

- Results are cached in `cache.sqlite` for 24 hours, and cached results never count against the daily cap.
- VirusTotal's free API allows 4 lookups a minute, so lookups are paced. An email with many links can take a minute or two.
- A daily cap stops lookups before the free quota runs out: 300 for VirusTotal and 800 for AbuseIPDB. Change it with `VT_DAILY_LIMIT` and `ABUSEIPDB_DAILY_LIMIT`.
- On Streamlit Community Cloud, put the keys in the app's **Secrets** instead of a `.env` file.

</details>

<details>
<summary><b>PDF export</b></summary>

<br>

The HTML report always works: open it and use Print to PDF. Built-in PDF export uses WeasyPrint, which needs system libraries on some machines. If it isn't available, the app tells you and keeps working.

</details>

## Limits

- **Authentication results are read, not re-checked.** They come from the `Authentication-Results` header written by the receiving server. If it's missing, PhishScope reports "none" and adds only a small penalty.
- **The rules don't know your environment.** Bulk mail can score higher than it should, and a careful attack with clean authentication can score lower.
- **Lookalike detection uses a short brand list**, so it misses brands that aren't on it.
- **There is no sandbox.** Attachments are never run.

Treat the verdict as advice and make the final call yourself.

## How it's built

Python and Streamlit, with SQLite for the cache.

<details>
<summary><b>Project files</b></summary>

<br>

| File | Job |
|---|---|
| `app.py` | Web interface |
| `cli.py` | Command line |
| `phishscope/parser.py` | Reads `.eml` and `.msg`, hashes attachments |
| `phishscope/headers.py` | Authentication, routing and sender checks |
| `phishscope/links.py` | Finds and analyzes links |
| `phishscope/body.py` | Body content |
| `phishscope/attachments.py` | Static attachment checks |
| `phishscope/intel.py` | Local feeds, optional lookups, cache |
| `phishscope/analyzer.py` | Runs everything, scores it, collects IOCs and ATT&CK |
| `phishscope/report.py` | HTML and PDF report, ticket note |
| `feeds/` | Local threat feeds |
| `samples/` | Fake test emails, regenerated with `python make_samples.py` |

</details>

Run the tests with `python -m pytest`.

## Next ideas

Domain age from WHOIS or RDAP, YARA rules for attachments, and a batch mode for many reported emails.

---

Built by **Khushal Sangana**, SOC analyst. [Portfolio](https://khushalsangana98.github.io) · [LinkedIn](https://www.linkedin.com/in/khushalsangana/) · [EventScope](https://github.com/KhushalSangana98/EventScope) · [SixtySec](https://github.com/KhushalSangana98/SixtySec)
