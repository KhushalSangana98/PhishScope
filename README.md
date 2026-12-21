# PhishScope

Developed by **Khushal Sangana**.

An open-source phishing email analyzer. Upload an `.eml` or `.msg` file and get a verdict, a
risk score, the evidence behind it, extracted IOCs, a MITRE ATT&CK mapping, and a report.
Everything is free: Python, Streamlit, SQLite, and optional free-tier threat intel.

> Attachments are only hashed and inspected statically. They are never opened or executed.

## Screenshots

**Phishing email: malicious verdict with risk score, authentication results and threat intel**

![Malicious verdict](docs/screenshots/verdict.png)

**Findings with evidence, MITRE ATT&CK mapping and response playbook**

![Findings](docs/screenshots/findings.png)

**Header analysis: sender mismatches and delivery path**

![Header analysis](docs/screenshots/headers.png)

**Legitimate email: benign verdict with passing SPF, DKIM and DMARC**

![Benign verdict](docs/screenshots/benign.png)

The screenshots use the built-in sample emails, which are fake.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

streamlit run app.py               # web UI
python cli.py samples/phishing_sample.eml --no-online --out report.html   # command line
pytest -q                          # run the tests
```

Two fake emails are included in `samples/` (regenerate with `python make_samples.py`).
All names, domains and IPs in them are invented or reserved for documentation.

## What it checks

| Area | Examples |
|---|---|
| Headers | SPF / DKIM / DMARC results, Reply-To and Return-Path mismatches, display-name impersonation, delivery hops, originating IP, scripted mailers |
| Links | text vs destination mismatch, raw-IP URLs, shorteners, punycode, `@` tricks, lookalike brand domains, high-abuse TLDs |
| Body | urgency and threat language, credential requests, payment/gift-card asks, embedded forms, scripts, iframes, hidden text, tracking pixels |
| Attachments | dangerous and macro-enabled types, HTML attachments, double extensions, content-vs-extension mismatch, VBA in Office files, executables inside archives, SHA256 / MD5 |
| Threat intel | local feeds (offline) plus optional VirusTotal and AbuseIPDB, averaged per IOC |

## How the verdict works

Each finding adds or subtracts points (shown next to it in the report). The total is capped at 100:

- 0 to 24: benign
- 25 to 54: suspicious
- 55 and up: malicious

Passing SPF, DKIM and DMARC subtract a few points, so a normal authenticated email stays low.
A repeated finding (for example the same lookalike domain in five links) counts at most twice,
so one noisy email cannot inflate the score. Every point is traceable to a line in the report,
which makes the result explainable, and the weights are plain numbers you can tune in the module files.

## Threat intel

**Offline (default):** put any `.txt` list of IPs, CIDRs or domains in `feeds/`. One per line, `#`
for comments. `feeds/sample_blocklist.txt` holds fake demo entries. Free real lists you can
download into that folder: Spamhaus DROP, FireHOL, the Tor exit node list, abuse.ch feeds.

**Online (optional):** copy `.env.example` to `.env` and add any free keys you have. Sources
without a key are skipped. Lookups run in parallel and are cached in `cache.sqlite` for 24 hours,
so repeat lookups are instant and free-tier limits are respected. If a lookup fails (network,
rate limit, bad key) the tool carries on and marks that source as failed.

| Source | Type | IOCs | Score (0-100) |
|---|---|---|---|
| Local feeds | blocklist | IP, domain | listed = 100 |
| VirusTotal | reputation | IP, domain, hash | engines flagging: 0→0, 1→30, 2→45, 3-4→60, 5-9→80, 10+→100 |
| AbuseIPDB | reputation | IP | abuse confidence score as-is |

**Quota protection.** Every IOC is looked up. VirusTotal's free API allows 4 lookups per minute,
so its lookups are paced (queued and spread out) instead of failing, which means emails with many
links can take a minute or two. A rate-limited lookup is retried once. A daily cap (default 300
VirusTotal / 800 AbuseIPDB per UTC day, below the free quotas of 500 and 1,000; set
`VT_DAILY_LIMIT` / `ABUSEIPDB_DAILY_LIMIT` to change) stops lookups before the quotas run out.
Cached results never count against the cap.

**Online deployment.** On Streamlit Community Cloud, put the keys in the app's Secrets instead of a
`.env` file. Secrets stay on the server and are never shown in the app or the repository.

**Averaging rules.** Each IOC gets the average of the sources that gave an answer.
A clean answer from a reputation source counts as 0. A blocklist that does not list the IOC is
left out, because "not listed" is not proof of clean. Failed lookups are left out too. The
email's threat intel score is the highest IOC average, since one bad indicator is enough.
The IOC average then adds to the verdict: 70+ adds 30 points, 40-69 adds 18, 15-39 adds 8.
The maximum single-source score is shown next to every average, because averaging can hide one
strong signal (for example an IP in your local feed that VirusTotal and AbuseIPDB rate as clean).

Privacy: online lookups send indicators (IPs, domains, hashes) to third parties. Do not enable
them for real company email unless your policy allows it. Use the offline mode or sample data
for demos.

## Project layout

```
app.py              Streamlit UI
cli.py              command line
phishscope/
  parser.py         .eml / .msg parsing, attachment hashing
  headers.py        authentication, routing, sender checks
  links.py          URL extraction and link analysis
  body.py           body content analysis
  attachments.py    static attachment analysis
  intel.py          local feeds, optional APIs, SQLite cache
  analyzer.py       runs everything, scores, IOCs, ATT&CK
  report.py         HTML / PDF report and ticket note
feeds/              local threat feeds
samples/            fake test emails
tests/              pytest suite
```

## PDF export

The HTML report always works (open it and use Print to PDF). Built-in PDF export uses WeasyPrint,
which needs system libraries on some machines. If it is unavailable the app tells you and keeps
working. See the WeasyPrint installation notes for Windows and macOS.

## Limitations (good to say out loud in an interview)

- Authentication results are read from the `Authentication-Results` header written by the
  receiving server. PhishScope does not re-verify SPF/DKIM itself, and if that header is
  missing it reports "none" and adds only a small penalty.
- Rule-based scoring has no knowledge of your environment, so legitimate bulk mail can score
  higher than a personal email, and a well-crafted attack with clean authentication can score
  lower. Treat the verdict as advisory and make the final call yourself.
- Lookalike-domain detection uses a short brand list and a one-character edit distance, so it
  will miss brands that are not on the list.
- No sandbox detonation. Attachments are not executed.

## Ideas for next steps

WHOIS / RDAP domain age, YARA rules for attachments, a batch mode for many reported emails, and
feeding the extracted IOCs into the IOC triage tool.
