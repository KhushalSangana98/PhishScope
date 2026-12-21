"""Command line use:  python cli.py samples/phishing_sample.eml --no-online --out report.html"""
import argparse
import json
import sys
from pathlib import Path

from phishscope.analyzer import analyze
from phishscope.report import render_html, render_pdf, ticket_note


def main():
    p = argparse.ArgumentParser(description="PhishScope phishing email analyzer")
    p.add_argument("file", help=".eml or .msg file")
    p.add_argument("--no-online", action="store_true", help="offline feeds only, no API calls")
    p.add_argument("--out", help="write HTML report to this path")
    p.add_argument("--pdf", help="write PDF report to this path (needs WeasyPrint)")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    a = p.parse_args()

    path = Path(a.file)
    r = analyze(path.read_bytes(), path.name, use_online=not a.no_online)

    if a.json:
        print(json.dumps({
            "verdict": r.verdict, "score": r.score, "confidence": r.confidence,
            "findings": [f.__dict__ for f in r.findings], "iocs": r.iocs, "attack": r.attack,
        }, indent=2))
    else:
        print(ticket_note(r))
    if a.out:
        Path(a.out).write_text(render_html(r), encoding="utf-8")
        print(f"\nHTML report written to {a.out}")
    if a.pdf:
        pdf = render_pdf(r)
        if pdf:
            Path(a.pdf).write_bytes(pdf)
            print(f"PDF report written to {a.pdf}")
        else:
            print("PDF export unavailable (install WeasyPrint), use the HTML report and print to PDF.", file=sys.stderr)


if __name__ == "__main__":
    main()
