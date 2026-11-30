#!/usr/bin/env python3
"""email-header-analyzer: explain a saved email's headers in plain English.

Reads a saved .eml file (headers only -- the message body is never shown)
and reports:

* the key headers: From, To, Subject, Date, Message-ID, Reply-To,
  Return-Path
* the Received chain, hop by hop, with the delay between hops
* the SPF / DKIM / DMARC authentication results, explained in plain English
* a short list of findings: things that look consistent, and things that
  deserve a closer look (a classic first step when checking a suspicious
  email)

Usage:
    python3 email_header_analyzer.py message.eml
    python3 email_header_analyzer.py --sample          # bundled example
    python3 email_header_analyzer.py --sample-spoofed  # a suspicious example
    python3 email_header_analyzer.py message.eml --json

Python 3.8+ standard library only. Nothing is uploaded anywhere: the file
is parsed locally, on your own machine.
"""

import argparse
import json
import re
import sys
from datetime import timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

VERSION = "1.0.0"

AUTH_EXPLAIN = {
    "spf": {
        "pass": "SPF passed: the sending server is authorised to send mail "
                "for this domain.",
        "fail": "SPF FAILED: the sending server is NOT authorised to send "
                "mail for this domain. A common sign of forgery.",
        "softfail": "SPF softfailed: the sending server is probably not "
                    "authorised, but the domain owner asked receivers to "
                    "treat it leniently.",
        "neutral": "SPF neutral: the domain owner gives no opinion on this "
                   "sender.",
        "none": "SPF none: the sending domain publishes no SPF record, so "
                "there is nothing to check against.",
        "temperror": "SPF temperror: the check could not be completed "
                     "(temporary DNS problem). Try again later.",
        "permerror": "SPF permerror: the domain's SPF record is broken.",
    },
    "dkim": {
        "pass": "DKIM passed: the message signature verifies, so the headers "
                "and body were not altered in transit.",
        "fail": "DKIM FAILED: the signature does not verify. The message may "
                "have been altered, or the signature is forged.",
        "none": "DKIM none: the message carries no DKIM signature at all.",
        "policy": "DKIM policy: the domain's policy was applied.",
        "temperror": "DKIM temperror: the check could not be completed "
                     "(temporary DNS problem).",
        "permerror": "DKIM permerror: the DKIM setup is broken.",
    },
    "dmarc": {
        "pass": "DMARC passed: the message aligns with the domain's policy "
                "(SPF and/or DKIM check out for the visible From domain).",
        "fail": "DMARC FAILED: the message does not align with the domain's "
                "policy. Treat it as suspicious.",
        "none": "DMARC none: the sending domain publishes no DMARC record.",
        "bestguesspass": "DMARC best-guess pass: no DMARC record exists, but "
                         "the message would have passed.",
    },
}

KEY_HEADERS = (
    "From", "To", "Subject", "Date", "Message-ID", "Reply-To", "Return-Path",
)

RECEIVED_RE = re.compile(
    r"from\s+(?P<from>.+?)\s+by\s+(?P<by>.+?)"
    r"(?:\s+with\s+(?P<with>.+?))?"
    r"(?:\s+id\s+(?P<id>\S+?))?"
    r"(?:\s+for\s+<(?P<for>[^>]+)>)?"
    r"\s*;\s*(?P<date>.+)$",
    re.IGNORECASE | re.DOTALL,
)
AUTH_RE = re.compile(r"(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


def _clean(value):
    """Collapse whitespace in a header value to a single line."""
    return re.sub(r"\s+", " ", value or "").strip()


def _domain_of(address):
    """Return the domain part of an email address, lower-cased."""
    _, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def _parse_date(value):
    """Parse a header date string; return an aware datetime or None."""
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def parse_received(header_value):
    """Parse one Received header into a dict (missing parts become '')."""
    value = _clean(header_value)
    match = RECEIVED_RE.match(value)
    hop = {"from": "", "by": "", "with": "", "id": "", "for": "",
           "date": "", "raw": value}
    if match:
        for key in ("from", "by", "with", "id", "for", "date"):
            hop[key] = _clean(match.group(key) or "")
    else:
        # Unparseable header: keep the raw text, split off the trailing date.
        if ";" in value:
            hop["raw"], hop["date"] = value.rsplit(";", 1)
            hop["raw"] = hop["raw"].strip()
            hop["date"] = hop["date"].strip()
    hop["parsed_date"] = _parse_date(hop["date"])
    return hop


def parse_auth_results(header_values):
    """Parse Authentication-Results header(s) into {method: result}."""
    results = {}
    for value in header_values:
        for method, result in AUTH_RE.findall(value or ""):
            results[method.lower()] = result.lower()
    return results


def analyze(path, data):
    """Analyse the raw bytes of one .eml file. Returns a report dict."""
    message = BytesParser(policy=policy.default).parsebytes(data)

    headers = {}
    for name in KEY_HEADERS:
        value = message.get(name)
        if value is not None:
            headers[name] = _clean(str(value))

    # Received chain: headers arrive newest-first; flip to delivery order.
    hops = [parse_received(str(v)) for v in message.get_all("Received", [])]
    hops.reverse()

    delays = []
    for prev, cur in zip(hops, hops[1:]):
        if prev["parsed_date"] and cur["parsed_date"]:
            delays.append((cur["parsed_date"] - prev["parsed_date"])
                          .total_seconds())
        else:
            delays.append(None)

    auth = parse_auth_results(
        [str(v) for v in message.get_all("Authentication-Results", [])])

    findings = []
    from_domain = _domain_of(headers.get("From", ""))
    return_domain = _domain_of(headers.get("Return-Path", ""))
    reply_domain = _domain_of(headers.get("Reply-To", ""))

    if not auth:
        findings.append(("info", "No Authentication-Results header found: "
                         "this mailbox did not record SPF/DKIM/DMARC "
                         "checks, so nothing here proves the sender."))
    for method in ("spf", "dkim", "dmarc"):
        if method in auth:
            result = auth[method]
            level = ("ok" if result in ("pass", "bestguesspass")
                     else "warn" if result in ("fail", "permerror")
                     else "info")
            explanation = AUTH_EXPLAIN.get(method, {}).get(
                result, f"{method.upper()} result: {result}.")
            findings.append((level, explanation))

    if from_domain and return_domain and from_domain != return_domain:
        findings.append(("warn",
                         f"From domain ({from_domain}) differs from "
                         f"Return-Path domain ({return_domain}). The "
                         "visible sender and the envelope sender disagree "
                         "-- a classic spoofing sign."))
    elif from_domain and return_domain:
        findings.append(("ok",
                         f"From and Return-Path agree on {from_domain}."))

    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append(("warn",
                         f"Reply-To goes to {reply_domain}, not to the "
                         f"From domain ({from_domain}). Replies would go "
                         "somewhere else -- check before answering."))

    for hop in hops:
        with_clause = hop["with"].upper()
        if with_clause and "SMTP" in with_clause and "TLS" not in with_clause \
                and "ESMTPS" not in with_clause and "ESMTPSA" not in with_clause:
            findings.append(("info",
                             f"Hop via {hop['by'] or '?'} used plain SMTP "
                             "without TLS, so that leg was unencrypted."))
            break

    for i, delay in enumerate(delays):
        if delay is not None and delay < 0:
            findings.append(("warn",
                             f"Hop {i + 2} is dated BEFORE hop {i + 1} "
                             f"({abs(delay):.0f}s earlier). Timestamps out "
                             "of order can mean a forged Received header."))
        elif delay is not None and delay > 24 * 3600:
            findings.append(("info",
                             f"Hop {i + 2} took {delay / 3600:.1f}h after "
                             "the previous hop -- an unusually long delay."))

    if not hops:
        findings.append(("info", "No Received headers found: the message "
                         "has no delivery trail to follow."))
    if not headers.get("Message-ID"):
        findings.append(("info", "No Message-ID header: unusual for a "
                         "normally delivered message."))

    verdict = "looks consistent"
    if any(level == "warn" for level, _ in findings):
        verdict = "needs a closer look"

    return {
        "file": path,
        "headers": headers,
        "received": [
            {k: hop[k] for k in ("from", "by", "with", "id", "for", "date")}
            for hop in hops
        ],
        "hop_delays_seconds": delays,
        "authentication": auth,
        "findings": [{"level": level, "text": text}
                     for level, text in findings],
        "verdict": verdict,
    }


def render_text(report):
    """Render a report dict as plain-text output."""
    lines = [f"Email header report: {report['file']}",
             "=" * (21 + len(report["file"])), ""]
    lines.append("Key headers")
    lines.append("-----------")
    for name in KEY_HEADERS:
        lines.append(f"{name}: {report['headers'].get(name, '(missing)')}")
    lines.append("")

    hops = report["received"]
    lines.append(f"Received chain ({len(hops)} hop(s), in delivery order)")
    lines.append("-" * 40)
    if not hops:
        lines.append("  (none)")
    for i, hop in enumerate(hops, 1):
        lines.append(f"Hop {i}:")
        lines.append(f"  from: {hop['from'] or '?'}")
        lines.append(f"  by:   {hop['by'] or '?'}")
        if hop["with"]:
            lines.append(f"  with: {hop['with']}")
        if hop["for"]:
            lines.append(f"  for:  <{hop['for']}>")
        lines.append(f"  date: {hop['date'] or '?'}")
        delay = report["hop_delays_seconds"][i - 2] if i > 1 else None
        if delay is not None:
            lines.append(f"  delay since previous hop: {delay:.0f}s")
    lines.append("")

    lines.append("Authentication results")
    lines.append("----------------------")
    if not report["authentication"]:
        lines.append("  (none recorded)")
    for method, result in report["authentication"].items():
        lines.append(f"  {method.upper()}: {result}")
    lines.append("")

    lines.append("Findings")
    lines.append("--------")
    for finding in report["findings"]:
        mark = {"ok": "[ok]  ", "warn": "[!]   ", "info": "[i]   "}[finding["level"]]
        lines.append(f"{mark}{finding['text']}")
    lines.append("")
    lines.append(f"Verdict: {report['verdict']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Explain a saved email's headers in plain English: "
                    "Received chain, SPF/DKIM/DMARC results, and findings.")
    parser.add_argument("file", nargs="?",
                        help=".eml file to analyse (headers only)")
    parser.add_argument("--sample", action="store_true",
                        help="analyse the bundled clean example email")
    parser.add_argument("--sample-spoofed", action="store_true",
                        help="analyse the bundled suspicious example email")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)

    samples = {"--sample": "samples/sample.eml",
               "--sample-spoofed": "samples/sample-spoofed.eml"}
    if args.sample and args.sample_spoofed:
        parser.error("choose only one of --sample and --sample-spoofed")
    if args.sample or args.sample_spoofed:
        import os
        base = os.path.dirname(os.path.abspath(__file__))
        rel = samples["--sample" if args.sample else "--sample-spoofed"]
        path = os.path.join(base, rel)
    elif args.file:
        path = args.file
    else:
        parser.error("give an .eml file, or use --sample / --sample-spoofed")

    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return 1
    if not data.strip():
        print(f"error: {path} is empty", file=sys.stderr)
        return 1

    report = analyze(path, data)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
