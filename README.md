# email-header-analyzer

Explain a saved email's headers in plain English — a first step when
checking whether a suspicious email is genuine.

It reads a saved `.eml` file (headers only — the message body is never
shown) and reports:

- **Key headers:** From, To, Subject, Date, Message-ID, Reply-To,
  Return-Path
- **Received chain:** every hop in delivery order, with the delay between
  hops
- **Authentication results:** SPF, DKIM and DMARC, each explained in plain
  English instead of raw result codes
- **Findings:** what looks consistent, and what deserves a closer look —
  a From domain that disagrees with the Return-Path, a Reply-To pointing
  somewhere else, failed authentication, unencrypted hops, or timestamps
  out of order

## Usage

No installation needed — Python 3.8+ standard library only. Everything
runs locally; nothing is uploaded anywhere.

```sh
python3 email_header_analyzer.py message.eml
```

Try the bundled examples first:

```sh
python3 email_header_analyzer.py --sample           # a clean, genuine email
python3 email_header_analyzer.py --sample-spoofed   # a suspicious one
```

Add `--json` for machine-readable output.

### Getting a .eml file

In most mail apps, open the message and choose "Save as" / "Download" /
"Export as .eml" (Gmail: the ⋮ menu → "Download message"). Then point
the tool at the saved file.

## Example run

```sh
$ python3 email_header_analyzer.py --sample-spoofed
Email header report: samples/sample-spoofed.eml
...
Authentication results
----------------------
  SPF: fail
  DKIM: none
  DMARC: fail

Findings
--------
[!]   SPF FAILED: the sending server is NOT authorised to send mail for this
      domain. A common sign of forgery.
[i]   DKIM none: the message carries no DKIM signature at all.
[!]   DMARC FAILED: the message does not align with the domain's policy.
      Treat it as suspicious.
[!]   From domain (example-bank.com) differs from Return-Path domain
      (dodgy-mail.net). The visible sender and the envelope sender disagree
      -- a classic spoofing sign.
[!]   Reply-To goes to dodgy-mail.net, not to the From domain
      (example-bank.com). Replies would go somewhere else -- check before
      answering.
[i]   Hop via relay.dodgy-mail.net used plain SMTP without TLS, so that leg
      was unencrypted.

Verdict: needs a closer look
```

The clean sample (`--sample`) reports all three checks passing, matching
From and Return-Path domains, and the verdict `looks consistent`.

## What this does not do

- It reads **headers only**. It never shows the message body and never
  follows links or opens attachments.
- A "looks consistent" verdict does not prove an email is safe — a
  well-forged message can pass SPF/DKIM/DMARC. Treat the report as one
  signal, not a final judgement.
- It parses the headers as saved. A determined forger can fake `Received`
  lines; out-of-order timestamps are flagged, but a fully consistent
  forgery is still possible.

## Authorised use only

This tool is for analysing emails **you received or are authorised to
investigate** — for example, checking a phishing report in your own inbox
or learning how email authentication works. Do not use it to collect or
profile other people's private mail, and do not feed it messages you have
no right to read.

## License

MIT — see [LICENSE](LICENSE).
