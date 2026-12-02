![Castalia banner: a wireframe figure holds a shield marked A beside a small shop, next to the word Castalia](docs/assets/castalia-banner.png)

# Castalia

A clear spring of advice a non-technical owner can act on.

[![CI](https://github.com/mathena-labs/castalia/actions/workflows/ci.yml/badge.svg)](https://github.com/mathena-labs/castalia/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![PyPI](https://img.shields.io/badge/PyPI-not%20published%20yet-lightgrey)](#install)

Castalia writes a free, plain-English security posture report for a small-business domain and website.

It is part of the Phylakes, Mathena Labs' family of open-source security tools. You name a domain you own, or one you are allowed to check. Castalia reads the public mail settings, the site's certificate, the homepage's basic protections, and the date the domain name expires. It then writes a letter grade and a short list of fixes you can forward to the person who runs the site.

**Defensive use only.** Castalia will not run until you pass `--i-own-this` or `--authorized`.

## Why it matters

A small business usually gets one of two things: a scanner report written for a security team, or nothing at all. The scanner report is full of ports, cipher names, and findings that all sound equally urgent. The nothing is how a domain expires on a Friday, or how a stranger sends mail that looks like the invoice address.

The useful version is shorter. Can people trust the padlock? Can someone else send mail as you? Is the name you bought about to lapse? What should you ask your host to change, and in what order?

Castalia answers those questions from records that are already public, and it stops there. Internet-wide scanners and attack-surface tools look at every port and every neighbor. Castalia looks at the one domain you typed.

## What it checks

Each row is a check. `castalia explain CASTALIA-DMARC-001` prints the same plain-language fix the report uses. The rules of the road, including the grade math, are in [docs/checks.md](docs/checks.md).

### Email

| ID | Severity | What it catches |
| --- | --- | --- |
| CASTALIA-SPF-001 | high | No SPF record |
| CASTALIA-SPF-002 | critical | SPF ends in `+all`, so anyone may send as you |
| CASTALIA-SPF-003 | high | SPF ends in `?all`, so receivers are told nothing |
| CASTALIA-SPF-004 | medium | SPF ends in `~all` (soft fail) |
| CASTALIA-SPF-005 | high | More than one SPF record |
| CASTALIA-SPF-006 | high | More than 10 DNS lookups written in the SPF record |
| CASTALIA-SPF-007 | medium | SPF never says what to do with everyone else |
| CASTALIA-DMARC-001 | high | No DMARC record, or no usable policy |
| CASTALIA-DMARC-002 | medium | DMARC policy is `p=none` |
| CASTALIA-DMARC-003 | low | DMARC has no report address |
| CASTALIA-DMARC-004 | low | DMARC covers less than all of your mail |
| CASTALIA-DMARC-005 | high | More than one DMARC record |
| CASTALIA-DKIM-001 | high | A selector you named has no published key |
| CASTALIA-DKIM-002 | high | A selector you named is revoked |
| CASTALIA-DKIM-003 | info | No selector was given, so DKIM was not checked |
| CASTALIA-DKIM-004 | low | A selector is still marked as testing |

DKIM keys live at a name you choose, called a selector. Guessing those names would mean probing, so Castalia only looks up selectors you pass. Google Workspace often uses `google`. Microsoft 365 often uses `selector1` and `selector2`. Your email host's DKIM page is the source of truth.

SPF's lookup count is the terms written in the record. Castalia does not chase `include:` chains, so a record can be over the limit of 10 even when this check stays quiet.

### DNS

| ID | Severity | What it catches |
| --- | --- | --- |
| CASTALIA-CAA-001 | low | No CAA record naming who may issue certificates |
| CASTALIA-DNSSEC-001 | low | DNSSEC is not published |
| CASTALIA-DNSSEC-002 | medium | DNSKEY exists, and the parent has no DS record |
| CASTALIA-DNSSEC-003 | high | A DS record exists, and the domain has no DNSKEY |
| CASTALIA-DNSSEC-004 | medium | DS and DNSKEY exist, and the SOA answer had no signature |
| CASTALIA-DNSSEC-005 | info | DS and DNSKEY exist, and the signature lookup did not answer |

DNSSEC in this version checks that the records are published and that the SOA answer carried a signature. It does not finish a full cryptographic validation. A broken DS record can make a name unreachable, which is why that case is high. An unsigned small-business zone is low.

### Website

| ID | Severity | What it catches |
| --- | --- | --- |
| CASTALIA-TLS-001 | critical | A normal HTTPS connection on port 443 did not succeed |
| CASTALIA-TLS-002 | critical | The certificate is expired |
| CASTALIA-TLS-003 | high | The certificate expires within 14 days |
| CASTALIA-TLS-004 | medium | The certificate expires within 30 days |
| CASTALIA-TLS-005 | critical | The certificate is for a different name |
| CASTALIA-TLS-006 | high | The certificate is not trusted by a normal browser |
| CASTALIA-TLS-007 | high | The certificate uses a weak signature |
| CASTALIA-TLS-008 | high | The certificate is not valid yet |
| CASTALIA-HTTP-001 | high | The homepage redirects to plain `http://` |
| CASTALIA-HTTP-002 | medium | The homepage returned an error |
| CASTALIA-HTTP-003 | info | The homepage redirects to another site, and Castalia stopped |
| CASTALIA-HTTP-004 | info | The homepage redirects on the same site |
| CASTALIA-HDR-001 | medium | No `Strict-Transport-Security` header |
| CASTALIA-HDR-002 | medium | HSTS is present and turned off (`max-age=0`) |
| CASTALIA-HDR-003 | medium | No clickjacking protection |
| CASTALIA-HDR-004 | low | No `X-Content-Type-Options: nosniff` |
| CASTALIA-HDR-005 | low | No Content-Security-Policy |
| CASTALIA-HDR-006 | low | No Referrer-Policy |
| CASTALIA-HDR-007 | info | `Server` or `X-Powered-By` names the software |

The website check is one ordinary `GET /` over HTTPS on port 443. Castalia reads the status, the redirect, and the security headers, and it does not keep the page. If that reply redirects to `http://`, it stops. If the certificate fails a normal trust check, Castalia opens one more handshake on port 443, reads the certificate so it can explain why, and does not request the page on that connection.

Trust comes from the computer you run Castalia on. A certificate your own machine has been told to trust will look trusted here.

### Domain name

| ID | Severity | What it catches |
| --- | --- | --- |
| CASTALIA-RDAP-001 | critical | The registration is expired, or it is in redemption or pending delete |
| CASTALIA-RDAP-002 | high | The domain expires within 14 days |
| CASTALIA-RDAP-003 | medium | The domain expires within 30 days |
| CASTALIA-RDAP-004 | low | The domain expires within 60 days |
| CASTALIA-RDAP-005 | info | The public record has no expiration date |

The date comes from the IANA RDAP bootstrap file at `https://data.iana.org/rdap/dns.json`. Castalia uses the HTTPS registry published there for that domain's ending, then follows up to four HTTPS redirects. `https://rdap.iana.org/domain/<name>` is used only when the file does not name an HTTPS registry. A 404 or an error document is a lookup that did not answer: the grade is partial, and Castalia does not claim the record has no expiration date. When a registry record does answer and simply has no expiration event, Castalia says so. The report cites the URL that answered. Contact cards in the registration record are not copied into the report.

## What it never does

- It does not run unless you confirm you own the domain or you are allowed to check it.
- It does not scan ports, crawl the site, guess paths, or try passwords.
- It does not guess DKIM selectors.
- It does not request a second page, and it does not follow a redirect to a different site.
- It does not check any domain other than the one you named. The RDAP bootstrap file names the registry for that name. `rdap.iana.org` is contacted only when the file does not name an HTTPS registry.
- It does not save the homepage, and it does not send the report anywhere.
- It does not search leak sites or other people's systems for secrets.

If the name you typed is only the website (`www`) and you send mail from the shorter name, run Castalia again on the email domain. SPF, DKIM, and DMARC live on the name that sends the mail.

## Features

- A letter grade, a one-sentence summary, and fixes in the order an owner should care about them.
- Each fix says why it matters, what to do, who can do it, and a sentence you can forward.
- An HTML report that is one file, with no remote images or fonts, so you can email it or open it offline.
- A JSON report for a script.
- A terminal summary for the person at the keyboard.
- DKIM checks only for selectors you name.
- The same records always produce the same sentences. v0.1 does not call a model and does not need an API key.
- `--fail-on` when you want a gate. The default is to write the report and exit 0.

## What the grade means

The score starts at 100.

| Finding | Points off | And the letter |
| --- | --- | --- |
| critical | 30 | F |
| high | 8 | C or lower |
| medium | 4 | B or lower |
| low | 1 | stays wherever the points land |
| info | 0 | unchanged |

| Letter | Score | In words |
| --- | --- | --- |
| A | 90–100 | In good shape |
| B | 80–89 | Worth a look |
| C | 70–79 | Needs work |
| D | 60–69 | Important gaps |
| F | 59 or below | Act soon |

A critical item forces F even when the arithmetic would land higher. One expired certificate is an F. A high item forces C or lower. Info notes, including "you did not name a DKIM selector," do not move the score. If a lookup does not answer, the report says the grade is partial and does not pretend that check passed.

## Install

Castalia is not on PyPI yet. You need Python 3.11 or newer.

With pip:

```bash
pip install "castalia @ git+https://github.com/mathena-labs/castalia.git"
```

With [pipx](https://pipx.pypa.io/), which keeps the command on your PATH:

```bash
pipx install "castalia @ git+https://github.com/mathena-labs/castalia.git"
```

From source:

```bash
git clone https://github.com/mathena-labs/castalia.git
cd castalia
pip install .
```

One shot, without a permanent install, using [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/mathena-labs/castalia.git castalia check yourdomain.com --i-own-this
```

## Quick start

```bash
castalia check yourdomain.com --i-own-this
castalia check yourdomain.com --i-own-this --dkim-selector google
castalia check yourdomain.com --authorized -s selector1 -s selector2
castalia checks list
castalia explain CASTALIA-SPF-002
```

A normal run prints a short summary and writes `castalia-report.html` and `castalia-report.json` in the current directory. Open the HTML file. `--no-write` prints the summary and saves nothing.

`--i-own-this` and `--authorized` are the same confirmation. Use whichever reads more naturally. Castalia exits 1, and contacts nobody, until one of them is present.

If you paste a homepage URL, Castalia keeps the hostname and ignores the path. It will not accept an IP address, a port, or a local name such as `localhost`.

## Sample report

The picture and the files below are the report for a fictional bakery, `northwind-bakery.example`. That name is reserved for documentation. The records are fixtures in the test suite, so opening the HTML does not contact anyone. The grade is D: the certificate and the domain name are both close to expiring, and there is no DMARC record.

![Sample Castalia report for northwind-bakery.example, grade D](docs/assets/sample-report.png)

The full file is [examples/sample-report.html](examples/sample-report.html). The same run as JSON is [examples/sample-report.json](examples/sample-report.json). The terminal summary starts like this:

```text
$ castalia check northwind-bakery.example --i-own-this --dkim-selector google
Castalia 0.1.0    northwind-bakery.example    grade D (60)
You confirmed you are authorized to check this domain.
Passive checks only. DNS, one homepage request, and RDAP. No port scan.

Grade D. Important gaps. Several important protections are missing or close to a deadline.

DO THESE FIRST
HIGH       CASTALIA-DMARC-001  No DMARC record tells inboxes what to do with fake mail
HIGH       CASTALIA-RDAP-002  The domain name expires within 14 days
HIGH       CASTALIA-TLS-003  The certificate expires within 14 days

DO THESE SOON
MEDIUM     CASTALIA-HDR-001  Browsers are not told to stay on HTTPS
MEDIUM     CASTALIA-HDR-003  The homepage can be framed by another site
MEDIUM     CASTALIA-SPF-004  Your SPF record only soft-fails strangers

Wrote castalia-report.html    castalia-report.json
exit 0  (--fail-on none)
```

The HTML report says, for the mail finding, what to send the email host: publish one DMARC record at `p=none` with an address that can receive reports, then move to `p=quarantine` once real mail is passing.

## Output

| Format | Flag | What it is |
| --- | --- | --- |
| Terminal | `--format pretty` (the default) | The grade and the lists, for a person at the keyboard |
| HTML | `--format html` | The report you can forward |
| JSON | `--format json` | One object for a script |

```bash
castalia check yourdomain.com --i-own-this --format html --out report.html
castalia check yourdomain.com --i-own-this --format json --out report.json
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Castalia ran. With the default `--fail-on none`, a poor grade still exits 0, because the report is the result |
| 2 | The gate failed. You passed `--fail-on`, and a finding is at or above that severity |
| 1 | Castalia did not run: the authorization flag was missing, the domain was unusable, or a flag was wrong |

```bash
castalia check yourdomain.com --i-own-this --fail-on high
castalia check yourdomain.com --i-own-this --fail-on none
```

## Roadmap

v0.1 is the checks above, the grade, the HTML and JSON reports, and the authorization flag. The wording is written in the program, so a run is repeatable and needs no key.

Later, if they earn a place: more mail and DNS hygiene, optional checks the owner logs into themselves, and an optional summary from a local model you configure. A path to hand a report to [mathena.ai](https://mathena.ai) for a managed follow-up can wait until the snapshot is trustworthy. Still no port scans, no password spraying, no guessed names, and no third-party targets.

## Castalia and mathena.ai

Castalia is the self-serve snapshot. You run it when you choose, on a domain you are allowed to check, and you get a file you can hand to whoever runs the site. [mathena.ai](https://mathena.ai) is Mathena Labs' paid service: a hands-off review on a schedule, with a person in the loop. Castalia does not send your report to mathena.ai.

## Contributing

Issues and pull requests are welcome, including a new passive check. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).

```bash
pip install -e ".[dev]"
ruff check castalia tests
pytest
```

The tests mock DNS and HTTP. A test that opens a socket fails on purpose.

## Security policy

Report a vulnerability in private. Use [GitHub security advisories](https://github.com/mathena-labs/castalia/security/advisories/new). Do not open a public issue that asks Castalia to scan a domain you do not own, or that asks for a port scan. Details are in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
