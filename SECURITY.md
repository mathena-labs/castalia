# Security policy

Castalia is a passive posture check and part of the Phylakes, Mathena Labs' open-source security tools. It reads public DNS, makes one homepage request, and looks up the registration record for a domain you confirm you are allowed to check.

Use it on domains you own or have permission to check. Do not use the examples, the check list, or a finding as instructions for attacking a system you do not operate.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/mathena-labs/castalia/security/advisories/new) for this repository.

Do not open a public issue that asks Castalia to scan a domain you do not own, that includes customer data, or that proposes a port scan, a crawl, or a login attempt as a "check."

What helps a report:

- Castalia version (`castalia --version`) and the command you ran, with the domain only if you are allowed to share it
- The check id, if one fired when it should not have, or the record shape if a real issue was missed
- Whether the HTML or JSON report contained a page body, a registration contact card, or anything fetched from a second host

A missed detection is a bug. Fetching more than the one homepage, following an off-site redirect, or saving the page body is a vulnerability. Castalia's promise is a bounded, passive snapshot.

## What Castalia will not do

- No run without `--i-own-this` or `--authorized`
- No port scans, crawls, wordlists, or password guesses
- No guessed DKIM selectors
- No requests to a domain the user did not name
- No storage of the homepage body
- No account, API key, or model required to write the report

If a future version adds an optional local-model summary, it will be off unless you configure it.
