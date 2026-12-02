# How Castalia checks a domain

Castalia is a passive snapshot of one domain you are allowed to check. This page is the contract for v0.1. The sentences an owner reads live in `castalia/catalog.py`, and `castalia explain CASTALIA-DMARC-001` prints them.

## What a run is allowed to do

1. You pass `--i-own-this` or `--authorized`. Until then, Castalia exits and contacts nobody.
2. It looks up DNS records for the name you typed: TXT (SPF), TXT at `_dmarc`, TXT at each DKIM selector you named, CAA, DS, DNSKEY, and SOA.
3. It opens TCP port 443 and sends one `GET /` with a normal browser-style `User-Agent`. It keeps the status line and the headers. It discards the body.
4. If that reply redirects to `http://`, or to another hostname, it stops. It does not fetch the next URL.
5. If the certificate fails verification, it opens port 443 once more, reads the certificate, and does not send an HTTP request on that connection.
6. It requests the domain's RDAP record. It reads the IANA RDAP bootstrap file (`https://data.iana.org/rdap/dns.json`) and chooses the HTTPS registry for that name's TLD. `https://rdap.iana.org/domain/<name>` is used only when that file does not name an HTTPS registry. It follows up to four HTTPS redirects. An HTTP registry URL in the bootstrap file is not used. A 404 or an RDAP error document is a lookup that did not answer. It is not treated as a record with no expiration date, and the report cites the URL that answered. A registration record that answers and simply has no expiration event is still `CASTALIA-RDAP-005`.

Castalia also asks the resolver for NS records at the top-level domain before it grades any DNS answer. Every public top-level domain publishes them. If that answer does not arrive, Castalia stops with an error and does not grade the domain. A failed or filtering resolver would otherwise make SPF, DMARC, and DKIM look unpublished.

Timeouts are short: about 8 seconds for DNS, 10 seconds for the homepage, 15 seconds for each registration request. A lookup that does not answer is skipped. It is not graded as a failure, and the report says the grade is partial.

## What a run is not allowed to do

No port scan. No second path. No login, no password guess, no crawl. No DKIM selector guessing. No request to a different site. No copy of the page body. No copy of RDAP contact cards. No leak-site search. No model call.

SPF's "more than 10 lookups" check counts the mechanisms written in the record (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`). It does not resolve those names. The real lookup count can be higher once `include:` chains are expanded. The report says so.

DNSSEC is a publication check. v0.1 wants a DS record, a DNSKEY, and an RRSIG on the SOA answer. It does not walk the chain of trust to the root. The pass text says that.

Certificate trust uses the trust store of the computer running Castalia.

## The grade

The score starts at 100. Critical findings cost 30 and force F. High findings cost 8 and force C or lower. Medium findings cost 4 and force B or lower. Low findings cost 1. Info findings, including "no DKIM selector was given," cost nothing.

| Letter | Score |
| --- | --- |
| A | 90–100 |
| B | 80–89 |
| C | 70–79 |
| D | 60–69 |
| F | 0–59 |

Passes are listed under "In good shape." They do not add points back.

## Adding a check

A new check has to stay inside the budget above: one more specific DNS query, or a conclusion from records the run already fetched. A check that needs a port scan, a wordlist, a login, or a second website is out of scope.

- Add the id, severity, and the owner-facing sentences to `castalia/catalog.py`.
- Teach `castalia/checks.py` to emit that id from fixture records.
- Cover it in `tests/`, including the case where the lookup does not answer. A timeout must not look like a missing record.
- Put the id in the table in `README.md`. `tests/test_docs.py` fails when a problem id is missing there.
- Use fake domains under `.example`. Do not point tests at a live name.

Severity is for a small-business owner:

- **critical** means mail can be forged by anyone, the padlock is already broken, or the domain is lapsing now.
- **high** means a deadline inside two weeks, or a protection that stops a common impersonation and is simply missing.
- **medium** means the next conversation with the host.
- **low** means worth doing, and safe to schedule.
- **info** means a fact, not a task that moves the grade.
