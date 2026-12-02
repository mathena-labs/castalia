# Contributing to Castalia

Thanks for helping. Castalia is a passive posture report for a domain the operator is allowed to check, and a piece of the Phylakes, Mathena Labs' family of open-source security tools. Please read the [code of conduct](CODE_OF_CONDUCT.md) before participating.

A change should keep the tool inside its budget: public DNS, one homepage request, and one RDAP lookup. No port scans, no crawling, no guessed names, and no checks of a domain the user did not type.

## Setup

Python 3.11 or newer.

```bash
pip install -e ".[dev]"
ruff check castalia tests
pytest
```

The tests replace DNS and HTTP with fixtures. `tests/conftest.py` fails a test that opens a socket or resolves a name. Please keep it that way. A fixture domain should end in `.example`.

## Adding a check

Read [docs/checks.md](docs/checks.md) first.

- Put the id, the severity, and the sentences an owner will read in `castalia/catalog.py`. `castalia explain` and the HTML report both use that text.
- Emit the id from `castalia/checks.py`. A timeout, `SERVFAIL`, or `REFUSED` is a skipped check, not a missing record.
- Add a fixture in `tests/` that produces the id, and extend `tests/test_catalog.py` if the new id would otherwise be unreachable.
- Add the id to the table in `README.md`. The docs test checks that every problem id appears there.
- Write the fix as something the owner can forward to a host: what is wrong, why it matters, and the sentence to send. Explain any jargon in the same paragraph.

A check that needs a wordlist, a login, a second path, or a connection to some other host does not belong in Castalia.

## Reports

The HTML report is one file. It must not load a remote image, font, or script. Evidence from DNS and headers is escaped. The JSON report quotes the same observations and does not include a page body.

The sample in `examples/` is generated from `tests/support.py` for `northwind-bakery.example`. If you change the wording of a finding that sample shows, regenerate the HTML and JSON from that fixture so `tests/test_docs.py` stays green.

## Pull requests

- Keep the diff focused on one change.
- Run `ruff check castalia tests` and `pytest`.
- Name the check ids you added or changed.
- Do not publish to PyPI or push a release tag as part of a contribution. Maintainers cut releases separately.

## Issues

- A crash, a wrong grade, or a bad sentence: use the bug template. Include the domain only if you are allowed to share it.
- A new check: use the new-check template, with the id you suggest and why the check stays passive.
- Anything else: use the feature template.
- A vulnerability, or a request to scan a domain you do not own: do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your work is licensed under the Apache License 2.0, the same license as the rest of the repository.
