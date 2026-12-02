## What changed

<!-- One short paragraph. Name the check ids if you added or edited any. -->

## How to test

- [ ] `ruff check castalia tests`
- [ ] `pytest`
- [ ] `castalia check example.com` still exits 1 and does not say it wrote a report

## Scope

- [ ] The change stays passive: no port scan, crawl, guessed name, or second website.
- [ ] New owner-facing sentences are in `castalia/catalog.py`, and the id is in the README table.
- [ ] If the sample report's wording changed, `examples/sample-report.html` was regenerated from the fixture.

## Notes

<!-- Anything a reviewer should know. -->
