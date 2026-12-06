# Contributing to CVE2WAF

Thanks for helping improve CVE2WAF. The project is small, so clear issues and focused pull
requests are more useful than large speculative changes.

## Ground rules

1. **Never weaken the evidence or self-test gates.** A rule that cannot name an
   attacker-specific discriminator must not be generated. A rule that fails the benign/attack
   sample test must remain clearly marked review-required.
2. **No proprietary rulesets.** Do not add, copy, link to, or depend on vendor rule content.
   The bundled reference in `cve2waf/reference/` must remain original and generic.
3. **No destructive probe payloads.** The live probe is a single non-destructive canary. Do not
   add reverse shells, file writes, exfiltration, credential attacks or takeover attempts.
4. **Keep secrets out of logs and artifacts.** New code must not log API keys, GitHub tokens,
   cookies, or full probe credentials. Add a regression test if you touch redaction.
5. **Preserve the authorisation gate.** Any code path that sends a request to a user-supplied
   site must require explicit authorisation.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest
```

Run the app:

```bash
uvicorn cve2waf.main:app --reload
# or
python -m cve2waf --reload
```

Useful checks:

```bash
pytest -q
python -m compileall -q cve2waf
node --check cve2waf/web/app.js
```

The test suite uses no live network calls. Keep it that way: mock HTTP and DNS-sensitive paths.

## Project layout

```text
cve2waf/                  repository root
  cve2waf/                Python package
    main.py               FastAPI routes, validation, static UI
    jobs.py               in-memory jobs, cancellation, replayable SSE
    pipeline.py           stage orchestration and outcome decisions
    evidence.py           NVD, GitHub, Nuclei, Exploit-DB collectors
    prompts.py            LLM system/user prompts and reference loading
    llm.py                provider-agnostic HTTP client, retries, usage accounting
    probe.py              request-spec validation, execution, coverage classification
    rule_tools.py         finalisation, linting, offline self-test
    reporting.py          Markdown report and artifact writer
    security.py           SSRF checks, secret redaction
    models.py             Pydantic request models and validation
    providers.py          provider catalogue
    reference/            original ModSecurity v2.x reference
    web/                  single-page UI (no build step)
  tests/                  pytest suite
  scripts/                end-to-end smoke test (no live network)
  docs/                   architecture and design notes
  runs/                   generated artifacts (git-ignored)
  Dockerfile
  pyproject.toml
```

## Adding a provider

1. Add an entry to `PROVIDERS` in `cve2waf/providers.py` with the correct API `kind`
   (`openai`, `anthropic`, or `gemini`), base URL, key environment variable, default model, and
   example model ids.
2. Update the provider table in `README.md`.
3. Run the tests. The API catalogue is generated from this file; the UI needs no change.
4. If the provider exposes a non-standard auth header or response shape, extend `cve2waf/llm.py`
   and add a focused unit test with a mocked `requests` call.

## Adding an evidence source

1. Add a collector to `cve2waf/evidence.py`. It must return `EvidenceItem` objects and must never
   raise out of `gather_evidence`; one failing source cannot sink the run.
2. Respect `settings.max_evidence_items` and truncate large content.
3. Add the source label to `SOURCE_LABELS` and the ordering list.
4. Update the UI source chips automatically via `source_counts`; update the README source list.
5. Add tests for parsing with fixtures rather than live requests.

## Changing rule generation or self-testing

Rules are the most sensitive part of the project. Include in your PR:

- a synthetic (non-proprietary) rule example,
- attack and benign sample expectations,
- a test proving a chain is treated as AND logic,
- a note on false-positive impact,
- confirmation that `finalize_rule` still produces one physical line per directive with
  `deny,status:406`.

Do not "fix" a failing self-test by broadening the rule or dropping the benign samples.

## Frontend changes

The UI is plain HTML/CSS/JS under `cve2waf/web/`. There is no bundler by design.

- Render untrusted data with `textContent`, never `innerHTML`.
- Only turn `http(s)` URLs into links; use `safeUrl()`.
- Keep the CSP in `cve2waf/main.py` working: no inline scripts, no external assets.
- Test the SSE flow: start a run, reload the page with `#run=<id>`, and reconnect while the
  run is active.
- Keep the layout usable down to a narrow mobile viewport.

## Pull request checklist

- [ ] `pytest` passes.
- [ ] No secrets, customer data, internal hostnames or proprietary rules in the diff.
- [ ] New failure paths return a clear, non-leaking message to the UI.
- [ ] Authorisation and target-validation gates are intact.
- [ ] README/docs updated for user-visible changes.
- [ ] Commits are focused and have a clear message.

## Release checklist

- [ ] Update the version in `pyproject.toml`, `cve2waf/__init__.py`, and `CHANGELOG.md`.
- [ ] Set `[project.urls]` in `pyproject.toml` to the real repository.
- [ ] Run `pytest` on Python 3.10–3.13 and `scripts/e2e_smoke.py`.
- [ ] Build the wheel/sdist and install it in a clean virtual environment.
- [ ] Run `docker compose config` and build the image.
- [ ] Tag `vX.Y.Z` and publish the release notes from `CHANGELOG.md`.

## Reporting issues

Use GitHub issues for bugs and feature requests. For security vulnerabilities, follow
[SECURITY.md](SECURITY.md) and report privately.

By contributing, you agree that your contribution is licensed under the project's MIT license.
