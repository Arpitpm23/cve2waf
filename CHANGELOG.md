# Changelog

All notable changes to CVE2WAF are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions use semantic versioning.

## [0.1.4] — 2026-12-06

### Changed

- The Render Blueprint is now a public demo with no login. Basic auth remains available as an
  optional environment-variable gate, but is no longer enabled by default.

## [0.1.3] — 2026-12-06

### Fixed

- Removed `maxShutdownDelaySeconds` from the Render Blueprint; free web services do not support
  the field.

## [0.1.2] — 2026-12-06

### Added

- The browser sends a five-minute health ping while a run is active, keeping a free Render
  instance from spinning down mid-analysis.

## [0.1.1] — 2026-12-06

### Added

- Render Blueprint and free-tier deployment guide, including `$PORT` support in the Docker
  image and health check.
- Optional HTTP Basic auth (`CVE2WAF_BASIC_AUTH_USER` / `CVE2WAF_BASIC_AUTH_PASSWORD`) for a
  shared or public deployment. `/api/health` remains public for platform health checks.

## [0.1.0] — 2026-12-06

Initial public release.

### Added

- Single-page web UI with live stage timeline, log stream, cancellation and saved-run history.
- Evidence collection from NVD, GitHub Advisory Database, ProjectDiscovery Nuclei templates,
  GitHub code search, GitHub repository search and Exploit-DB.
- Provider-agnostic LLM layer: OpenAI-compatible endpoints, Anthropic native API and Google
  Gemini native API. Includes OpenRouter, OpenAI, Anthropic, Gemini, Groq, DeepSeek, Mistral,
  xAI, Together, Ollama and arbitrary custom endpoints.
- Provider connection test with latency and token usage.
- LLM-generated PoC brief grounded in collected evidence.
- Optional authorised live probe with a benign baseline and a non-destructive canary request.
- Coverage classification: blocked, succeeded, inconclusive and error, with configurable status
  codes and body/header markers.
- WAF-mitigability gate that refuses signature rules for logic and access-control classes.
- ModSecurity v2.x rule generation with attacker-specific discriminator discipline, endpoint
  scoping, encoding-defeating transforms and `deny,status:406`.
- Deterministic rule finalisation: one physical line per directive, compact action lists,
  forced status, custom rule-id reservation in the `79300–79999` band.
- Offline false-positive self-test with attack and benign samples, chain-aware evaluation,
  regex linting and up to two narrowing repairs. At least one attack **and** one benign
  sample are required before a rule can pass.
- Markdown report and artifacts: `report.md`, `rule.conf`, `evidence.txt`, `probe.json`,
  `result.json`, `meta.json`.
- SSRF protections for test sites and custom model endpoints, with always-blocked link-local
  and cloud-metadata destinations (including IPv4-mapped IPv6 forms).
- Secret redaction in job logs and API errors; keys are never persisted. Probe events and
  artifacts mask `Authorization`, `Cookie` and `Set-Cookie` values.
- Dockerfile, Compose file, CI workflow, tests and contributor/security documentation.

### Known limitations

- The live probe is a single canary request; multi-step and destructive CVEs are not validated.
- The self-test is an offline approximation of ModSecurity behaviour; DetectionOnly replay is
  still required.
- No built-in authentication or multi-tenant isolation.
- Jobs are in-memory; live streams do not survive a server restart.
