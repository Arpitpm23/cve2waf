# Architecture

CVE2WAF is a FastAPI application with a vanilla single-page frontend. Jobs run in background
threads and publish a replayable event stream to the browser. Completed runs are persisted as
files; live jobs are in memory only.

## Components

```mermaid
flowchart LR
  UI["Browser SPA<br/>cve2waf/web"] -->|JSON| API["FastAPI<br/>cve2waf/main.py"]
  API -->|create/cancel| JM["Job manager<br/>cve2waf/jobs.py"]
  JM -->|thread| PL["Pipeline<br/>cve2waf/pipeline.py"]
  PL --> EV["Evidence collectors<br/>cve2waf/evidence.py"]
  PL --> LLM["LLM client<br/>cve2waf/llm.py"]
  PL --> PR["Probe<br/>cve2waf/probe.py"]
  PL --> RT["Rule tools<br/>cve2waf/rule_tools.py"]
  PL --> RP["Report writer<br/>cve2waf/reporting.py"]
  EV --> NET["NVD · GitHub · Nuclei · Exploit-DB"]
  LLM --> PROV["OpenAI-compatible · Anthropic · Gemini"]
  PR --> TARGET["Authorised test site"]
  RP --> RUNS[("runs/<id>/")]
  JM -.->|SSE events| UI
```

| Module | Responsibility |
|---|---|
| `cve2waf/main.py` | HTTP API, request validation, CSP/security headers, static UI, artifact allow-list |
| `cve2waf/jobs.py` | Job lifecycle, in-memory replay buffer, cancellation, secret-aware event publishing |
| `cve2waf/pipeline.py` | Stage orchestration, coverage/mitigability decisions, repair loop, final result |
| `cve2waf/evidence.py` | Parallel evidence collectors with per-source failure isolation and payload budget |
| `cve2waf/prompts.py` | System/user prompts for brief, probe, mitigability, rule and repair stages |
| `cve2waf/llm.py` | Provider-agnostic HTTP client, retries, error normalisation, usage accounting |
| `cve2waf/probe.py` | Probe spec validation, baseline/canary execution, blocked/succeeded/inconclusive/error |
| `cve2waf/rule_tools.py` | Rule finalisation, regex/structure lint, chain-aware offline self-test |
| `cve2waf/reporting.py` | Markdown report and artifact files |
| `cve2waf/state.py` | Run IDs, rule-id reservation, run history from `meta.json` |
| `cve2waf/security.py` | Outbound URL validation, secret redaction |
| `cve2waf/models.py` | Pydantic request models and policy validation |
| `cve2waf/providers.py` | Provider catalogue shared by API and UI |
| `cve2waf/reference/` | Original, generic ModSecurity v2.x reference |

## Stage contract

The pipeline always moves through ordered stages, emitting `stage` events with
`status ∈ {active, done, error, skipped}`:

1. **preflight** — validate model configuration, key availability and target URL.
2. **evidence** — collect public evidence. If nothing is found, the run fails with a clear
   message rather than inventing an exploit.
3. **brief** — ask the model for a short, evidence-grounded PoC brief.
4. **probe** — skipped when no test site. Otherwise build a request spec, execute baseline then
   attack, classify. A `blocked` verdict stops the run as *coverage exists*. `inconclusive` and
   `error` continue to rule generation but are surfaced prominently.
5. **mitigability** — classify the vulnerability and decide whether a signature can separate
   abuse from normal use. A negative decision stops the run as *not WAF-mitigable*.
6. **rule** — reserve a custom rule id, generate JSON containing the rule, discriminator and
   sample values, then finalise and lint it.
7. **self_test** — apply transforms, evaluate chain-aware samples, score and repair up to two
   times. Keep the best rule; mark review-required if the test still fails.
8. **report** — write artifacts and emit the final result.

```mermaid
stateDiagram-v2
  [*] --> Preflight
  Preflight --> Evidence
  Evidence --> Brief
  Brief --> Probe
  Probe --> CoverageExists: attack blocked + baseline clean
  Probe --> Mitigability: attack succeeded / inconclusive / error / no site
  Mitigability --> NotMitigable: signature cannot discriminate
  Mitigability --> RuleGeneration: mitigable
  RuleGeneration --> NoRule: model cannot name a discriminator
  RuleGeneration --> SelfTest: rule drafted
  SelfTest --> SelfTest: repair (max 2)
  SelfTest --> Report: pass or review-required
  CoverageExists --> Report
  NotMitigable --> Report
  NoRule --> Report
  Report --> [*]
```

## Outcome decisions

| Outcome | Trigger | Rule? |
|---|---|---|
| `coverage` | Probe verdict `blocked` and baseline not blocked | No |
| `not_mitigable` | Gate says false, or the model returns no safe discriminator | No |
| `rule` | Rule drafted; `review_required` reflects self-test | Yes |
| `error` | Unhandled failure / evidence unavailable | No |

A failed run does not write a report. The exception message is redacted and published to the
SSE stream; the traceback stays in the server console.

## Event stream

`GET /api/runs/{id}/events` returns `text/event-stream`. Each frame has:

```text
id: 12
event: stage
data: {"key":"rule","title":"Rule generation","status":"done","detail":"Rule id 79300"}
```

The browser uses `Last-Event-ID` on reconnect. The manager keeps the full event list for the
life of the job, so a reload can replay from the beginning.

| Event | Payload |
|---|---|
| `job` | `state`, `run_id`, `cve`, public request metadata |
| `stage` | `key`, `title`, `status`, `detail` |
| `log` | `level`, `message` |
| `progress` | `value` 0–100 |
| `evidence` | `items`, `counts`, `errors` |
| `brief` | `brief` |
| `probe_spec` | validated request `spec` |
| `probe` | public probe `probe` object |
| `mitigability` | `assessment` |
| `self_test` | public `self_test` object (latest attempt) |
| `rule` | `rule`, `rule_id`, `discriminator`, `residual_fp_risk`, `self_test`, `review_required` |
| `usage` | per-stage `stages`, `totals` |
| `result` | complete public result |
| `done` / `error` / `cancelled` | terminal `state`, optional `outcome`/`message` |

SSE keepalive comments are sent every 15 seconds while a job is still running.

## Persistence

```text
runs/
  .cache/
    files_exploits.csv        # 24h Exploit-DB index cache
  state.json                  # next_rule_id reservation
  <run-id>/
    report.md
    rule.conf                 # only when a rule was generated
    evidence.txt
    probe.json                # only when a probe ran
    result.json
    meta.json
```

- `result.json` is the canonical machine-readable result. It is written without browser-only
  fields and never contains API keys or GitHub tokens.
- `meta.json` powers the Recent runs list without loading full results.
- Run IDs are validated with an allow-list pattern and artifact filenames are checked against a
  fixed allow-list, preventing path traversal.
- `state.json` reserves rule ids atomically across concurrent jobs. Gaps caused by failed runs
  are harmless.

## Concurrency and lifecycle

- Each run is one daemon thread. `CVE2WAF_MAX_CONCURRENT_RUNS` bounds active jobs at the API.
- `CVE2WAF_MAX_JOBS` bounds the in-memory replay buffer; the oldest terminal jobs are pruned.
- Cancellation is cooperative: the event is set immediately, and the pipeline stops at its next
  stage boundary. The current HTTP call may finish first.
- On shutdown, in-flight jobs receive a cancellation signal. Live streams are lost; completed
  artifacts remain.
- SSE subscriptions occupy a worker thread while waiting for events. This is acceptable for a
  single-user self-hosted tool; put a thread/concurrency limit in front if you expect many
  simultaneous viewers.

## Security boundaries

1. **Browser → API**: same-origin only; CSP disallows inline scripts and external assets; no
   cookies or ambient credentials. Optional HTTP Basic auth can gate every route except
   `/api/health`; for a public deployment also use an authenticating proxy or SSO.
2. **API → outbound**: target validation for test sites and explicit custom model base URLs;
   link-local/metadata always blocked; private ranges configurable.
3. **API → model**: keys in memory, per-request selection, retries, error redaction.
4. **Evidence → model**: evidence is untrusted data. Prompts constrain output, finalisation
   enforces rule shape, and the self-test rejects unsupported samples.
5. **Rule → WAF**: human review and DetectionOnly replay remain mandatory. The tool never
   installs a rule.

## Test strategy

- `test_models.py` — request validation, authorisation gate, secret-free public payloads.
- `test_security.py` — SSRF rules, metadata/IPv4-mapped blocking, redaction.
- `test_probe.py` — request-spec hardening and verdict classification with an injected transport.
- `test_rule_tools.py` — finalisation, linting, chain grouping, attack/benign self-test semantics.
- `test_pipeline.py` — target-aware attack-sample derivation for chain-scoped rules.
- `test_reporting.py` — report and artifact generation.
- `test_jobs.py` — event numbering, redaction, replay, cancellation.
- `test_api.py` — endpoint validation and artifact allow-list, with no live network.
- `test_llm.py` — provider request shapes, usage accounting and key redaction.
- `test_prompts.py` — prompt contracts and a guard against bundled external rule files.

`scripts/e2e_smoke.py` runs the full API, SSE stream, rule, coverage and evidence-only flows
against a fake model and a local target. It performs no internet access.
