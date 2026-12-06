# CVE2WAF

[![CI](https://github.com/Arpitpm23/cve2waf/actions/workflows/ci.yml/badge.svg)](https://github.com/Arpitpm23/cve2waf/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/Arpitpm23/cve2waf)](https://github.com/Arpitpm23/cve2waf/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Turn a CVE into a tested ModSecurity v2.x rule — or get a documented reason why no safe rule exists.**

CVE2WAF is a self-hosted web tool for WAF engineers. Give it a CVE, a model provider, and
optionally the URL of a system you are authorised to test. It gathers public exploit evidence,
builds a harmless proof request, checks whether the target is already covered, and only then
writes a ModSecurity rule — with an automated false-positive self-test before you ever see it.

It is deliberately **evidence-first and coverage-first**:

- A live attack that is blocked ends the run with **coverage exists**. No redundant rule.
- A logic bug such as IDOR ends the run with **not WAF-mitigable**. No rule that would break
  real users.
- A generated rule must pass an attack/benign sample test, or it is clearly marked
  **review required** instead of being presented as finished.
- It uses only public evidence and a generic ModSecurity v2.x reference. **No proprietary
  ruleset is read, copied or shipped.**

> This is a security-control testing tool. Use the live probe only against systems you own or
> have written permission to test. Read [SECURITY.md](SECURITY.md) before exposing it to a
> network.

---

## What a run produces

One of three outcomes:

| Outcome | Meaning | Rule written? |
|---|---|---|
| **Coverage exists — no new rule needed** | The canary exploit was blocked and the benign baseline was not. Existing controls appear to handle the CVE. | No |
| **Not WAF-mitigable — no rule generated** | The abusive request is structurally indistinguishable from legitimate traffic at the HTTP layer. | No |
| **Proposed ModSecurity rule** | No coverage was confirmed (or no site was supplied) and a concrete discriminator exists. | Yes, after self-test |

The third outcome carries its self-test evidence, residual false-positive risk, rule id,
discriminator rationale, and downloadable artifacts. If the offline test cannot be made to
pass, the outcome is labelled **review required** — never silently shipped.

---

## Pipeline

```text
CVE + provider + optional test site
          │
          ▼
┌──────────────────────┐   NVD · GitHub Advisory · Nuclei templates
│  Evidence collection │   GitHub code/repo search · Exploit-DB
└──────────┬───────────┘
           ▼
┌──────────────────────┐   endpoint · carriers · normal shape
│      PoC brief       │   attacker-specific indicator
└──────────┬───────────┘
           ▼
┌──────────────────────┐   baseline + non-destructive canary request
│   Live coverage probe│   blocked? → coverage exists → STOP
└──────────┬───────────┘
           ▼
┌──────────────────────┐   can a signature separate abuse from normal use?
│  WAF-mitigability    │   no → not mitigable → STOP
└──────────┬───────────┘
           ▼
┌──────────────────────┐   precise discriminator, chain scoping,
│   Rule generation    │   deny,status:406, custom id band
└──────────┬───────────┘
           ▼
┌──────────────────────┐   attack samples must match
│ False-positive test  │   benign samples must not
│  + repair loop (×2)  │   regex/lint pass
└──────────┬───────────┘
           ▼
    report + artifacts
```

Progress streams to the browser over Server-Sent Events. The right-hand pane shows each
stage, a live log, evidence links, the PoC brief, the probe exchange, the mitigability
decision, the final rule, the self-test results and token usage.

---

## Quick start

Requires **Python 3.10+**.

```bash
python3 -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env                # optional
uvicorn cve2waf.main:app --reload --env-file .env
```

Open <http://127.0.0.1:8000>. Interactive API docs are at `/api/docs`.

Or use the console entry point:

```bash
pip install -e .
cve2waf --host 127.0.0.1 --port 8000
```

### Docker

```bash
docker compose up --build
```

Open <http://127.0.0.1:8000>. Artifacts live in the `cve2waf-runs` volume. Download them from
the UI or copy them out:

```bash
docker compose cp cve2waf:/data/runs ./runs
```

The container runs as a non-root user (UID 10001). If you replace the named volume with a bind
mount, make sure the host directory is writable by that UID.

### Deploy on Render (free demo)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Arpitpm23/cve2waf)

Render's free web-service plan can run the Docker image as a real public URL, including the UI,
API, SSE stream and live probe. It has 0.1 CPU / 512 MB RAM, spins down after 15 idle minutes,
and has an ephemeral filesystem — download run artifacts before a restart.

1. Sign in to [Render](https://dashboard.render.com) and choose **New → Blueprint**.
2. Connect the `Arpitpm23/cve2waf` repository and apply the included [`render.yaml`](render.yaml).
3. Open the generated `onrender.com` URL. **No login is required** — anyone with the URL can
   run an analysis with their own provider key.

The Blueprint disables private targets, server-side keys and extra concurrency by default. See
[docs/deploy-render.md](docs/deploy-render.md) for the manual setup, free-tier limits and the
production hardening checklist.

> A public probe endpoint can be abused as a request relay. This demo is open by default
> because that is how you asked to run it. If it attracts abuse, enable the optional Basic auth
> variables or put Cloudflare Access / rate limiting in front. Users must still only test
> systems they are authorised to test.

---

## Using the tool

1. **CVE** — e.g. `CVE-2024-3400`.
2. **Test site** *(optional)* — the base URL of a system you control. Without it, the tool
   generates a rule from evidence alone and does not claim live coverage.
3. **Authorisation** — required whenever a test site is supplied. The probe sends one benign
   baseline and one canary request; it never attempts destructive effects.
4. **Provider + model** — choose from the catalogue or point at any OpenAI-compatible endpoint.
   Keys are entered per run and are not written to disk.
5. **Start analysis** — watch the stages, log and results. Cancel is available while running.
6. **Review the outcome** — if a rule is proposed, read the self-test section before deploying.
   Start with `SecRuleEngine DetectionOnly`.

The form remembers your provider/model choices in `localStorage`; it never stores API keys,
GitHub tokens, test URLs or run output.

### Probe semantics

A response is treated as **blocked** when:

- its status is in the configured blocked set (default `402,403,406,503`), or
- its body or headers contain a configured marker (default `blocked`, `open rusty`,
  `access denied`, `request rejected`).

If the attack is blocked but the benign baseline is blocked too, the verdict is
**inconclusive** — that can be authentication, a network appliance or a WAF challenge, not
proof of CVE-specific coverage. The run continues to rule generation rather than falsely
declaring coverage. A failed attack request is an **error**, not a bypass.

The canary request is built from the CVE's documented request shape and uses obvious markers
such as `CVE2WAF_CANARY` in place of destructive effects. It is a single round-trip, not a
full exploit. CVEs that require multi-step state, valid credentials, file uploads or
destructive effects will often produce an inconclusive probe; the rule then comes from
evidence only.

---

## Providers

The provider layer uses plain HTTP and keeps no SDK state. Keys can be supplied in the form or,
optionally, via server environment variables.

| Provider | API style | Default model | Key variable |
|---|---|---|---|
| OpenRouter | OpenAI-compatible | `openai/gpt-4o-mini` | `OPENROUTER_API_KEY` |
| OpenAI | OpenAI-compatible | `gpt-4o-mini` | `OPENAI_API_KEY` |
| Anthropic | Anthropic native | `claude-sonnet-4-5` | `ANTHROPIC_API_KEY` |
| Google Gemini | Gemini native | `gemini-2.5-flash` | `GEMINI_API_KEY` |
| Groq | OpenAI-compatible | `llama-3.3-70b-versatile` | `GROQ_API_KEY` |
| DeepSeek | OpenAI-compatible | `deepseek-chat` | `DEEPSEEK_API_KEY` |
| Mistral AI | OpenAI-compatible | `mistral-large-latest` | `MISTRAL_API_KEY` |
| xAI | OpenAI-compatible | `grok-3-mini` | `XAI_API_KEY` |
| Together AI | OpenAI-compatible | `meta-llama/Llama-3.3-70B-Instruct-Turbo` | `TOGETHER_API_KEY` |
| Ollama | OpenAI-compatible | `llama3.1` | — |
| Custom | OpenAI-compatible | your model | optional |

Custom endpoints must expose `POST {base_url}/chat/completions` (for example vLLM, LM Studio,
a LiteLLM proxy or an internal gateway). Use **Test model connection** before starting a run.

Rules are generated from a fixed generic ModSecurity v2.x reference bundled at
`cve2waf/reference/modsec_v2_reference.md`, not from a vendor ruleset.

---

## Configuration

All settings are optional. See [.env.example](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `CVE2WAF_RUNS_DIR` | `./runs` | Artifact directory |
| `CVE2WAF_ALLOW_PRIVATE_TARGETS` | `1` | Allow loopback/private test sites and model endpoints |
| `CVE2WAF_ALLOW_SERVER_KEYS` | `1` | Permit provider keys from the process environment |
| `CVE2WAF_PROBE_TIMEOUT` | `25` | Default probe timeout (seconds); per-run override in the UI |
| `CVE2WAF_LLM_TIMEOUT` | `180` | LLM response timeout (seconds) |
| `CVE2WAF_MAX_EVIDENCE_ITEMS` | `24` | Evidence items kept per run |
| `CVE2WAF_MAX_JOBS` | `100` | In-memory job cap (oldest finished jobs are pruned) |
| `CVE2WAF_MAX_CONCURRENT_RUNS` | `3` | Concurrent pipeline limit |
| `CVE2WAF_DEFAULT_RULE_ID` | `79300` | First id in the custom band |
| `CVE2WAF_BASIC_AUTH_USER` | empty | Optional HTTP Basic auth username |
| `CVE2WAF_BASIC_AUTH_PASSWORD` | empty | Optional HTTP Basic auth password |
| `CVE2WAF_PUBLIC_URL` | empty | Optional OpenRouter `HTTP-Referer` attribution |
| `NVD_API_KEY` | empty | Optional NVD rate-limit key |

Even with private targets enabled, link-local and cloud-metadata destinations are always
rejected. Set `CVE2WAF_ALLOW_PRIVATE_TARGETS=0` on an internet-facing deployment.

---

## Artifacts

Every run writes to `runs/<timestamp>-<CVE>-<short-id>/`:

| File | Contents |
|---|---|
| `report.md` | Full human-readable report: outcome, rule, self-test, sources, probe, usage |
| `rule.conf` | The proposed rule (only when a rule was generated) |
| `evidence.txt` | The exact evidence payload supplied to the model |
| `probe.json` | Request spec and both responses (when a probe ran) |
| `result.json` | Machine-readable result (never contains API keys or tokens) |
| `meta.json` | Index metadata used by the Recent runs list |

`runs/state.json` tracks the next available custom rule id. `runs/.cache/` holds the
Exploit-DB index. Do not commit the runs directory: reports can contain exploit payloads and
internal hostnames.

---

## Rule conventions

Generated rules follow the project's ModSecurity v2.x conventions:

- One physical line per `SecRule`/`SecAction`; no backslash continuations.
- No spaces after commas in the action list.
- Disruptive action is always `deny,status:406`.
- Rule ids use the custom band `79300–79999`; ids are reserved atomically across runs.
- `t:none` comes first, followed by the transforms needed to defeat encoding evasion.
- Chain starters carry `id`, `phase`, and the disruptive action; chained links do not.
- Every rule carries `tag:'CVE-…'`, `msg`, `logdata`, and `log`.
- The discriminator must be attacker-specific — never just an endpoint, method, delimiter,
  or a generic framework parameter.

### The automated self-test

The model is required to return:

- 2–3 **benign** values that the vulnerable field could legitimately carry, and
- 1–3 **attack** values drawn from the evidence.

The harness applies the rule's transform chain to each sample and evaluates the regex. Chain
scope conditions such as `REQUEST_FILENAME`/`REQUEST_METHOD` are not applied to a body payload
sample, because the sample represents the carrier value, not the whole request. A payload
chain matches only when **all** of its content conditions match. Failure leads to up to two
narrowing repairs; the best rule is kept. The final result is marked passed or review-required
and is never auto-deployed.

This test is a fast, deterministic sanity check. It is **not** a substitute for a ModSecurity
`DetectionOnly` replay against real traffic. Always stage and review before enforcing.

---

## Security model

- **Keys stay in memory.** API keys and GitHub tokens are held by the job for the duration of
  the run, used only for the selected provider/GitHub, and redacted from logs and API errors.
  They are not written to artifacts or browser storage.
- **Authorisation gate.** A test site requires an explicit authorisation checkbox in both the
  UI and the API model.
- **Outbound target checks.** URLs must be `http(s)`, cannot embed credentials, and are checked
  against loopback/private/link-local rules. Known cloud-metadata hosts and the entire
  `169.254.0.0/16` range are always rejected. DNS is resolved for validation; a determined
  attacker with control of DNS could still rebind between validation and request, so run this
  behind an egress policy if that matters to you.
- **Optional Basic auth, no user accounts.** Set `CVE2WAF_BASIC_AUTH_USER` and
  `CVE2WAF_BASIC_AUTH_PASSWORD` to gate a shared deployment. This is a single shared
  credential, not SSO or multi-tenancy. The Render demo leaves it off, so anyone with the URL
  can use it. If that becomes a problem, enable the gate or put Cloudflare Access in front.
  `docker compose` publishes port 8000 — do not expose it directly without deciding this.
- **Untrusted evidence.** GitHub, exploit pages and Nuclei templates are attacker-controlled
  input. They are summarised by an LLM and can contain prompt-injection attempts. The pipeline
  constrains the output format and self-tests the rule, but a human must review the result.
- **Prompt data flow.** Evidence and the PoC brief are sent to the model provider you choose.
  Do not use a provider you would not trust with public CVE evidence and your test-site URL.
- **Sensitive artifacts.** Reports can contain exploit payloads, internal URLs and response
  snippets. Protect the runs directory accordingly.

See [SECURITY.md](SECURITY.md) for the full deployment checklist and reporting process.

---

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Liveness and effective policy flags |
| `GET` | `/api/providers` | Provider catalogue and server-key availability |
| `POST` | `/api/test-connection` | Validate model credentials/model id |
| `POST` | `/api/runs` | Start a run (202 + `run_id`) |
| `GET` | `/api/runs` | Live and recent runs |
| `GET` | `/api/runs/{id}` | Run state/result (memory or disk) |
| `GET` | `/api/runs/{id}/events` | SSE progress stream (supports `Last-Event-ID`) |
| `POST` | `/api/runs/{id}/cancel` | Request cancellation |
| `GET` | `/api/runs/{id}/files/{name}` | Download an allow-listed artifact |
| `GET` | `/api/runs/{id}/report` | Report Markdown |
| `GET` | `/api/docs` | OpenAPI UI |

Jobs are in-memory; a server restart loses live streams but completed runs remain readable
from disk and appear in Recent runs.

---

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest
node --check cve2waf/web/app.js   # optional JS syntax check
python scripts/e2e_smoke.py       # full API/SSE/probe flow, no internet
uvicorn cve2waf.main:app --reload
```

Architecture notes and event contracts are in [docs/architecture.md](docs/architecture.md).
Contributions are welcome; read [CONTRIBUTING.md](CONTRIBUTING.md) first.

---

## Limitations

- The live probe is a **canary**, not a weaponised exploit. It cannot validate CVEs that need
  authentication, multi-step state, uploads, or destructive side effects.
- An application-level `401`/`403` can look like WAF coverage. The baseline check reduces this
  risk but cannot eliminate it.
- The self-test is an offline regex approximation. ModSecurity's PCRE engine, connector
  behaviour and real traffic can differ.
- LLM output quality varies. The mitigability gate and self-test reduce bad rules; they do not
  make human review optional.
- This tool does not compare against a CRS or vendor ruleset, and intentionally contains no
  proprietary rule content.
- Response bodies are truncated for safety and context limits; some evidence may be missed.
- Access control is an optional shared HTTP Basic auth credential; the Render demo is open,
  and there are no user accounts, audit trail or multi-tenant isolation.

---

## License

MIT. See [LICENSE](LICENSE).

CVE2WAF is not affiliated with Trustwave, OWASP, or any WAF vendor. ModSecurity is a trademark
of its respective owner.
