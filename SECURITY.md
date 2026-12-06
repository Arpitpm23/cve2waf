# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

CVE2WAF is an early-stage tool. Security fixes will be applied to the latest release line.

## Reporting a vulnerability

Please do **not** open a public issue for a vulnerability in CVE2WAF itself.

Use GitHub's private vulnerability reporting on the repository's **Security → Report a
vulnerability** page (Security Advisories). Include:

- affected version/commit,
- a description of the impact,
- reproduction steps or a proof of concept,
- any suggested fix or mitigation.

You should receive an acknowledgement within a few days. Please give us reasonable time to
investigate and release a fix before public disclosure.

This policy covers vulnerabilities in the CVE2WAF code (for example authentication bypass of a
deployed instance, secret leakage, SSRF, path traversal, command execution). It does not cover
the security of third-party CVEs analysed by the tool or the configuration of your own WAF.

---

## Deployment model and threat model

CVE2WAF is designed as a **single-user, self-hosted engineering tool**. It is not a
multi-tenant service. It has an optional **HTTP Basic auth gate** for a shared deployment, but
no user accounts, roles or per-user isolation.

Running it on `127.0.0.1`, behind an authenticating reverse proxy, or on a platform deployment
with private targets disabled is supported. The included Render Blueprint is intentionally a
**public, no-login demo**, as requested. An unauthenticated instance that can probe arbitrary
public URLs can be abused as a request relay; enable Basic auth, Cloudflare Access or rate
limiting if that risk is not acceptable.

Basic auth is a shared credential, not a substitute for SSO. For a restricted instance, prefer
Cloudflare Access or an authenticating proxy in addition to the built-in gate.

Relevant assets:

1. Provider API keys and GitHub tokens entered in the browser.
2. The ability to make outbound HTTP requests (the live probe and model calls).
3. Run artifacts, which can contain exploit payloads, internal hostnames and response data.
4. The integrity of generated WAF rules.

Relevant adversaries:

- A network attacker who can reach an unauthenticated instance.
- A malicious or compromised model provider.
- Attacker-controlled public evidence (GitHub repos, exploit pages, Nuclei templates) that
  attempts prompt injection or resource exhaustion.
- A malicious test site that returns hostile content.

---

## Built-in controls

### Secrets

- API keys and GitHub tokens are held in memory on the job object for the run only.
- They are never written to `runs/`, `result.json`, reports, or browser storage.
- The UI stores only provider and model choices in `localStorage`.
- Known secret values are redacted from API errors and job logs before they are published.
- Server-side keys are opt-in (`CVE2WAF_ALLOW_SERVER_KEYS`) and only used when the form leaves
  the key blank.

Residual risk: secrets exist in process memory and are sent to the selected provider. Use
scoped, disposable keys with spending limits. A compromised host or model provider can still
capture them.

### Target validation (SSRF)

- Only `http`/`https` URLs are accepted.
- URLs containing credentials are rejected.
- Loopback, private, link-local, multicast, reserved and unspecified addresses are rejected
  when `CVE2WAF_ALLOW_PRIVATE_TARGETS=0`.
- Known cloud-metadata hostnames and all of `169.254.0.0/16` are always rejected, regardless of
  that setting.
- Probe request specs cannot be absolute URLs; paths must start with `/` and cannot contain
  CR/LF. Dangerous headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`) are
  dropped.
- Request method, path length, body size and response size are bounded.
- `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key` and `Set-Cookie` values are
  masked in probe events, reports and artifacts.

Residual risk: DNS is resolved during validation and again by the HTTP client. An attacker who
controls DNS can rebind between the two. If this matters, enforce egress policy at the network
layer and do not allow private targets.

### Access control

- Set `CVE2WAF_BASIC_AUTH_USER` and `CVE2WAF_BASIC_AUTH_PASSWORD` to require a shared
  credential on every route except `/api/health`.
- If only one of the two values is set, the app fails closed (all protected routes return 401).
- The health endpoint stays public so platform health checks work.
- The included Render Blueprint leaves both unset, so the demo is public. Add them in the
  Render dashboard if you want to gate it.
- Basic auth protects the UI, API, SSE stream and artifact downloads. It does not provide
  per-user accounts, audit logging or rate limiting; add those at the proxy for a restricted
  site.

### Live probe authorisation

- A non-empty test site requires `authorized: true` in the API model and the corresponding
  checkbox in the UI.
- The probe is intentionally non-destructive: one baseline and one canary request, with no
  shell, file writes, exfiltration, brute force, or takeover attempts.
- A blocked baseline produces an **inconclusive** verdict rather than a false coverage claim.

The authorisation checkbox is an attestation, not a technical control. You remain responsible
for the systems you target.

### Generated rule safety

- The mitigability gate refuses logic/access-control classes that a signature cannot separate
  from normal traffic.
- Generated rules are finalised to `deny,status:406` and linted.
- The false-positive self-test requires attack samples to match and benign samples not to
  match. Failing rules are marked **review required**.
- Rules are never automatically installed into a WAF.

Residual risk: the self-test is an offline approximation; real traffic can still produce false
positives or bypasses. Always deploy with `SecRuleEngine DetectionOnly` and review the audit
log before enforcing.

### Prompt injection from evidence

Public exploit pages, repositories and Nuclei templates are untrusted. CVE2WAF constrains model
output to a JSON schema, requires exact self-test samples, and lints the result. It cannot
guarantee that a model will ignore injected instructions. Do not treat generated rules as
trusted code without human review.

---

## Hardening checklist for operators

- [ ] Bind to `127.0.0.1` or a private interface; never expose the container port publicly
      without deciding whether the instance is open or gated.
- [ ] For a restricted instance, set both Basic auth variables and put TLS in front; for the
      public demo, accept the request-relay risk or add Cloudflare Access/rate limiting.
- [ ] Set `CVE2WAF_ALLOW_PRIVATE_TARGETS=0` on internet-facing instances.
- [ ] Keep `CVE2WAF_ALLOW_SERVER_KEYS=0` on a public instance; require per-user keys.
- [ ] Restrict outbound egress to the model provider, GitHub, NVD, Exploit-DB and the
      authorised test sites.
- [ ] Use scoped, disposable provider keys with hard spending limits.
- [ ] Set `CVE2WAF_ALLOW_SERVER_KEYS=0` if you always want per-request keys.
- [ ] Mount `runs/` on encrypted storage and restrict it to the service account.
- [ ] Back up or purge run artifacts according to your data-retention policy.
- [ ] Keep the Python dependencies and base image patched.
- [ ] Monitor logs for unexpected provider errors, target-validation failures, or repeated
      cancellations.
- [ ] Review every rule in `DetectionOnly` before enforcing it.

---

## Out of scope

- Vulnerabilities in third-party CVEs, proof-of-concept code, or target applications.
- Misconfiguration of your WAF, reverse proxy, container runtime or cloud network.
- Denial of service caused by deliberately running many concurrent analyses on an
  under-provisioned host.
- Leakage caused by using an untrusted model provider or by putting secrets in a URL.

If you are unsure whether something is in scope, report it privately and we will triage it.
