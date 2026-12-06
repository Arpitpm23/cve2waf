# ModSecurity v2.x — Rule-Writing Reference

Authoritative-enough grounding for generating Apache `mod_security2` (v2.6–v2.9) rules.
This document is original to CVE2WAF and covers public ModSecurity v2.x behaviour. It does
**not** contain or require any proprietary ruleset.

---

## 1. Execution model

ModSecurity evaluates rules in five phases:

| Phase | When | Typical use |
|---|---|---|
| 1 | Request headers | method, URI, header and IP checks |
| 2 | Request body | `ARGS`, `REQUEST_BODY`, JSON/XML inspection |
| 3 | Response headers | response header checks |
| 4 | Response body | response body checks |
| 5 | Logging | logging-only rules |

Connectors must be told to inspect request/response bodies for phases 2 and 4 to see them.
Write the phase explicitly on the rule-chain starter. Chained links inherit it.

---

## 2. SecRule anatomy

```
SecRule VARIABLES "OPERATOR" "ACTIONS"
```

- **VARIABLES** — one or more targets joined with `|`. Each target may be negated with `!`
  or excluded with `&`. Examples: `ARGS`, `ARGS:name`, `REQUEST_URI`, `REQUEST_FILENAME`,
  `REQUEST_HEADERS:User-Agent`, `REQUEST_COOKIES`, `REQUEST_BODY`, `FILES`, `XML`.
- **OPERATOR** — `@name argument`. If omitted, the default is `@rx`. Prefix the operator
  with `!` to negate it. Examples: `@rx`, `@pm`, `@pmFromFile`, `@contains`,
  `@beginsWith`, `@endsWith`, `@streq`, `@eq`, `@gt`, `@ge`, `@lt`, `@le`, `@detectSQLi`,
  `@detectXSS`, `@validateByteRange`, `@validateUrlEncoding`.
- **ACTIONS** — comma-separated metadata, transforms, flow control and the disruptive
  action. Quote values that contain spaces with single quotes.

Example:

```
SecRule ARGS:redirect "@rx ^https?://" "id:79310,phase:2,t:none,t:urlDecodeUni,t:lowercase,deny,status:406,log,msg:'Open redirect attempt',logdata:'Matched: %{MATCHED_VAR}',tag:'CVE-2024-0000'"
```

---

## 3. Useful variables

| Variable | Meaning |
|---|---|
| `REQUEST_URI` | Decoded request URI including the query string |
| `REQUEST_URI_RAW` | Raw URI as received |
| `REQUEST_FILENAME` | Path portion of the URI, query string excluded |
| `REQUEST_METHOD` | HTTP method |
| `REQUEST_BODY` | Raw request body |
| `ARGS` | Query-string and form-body arguments |
| `ARGS_NAMES` | Argument names |
| `ARGS_GET`, `ARGS_POST` | Query-string / body arguments only |
| `REQUEST_HEADERS` | All request headers |
| `REQUEST_HEADERS:Name` | One request header |
| `REQUEST_COOKIES` | All cookies |
| `REQUEST_COOKIES:name` | One cookie |
| `FILES`, `FILES_NAMES` | Uploaded file metadata |
| `XML` | Parsed XML body |
| `JSON` | Not a native v2.x collection; use `ARGS`/`REQUEST_BODY` |
| `STREAM_INPUT_BODY` | Streamed body bytes; requires stream inspection to be enabled |
| `TX` | Transaction variables, e.g. `TX.0` after `capture` |
| `MATCHED_VAR`, `MATCHED_VAR_NAME` | The value/name that matched |
| `REMOTE_ADDR`, `REQUEST_HEADERS:Host` | Connection metadata |

`STREAM_INPUT_BODY` is useful for large/raw bodies but is not populated under default
configuration. Pair it with `ARGS` or `REQUEST_BODY` so the rule still works without
`SecStreamInBodyInspection On`.

---

## 4. Operators

- `@rx PATTERN` — regular expression, PCRE. The workhorse for payload signatures.
- `@pm PHRASE1 PHRASE2` — phrase match; fast, case-insensitive, splits the argument on
  whitespace. Good for a small set of exact tokens.
- `@pmFromFile file.data` — one phrase per line. Good for a long blocklist.
- `@contains STRING` — substring search (case-insensitive in v2.x).
- `@beginsWith STRING`, `@endsWith STRING`, `@streq STRING` — anchored string checks.
- `@detectSQLi`, `@detectXSS` — built-in libinjection detectors. Useful as a supporting
  layer, but do not treat them as CVE-specific coverage.
- `@validateByteRange`, `@validateUrlEncoding`, `@validateUtf8Encoding` — anomaly-style
  checks.

Negation: `"!@rx ^/public/"` matches values that do **not** match the pattern.

---

## 5. Actions

### Metadata
- `id:79310` — unique rule id. Use the app's band `79300–79999`.
- `phase:2` — execution phase.
- `msg:'...'` — alert message.
- `tag:'CVE-2024-3400'`, `tag:'attack-rce'`, `severity:'CRITICAL'` — classification.
- `rev:1`, `ver:'1.0'` — optional rule revision.

### Transforms
- `t:none` — clear any default transform chain. Follow it with the transforms you want.
- `t:urlDecodeUni`, `t:urlDecode`, `t:htmlEntityDecode`, `t:jsDecode`, `t:cssDecode`,
  `t:base64DecodeExt`, `t:normalizePath`, `t:normalizePathWin`, `t:compressWhitespace`,
  `t:removeNulls`, `t:replaceNulls`, `t:lowercase`, `t:cmdLine`, `t:trim`.
- Transforms run left to right. Decode before normalising case/whitespace.
- `t:lowercase` is essential for keyword/token matches; without it, case changes bypass
  the rule.
- `multiMatch` re-runs the operator against the original value and each transformed value,
  not only the final one. Useful for base64-encoded payloads.

### Flow
- `chain` — AND the next rule into this one. The starter holds `id`, `phase`,
  `capture` and the disruptive action; chained links hold only their own
  targets/operator/transforms.
- `skip:N`, `skipAfter:LABEL` — advanced control flow; avoid unless necessary.
- `capture` — capture groups into `TX.0`, `TX.1`, … Use `%{TX.0}` in `logdata`.
- `setvar:'tx.foo=1'` — set a transaction variable.

### Disruptive / logging
- `deny,status:406` — the convention used by this tool. Block with HTTP 406.
- `block` — use the default disruptive action.
- `pass` — continue processing (detection-only rules).
- `log` / `nolog` — write to the audit log.
- `auditlog`, `noauditlog` — control audit logging.

---

## 6. Rule chaining and scoping

Chaining is AND logic:

```
SecRule REQUEST_FILENAME "@rx ^/api/(?:upload|import)$" \
    "id:79320,phase:2,t:none,t:normalizePath,deny,status:406,msg:'...',chain"
    SecRule REQUEST_BODY "@rx CVE_SPECIFIC_ATTACK_MARKER" \
        "t:none,t:urlDecodeUni,t:lowercase,capture,logdata:'Matched: %{TX.0}'"
```

- The **starter** carries `id`, `phase`, the disruptive action and `chain`.
- **Links** carry only their own targets/operator/transforms.
- Use a URI/path link to scope expensive body inspection to the reachable endpoints.
- Keep the URI set broad enough to cover every ingestion path. An over-narrow URI anchor
  turns false-positive scoping into a bypass.
- The rule still needs a payload/discriminator condition. Matching only the method,
  endpoint or a generic delimiter is not detection.

---

## 7. Writing the discriminator (the most important step)

A CVE rule must match the **attacker-specific artifact**, not merely the place where the
attack arrives.

Good discriminators:
- A dangerous function/keyword in a context that only exploitation produces:
  `(?:system|exec|popen|benchmark)\s*\(`.
- Path traversal / sensitive file access: `\.\./`, `%2e%2e%2f`, `/etc/passwd`.
- Command substitution or a delimiter followed by a known binary:
  `\$\{?\(`, `` ` ``, `;\s*(?:curl|wget|nc|bash|sh|python|base64)\b`.
- A CVE-specific field name, gadget class, magic token, exact path or wire-format
  sequence from the evidence.
- For deserialization: gadget-chain class names inside the serialized blob
  (`ObjectDataProvider`, `TypeConfuseDelegate`, `CommonsCollections`, `TemplatesImpl`,
  `InvokerTransformer`, …). The enveloping base64/JSON is normal traffic; the gadget is not.

Bad discriminators:
- The endpoint or HTTP method alone.
- A lone delimiter/quote/grammar token that legitimate values also contain.
- Framework routing/dispatch parameters present in every normal request.
- An attacker-controlled header that is unrelated to the root cause.
- A post-exploitation artifact (e.g. a webshell filename) instead of the payload that
  creates it.

Before writing the regex, write down one sentence: **“This rule fires only when …”**. If
that sentence names only the endpoint, method or a delimiter, you do not have a signature.

---

## 8. Regex construction

- Prefer **non-capturing groups** `(?:...)` unless you need a subgroup for `TX.N`.
  `capture` + `%{TX.0}` only needs the whole match.
- **Bound arbitrary gaps**: `.{0,200}`, `[^"']{1,100}?`, `\w{2,4}` — not bare `.*`/`.+`.
  Bounds reduce backtracking and keep the match anchored to a realistic payload.
- **Never escape a repetition brace**: `.{0,2}` is a quantifier; `.\{0,2}` matches the
  literal text `{0,2}`. This is a common non-functional-rule bug.
- Use `\s*`/`\s+` only where whitespace injection is a real evasion path, and pair it
  with `t:compressWhitespace` where appropriate.
- Anchor with `^`, `$`, `\b` when the value shape is known.
- Case: add `t:lowercase` and write the pattern in lowercase. Alternatively use inline
  `(?i:...)`, but the transform is more consistent with the rest of the rule.
- For body inspection, decode first: `t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase`.
  Add `t:base64DecodeExt,multiMatch` when the payload can ride in base64.
- For path inspection, use `t:none,t:urlDecodeUni,t:normalizePath,t:lowercase` and anchor
  on `REQUEST_FILENAME` (query string excluded) so `..` and `//` variants cannot evade.
- Do not match generic target-language grammar. A function-call shape is only a signal
  when the function name is dangerous.

---

## 9. False-positive self-test

Before shipping a rule:

1. Write 2–3 realistic **benign** values the vulnerable parameter/field can legitimately
   hold.
2. Apply the rule's transforms and match its `@rx` against them. If any benign value
   matches, tighten the discriminator.
3. Write 1–3 **attack** samples from the evidence and confirm they match.
4. State the residual false-positive risk in one line: the legitimate value that could
   plausibly still trip the rule, or “none identified”.
5. Run the rule through a syntax/lint pass and, ideally, a ModSecurity `DetectionOnly`
   replay against real traffic before enforcing.

A rule that blocks a legitimate request is a vulnerability of its own. CVE coverage is not
worth breaking a business flow.

---

## 10. CVE-specific rule shape

Default shape for a body-borne vulnerability confined to known endpoints:

```
SecRule REQUEST_FILENAME "@rx ^/(?:vulnerable|ingest|api)/(?:endpoint1|endpoint2)$" \
    "id:79330,phase:2,t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,deny,status:406,msg:'CVE-XXXX-YYYY: <class>',chain"
    SecRule ARGS|REQUEST_BODY "@rx <attacker-specific-marker>" \
        "t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase,capture,logdata:'Matched: %{TX.0}',tag:'CVE-XXXX-YYYY'"
```

If the payload can arrive on any path (headers, cookies, global parameters), drop the URI
chain and match the carrier directly.

One rule per distinct exploit family is better than one sprawling regex. Each family
gets its own CVE-specific marker.

---

## 11. Common pitfalls

- `t:none` clears transforms. If you put it after a decode transform, the earlier
  transform is discarded. Keep it first.
- A chained link must not repeat `id`, `phase` or the disruptive action.
- `ARGS` does not include raw JSON bodies on all connectors; pair it with
  `REQUEST_BODY` when the payload can be raw.
- `@pm` is case-insensitive but splits on whitespace; a phrase containing spaces becomes
  multiple tokens.
- `@pmFromFile` paths are relative to the ModSecurity rule file directory.
- A `status:406` on an otherwise-broad rule will block real users. Prefer a narrow
  discriminator over a broad endpoint block.
- Regex lookbehind support in PCRE differs from Python's `re`; a Python compile warning
  about variable-width lookbehind is not automatically a ModSecurity bug.

---

## 12. Rollout

1. Deploy with `SecRuleEngine DetectionOnly`.
2. Replay real traffic / a staging crawl and review the audit log for false positives.
3. Add targeted exclusions (`ctl:ruleRemoveTargetById=...`) only where a legitimate field
   genuinely needs to carry the pattern.
4. Switch to `SecRuleEngine On`.
5. Keep the rule id, CVE, evidence links and self-test notes in the change record.
