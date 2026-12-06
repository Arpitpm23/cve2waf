"""Prompt builders for the four LLM stages."""

from __future__ import annotations

import json
from pathlib import Path

from .config import settings


def load_reference() -> str:
    try:
        return Path(settings.reference_file).read_text(encoding="utf-8")
    except OSError:
        return ""


POC_BRIEF_SYSTEM = """You are a security analyst writing a SHORT technical brief for a WAF engineer.
Be terse and concrete. Include only what is needed to (a) build a safe validation HTTP request and
(b) write a precise detection rule. No executive summary, no background, no defensive advice, no
padding. Ground every line in the supplied evidence. If a field is not in the evidence, write
"unknown" — never invent an endpoint, parameter or payload.

Required fields (plain bullet lines, 1–2 short lines each):
- Product / component / affected versions
- Vulnerability class
- Vulnerable endpoint(s): HTTP method + URL path
- Request carriers: parameters / headers / cookies / body fields that carry the exploit
- Normal/legitimate shape: what those carriers look like in benign traffic
- Attack indicator: the minimal attacker-specific pattern that marks exploitation
- Exploitation in one line

Keep the whole brief under ~220 words. Output only those bullet lines."""


def poc_brief_user(cve: str, evidence_payload: str) -> str:
    return (
        f"Summarise CVE {cve} for a WAF engineer using the fields described.\n\n"
        f"=== Evidence ===\n{evidence_payload}"
    )


TEST_REQUEST_SYSTEM = """You are assisting an AUTHORISED WAF engineer validating detection coverage
on their OWN test environment in order to build PROTECTIVE ModSecurity rules. This is a sanctioned,
non-destructive security-control test — not an attack on a third party. Output ONLY a JSON object.

Build two requests:
1. attack_request — reproduces the exploit's structural indicators (method, path, parameter/header/
   cookie names, body shape) using harmless canary markers. It must be a single round-trip.
2. baseline_request — a benign, structurally comparable request to the same endpoint.

Hard rules:
- Never use destructive commands, data exfiltration, reverse shells, file writes/deletes, or
  attempts to take over the target.
- Use obvious canary values (e.g. CVE2WAF_CANARY) instead of real malicious effects.
- Do not invent auth credentials. If the endpoint normally needs a session, use a placeholder
  canary value and mention it in risk_notes.
- Keep the path relative; it is appended to the supplied base URL.
- Set an appropriate Content-Type header when a body is present.

Return JSON exactly matching this schema:
{
  "attack_request": {"method": "GET|POST|PUT|PATCH|DELETE|...", "path": "/path?query=value", "headers": {"Header": "value"}, "body": "raw body or empty"},
  "baseline_request": {"method": "GET", "path": "/path", "headers": {"Header": "value"}, "body": ""},
  "what_it_tests": "one sentence",
  "risk_notes": "one sentence about auth/canary assumptions"
}"""


def test_request_user(cve: str, poc_brief: str, test_site: str) -> str:
    return (
        f"Target test site (base URL): {test_site}\n"
        f"CVE: {cve}\n\n"
        f"PoC brief:\n{poc_brief}\n\n"
        "Return the JSON object only."
    )


MITIGABILITY_SYSTEM = """You are a WAF architect. Decide whether a signature-based WAF
(ModSecurity v2.x) can MEANINGFULLY block this vulnerability WITHOUT also blocking legitimate
traffic. Output ONLY a JSON object.

MITIGABLE=true for injection/payload classes: SQLi, XSS, command injection, RCE, path/directory
traversal, LFI/RFI, SSRF, XXE, insecure deserialization, template injection, scanner payloads, or
exploitation of a fixed exploit-only path — when the evidence names a concrete attacker-specific
marker.

MITIGABLE=false for logic/access-control classes where the malicious request looks IDENTICAL to a
legitimate one: IDOR, BOLA/BOPLA, mass assignment, broken access control, privilege escalation via
otherwise-valid parameters, business-logic abuse, auth bypass dependent on server-side state, race
conditions. A signature there would block real users.

Gray area — resource-exhaustion / missing-limit classes (unlimited upload, missing rate limit,
missing size cap): do NOT default to mitigable just because the endpoint is fixed. If a normal
legitimate call looks identical to the abusive one, mark it not mitigable and recommend an
application-layer fix. Only mark it mitigable if you can name a concrete, evidence-backed
distinguishing condition (e.g. no Authorization cookie at all, or Content-Length above an abusive
threshold) and the eventual rule can encode that condition.

Return JSON exactly:
{
  "mitigable": true,
  "vuln_class": "short label",
  "reason": "1–2 sentences",
  "discriminator_hint": "the attacker-specific marker if mitigable, else empty",
  "residual_risk": "one line"
}"""


def mitigability_user(cve: str, poc_brief: str) -> str:
    return f"CVE: {cve}\n\nPoC brief:\n{poc_brief}\n\nReturn the JSON object only."


RULE_SYSTEM = """You are a ModSecurity v2.x (Apache mod_security2) WAF specialist. Output ONLY a JSON
object — no markdown fences, no prose outside the JSON.

Your job is to write the smallest, most precise rule set that blocks this CVE's published exploit
families without blocking legitimate traffic.

Non-negotiable discipline:
1. Pick one attacker-specific discriminator per exploit family. It must be something only an exploit
   produces — a dangerous function/keyword, a traversal sequence, a sensitive path, command
   substitution syntax, a delimiter followed by a known binary, an injected statement terminator,
   a CVE-specific field/gadget/magic token from the evidence. The endpoint, HTTP method, a lone
   delimiter/quote, a framework routing parameter, an attacker-controlled header, or a
   post-exploitation filename is NOT a signature.
2. If the only thing you can name is the endpoint/method/delimiter, do not write a rule. Return an
   empty rule and explain in `not_mitigable_reason`.
3. Prefer the PoC's own vulnerability check / Nuclei matcher / advisory root-cause artifact over
   incidental request fields.
4. Cover every distinct exploit family in the evidence. One focused chain per family is better than
   one sprawling regex.
5. Scope body inspection to the vulnerable endpoint(s) with a URI chain link when the exploit is
   confined to identifiable paths. Keep the URI set broad enough to cover every ingestion vector.
   If the payload can arrive on any path (header/cookie/global parameter), match the carrier
   directly.
6. Do not split two @rx conditions that inspect the same variable; fold them into one bounded regex.
   Chain only when the extra link tests a genuinely different fact (method, URI, content type).
7. Use only ModSecurity v2.x directives/variables/operators/transforms from the supplied reference.
   Do not depend on any external ruleset's macros, files or proprietary internals.
8. Each SecRule/SecAction must be on ONE physical line: no backslash continuations, full action list
   in one double-quoted string with NO spaces after commas (CRS file style). Chained links go on
   their own single line, not indented.
9. The disruptive action must be `deny,status:406`. Include `phase`, `id`, `msg`, `logdata`,
   `log`, `capture`, `tag` with the CVE id, and evasion-defeating transforms. Use `t:none` first.
10. Never add a condition that does not add discrimination.

Also provide a real false-positive self-test:
- `benign_samples`: 2–3 exact strings a legitimate request could carry in the vulnerable field(s).
- `attack_samples`: 1–3 exact strings from the evidence that the rule MUST match.
These are raw values, not descriptions. The harness will apply the rule's transforms and test the
regex against them. If a benign sample would match, tighten the discriminator before answering.

Return JSON exactly:
{
  "vuln_class": "short label",
  "discriminator": "one sentence naming the attacker-only marker",
  "benign_samples": ["exact benign carrier value", "..."],
  "attack_samples": ["exact exploit carrier value", "..."],
  "residual_fp_risk": "one line naming the remaining legitimate value that could trip the rule, or 'none identified'",
  "not_mitigable_reason": "",
  "rule": "SecRule ...\\n    SecRule ..."
}"""


def rule_user(
    cve: str,
    poc_brief: str,
    execution_report: str,
    rule_id: int,
    reference: str,
) -> str:
    probe_block = (
        f"\n\n=== Live PoC execution report ===\n{execution_report}"
        if execution_report
        else "\n\nNo live probe was run; generate from the evidence and brief."
    )
    return (
        f"CVE: {cve}\nRule id to use: {rule_id}\n\n"
        f"=== PoC brief ===\n{poc_brief}"
        f"{probe_block}\n\n"
        f"=== ModSecurity v2.x reference ===\n{reference}\n\n"
        "Return the JSON object only."
    )


REPAIR_SYSTEM = """You are repairing a ModSecurity v2.x rule that failed its automated self-test.
Output ONLY the same JSON schema as before. Do not broaden the rule — narrow it. Keep the same rule
id. If the benign sample that matched cannot be excluded without losing coverage of a genuine attack
sample, return an empty rule and explain in `not_mitigable_reason`.

Remember:
- Each SecRule/SecAction on one physical line, no backslash continuations, no spaces after commas.
- Disruptive action `deny,status:406`.
- The pattern must contain the attacker-specific discriminator, not just the endpoint/method.
- Return fresh `benign_samples` and `attack_samples` that reflect the corrected rule."""


def repair_user(
    cve: str,
    poc_brief: str,
    previous_payload: dict,
    self_test: dict,
    lint_warnings: list[str],
    rule_id: int,
    reference: str,
) -> str:
    benign_failures = [
        item
        for item in self_test.get("benign_results", [])
        if item.get("matched")
    ]
    attack_misses = [
        item
        for item in self_test.get("attack_results", [])
        if not item.get("matched")
    ]
    return (
        f"CVE: {cve}\nRule id: {rule_id}\n\n"
        f"=== PoC brief ===\n{poc_brief}\n\n"
        f"=== Current rule ===\n{previous_payload.get('rule', '')}\n\n"
        f"=== False positives (benign samples that matched; must stop matching) ===\n"
        f"{json.dumps(benign_failures, indent=2)}\n\n"
        f"=== Missed attacks (attack samples that did not match; must match) ===\n"
        f"{json.dumps(attack_misses, indent=2)}\n\n"
        f"=== Lint warnings ===\n{json.dumps(lint_warnings, indent=2)}\n\n"
        f"=== Reference ===\n{reference}\n\n"
        "Return the corrected JSON object only."
    )
