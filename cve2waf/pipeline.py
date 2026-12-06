"""The CVE → evidence → PoC → probe → rule pipeline."""

from __future__ import annotations

import json
import re
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl

from . import prompts, state
from .config import settings
from .evidence import (
    EvidenceItem,
    GatherResult,
    gather_evidence,
)
from .llm import LLMClient, UsageTracker
from .models import RunRequest
from .probe import ProbeOutcome, compile_execution_report, run_probe, validate_request_spec
from .reporting import write_artifacts
from .rule_tools import (
    SCOPE_ONLY_TARGETS,
    SelfTestResult,
    finalize_rule,
    parse_modsec_rules,
    run_self_test,
)
from .security import validate_outbound_url
from .utils import extract_json, iso_now

STAGES: List[Tuple[str, str]] = [
    ("preflight", "Preflight"),
    ("evidence", "Evidence collection"),
    ("brief", "PoC brief"),
    ("probe", "Live coverage probe"),
    ("mitigability", "WAF-mitigability gate"),
    ("rule", "Rule generation"),
    ("self_test", "False-positive self-test"),
    ("report", "Report & artifacts"),
]

OUTCOME_LABELS = {
    "coverage": "Coverage exists — no new rule needed",
    "rule": "Proposed ModSecurity rule",
    "not_mitigable": "Not WAF-mitigable — no rule generated",
    "error": "Run failed",
}

MAX_REPAIR_ATTEMPTS = 2


class PipelineCancelled(RuntimeError):
    pass


class PipelineError(RuntimeError):
    pass


class PipelineContext:
    def __init__(
        self,
        *,
        run_id: str,
        publish: Callable[..., None],
        cancel_event: threading.Event,
    ):
        self.run_id = run_id
        self._publish = publish
        self.cancel_event = cancel_event

    def stage(self, key: str, status: str, detail: str = "") -> None:
        title = dict(STAGES).get(key, key)
        self._publish("stage", key=key, title=title, status=status, detail=detail)

    def log(self, level: str, message: str) -> None:
        self._publish("log", level=level, message=message)

    def progress(self, value: int) -> None:
        self._publish("progress", value=max(0, min(100, int(value))))

    def emit(self, event_type: str, **data: Any) -> None:
        self._publish(event_type, **data)

    def usage(self, tracker: UsageTracker) -> None:
        self._publish(
            "usage",
            stages=[record.public() for record in tracker.records],
            totals=tracker.totals(),
        )

    def check_cancel(self) -> None:
        if self.cancel_event.is_set():
            raise PipelineCancelled("Run cancelled by the user.")


def _normalise_bool(value: Any, default: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1", "mitigable"}:
            return True
        if lowered in {"false", "no", "0", "not mitigable", "not_mitigable"}:
            return False
    return default


def ensure_rule_id(rule_text: str, rule_id: int) -> str:
    """Make sure the final rule carries the requested id, even if the model ignored it."""
    if re.search(rf"\bid:\s*'?{rule_id}'?(?=,|\s|\"|$)", rule_text):
        return rule_text
    if re.search(r"\bid:\s*'?\d+'?", rule_text):
        return re.sub(
            r"\bid:\s*'?\d+'?", f"id:{rule_id}", rule_text, count=1
        )
    lines = rule_text.splitlines()
    for index, line in enumerate(lines):
        if line.strip().startswith("SecRule "):
            quote = line.rfind('"')
            if quote != -1:
                lines[index] = line[:quote] + f",id:{rule_id}" + line[quote:]
                return "\n".join(lines)
    return rule_text


_BODY_TARGETS = {
    "ARGS",
    "ARGS_GET",
    "ARGS_POST",
    "ARGS_NAMES",
    "REQUEST_BODY",
    "XML",
    "JSON",
    "FILES",
    "FILES_NAMES",
    "FILES_SIZES",
    "MULTIPART_FILENAME",
    "MULTIPART_NAME",
}
_QUERY_TARGETS = {
    "ARGS",
    "ARGS_GET",
    "QUERY_STRING",
    "REQUEST_URI",
    "REQUEST_URI_RAW",
}
_PATH_TARGETS = {
    "REQUEST_FILENAME",
    "REQUEST_BASENAME",
    "REQUEST_URI",
    "REQUEST_URI_RAW",
    "REQUEST_LINE",
}


def _rule_targets(rule_text: str) -> set[str]:
    """Targets that carry the payload, ignoring pure chain scope conditions.

    A chain of `REQUEST_FILENAME` + `ARGS:name` scopes inspection to one endpoint, but the
    value under test is the argument. Feeding the URI to the self-test would fail every
    body-payload rule. A rule whose only conditions are path/method-based (path traversal,
    fixed exploit path) still contributes those targets.
    """
    groups: List[List[Any]] = []
    current: List[Any] = []
    for rule in parse_modsec_rules(rule_text):
        current.append(rule)
        if not rule.has_chain:
            groups.append(current)
            current = []
    if current:
        groups.append(current)

    targets: set[str] = set()
    for group in groups:
        content = [
            rule
            for rule in group
            if not all(
                target.lstrip("!&").split(":", 1)[0].strip().upper() in SCOPE_ONLY_TARGETS
                for target in rule.targets
                if target
            )
        ]
        for rule in content or group:
            for target in rule.targets:
                targets.add(target.lstrip("!&").upper())
    return targets


def _target_base(target: str) -> str:
    return target.split(":", 1)[0]


def _has_target(targets: set[str], candidates: set[str]) -> bool:
    return any(_target_base(target) in candidates for target in targets)


def _json_or_form_values(body: str) -> List[str]:
    """Extract carrier values without the JSON/form wrapper, so anchored regexes still work."""
    text = body.strip()
    if not text:
        return []
    values: List[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, str):
            if value.strip():
                values.append(value.strip())
        elif isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    if text.startswith(("{", "[")):
        try:
            walk(json.loads(text))
            if values:
                return values
        except ValueError:
            pass
    if "=" in text:
        try:
            pairs = parse_qsl(text, keep_blank_values=False)
        except ValueError:
            pairs = []
        values = [value.strip() for _, value in pairs if value.strip()]
        if values:
            return values
    return [text]


def _derive_attack_samples(
    payload: dict,
    probe_outcome: Optional[ProbeOutcome],
    rule_text: str = "",
) -> List[str]:
    samples: List[str] = []
    for value in payload.get("attack_samples") or []:
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        value = str(value).strip()
        if value and value not in samples:
            samples.append(value[:800])

    if probe_outcome and rule_text:
        targets = _rule_targets(rule_text)
        attack = probe_outcome.request_spec.get("attack_request") or {}
        model_samples = [str(value).strip() for value in (payload.get("attack_samples") or [])]

        def relevant(value: str) -> bool:
            """Keep carriers that actually contain the exploit/canary, not sibling fields."""
            low = value.lower()
            if "cve2waf_canary" in low:
                return True
            return any(
                len(marker) >= 3 and marker.lower() in low for marker in model_samples
            )

        if _has_target(targets, _BODY_TARGETS):
            for value in _json_or_form_values((attack.get("body") or "").strip()):
                if relevant(value):
                    samples.append(value[:800])

        path = (attack.get("path") or "").strip()
        if "?" in path:
            query = path.split("?", 1)[1]
            if _has_target(targets, _QUERY_TARGETS):
                if _has_target(targets, {"QUERY_STRING", "REQUEST_URI", "REQUEST_URI_RAW"}):
                    samples.append(query[:800])
                samples.extend(
                    value.strip()[:800]
                    for _, value in parse_qsl(query, keep_blank_values=False)
                    if value.strip() and relevant(value)
                )
        if _has_target(targets, {"REQUEST_FILENAME", "REQUEST_BASENAME"}):
            samples.append(path.split("?", 1)[0][:800])
        elif _has_target(targets, {"REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_LINE"}):
            samples.append(path[:800])

        for name, value in (attack.get("headers") or {}).items():
            if name.lower() in {"authorization", "cookie"}:
                continue
            header_target = f"REQUEST_HEADERS:{str(name).upper()}"
            if "REQUEST_HEADERS" in targets or header_target in targets:
                value = str(value).strip()
                if len(value) > 3 and relevant(value):
                    samples.append(value[:800])

    # Preserve order, drop duplicates and blanks.
    out: List[str] = []
    for sample in samples:
        if sample and sample not in out:
            out.append(sample)
    return out[:10]


def _merge_samples(primary: List[str], secondary: List[str]) -> List[str]:
    out = list(primary)
    for value in secondary:
        if value not in out:
            out.append(value)
    return out[:10]


def _self_test_score(result: SelfTestResult) -> int:
    return (
        int(result.passed) * 1000
        + sum(1 for item in result.attack_results if item.matched) * 20
        - sum(1 for item in result.benign_results if item.matched) * 40
        - len(result.lint_warnings)
    )


def _generate_rule_payload(
    client: LLMClient,
    *,
    cve: str,
    poc_brief: str,
    execution_report: str,
    rule_id: int,
    reference: str,
    ctx: PipelineContext,
) -> Tuple[dict, str]:
    user = prompts.rule_user(cve, poc_brief, execution_report, rule_id, reference)
    raw = client.complete(
        stage="Rule generation",
        system=prompts.RULE_SYSTEM,
        user=user,
        temperature=0.0,
        max_tokens=4096,
    )
    payload = extract_json(raw)
    if payload.get("rule") or payload.get("not_mitigable_reason"):
        return payload, raw

    ctx.log("warn", "The model did not return usable JSON; asking for a JSON-only correction.")
    retry_user = (
        user
        + "\n\nIMPORTANT: Your previous response could not be parsed. Return ONLY a single valid "
        "JSON object with the exact schema requested. Do not wrap it in markdown fences."
    )
    raw_retry = client.complete(
        stage="Rule generation (JSON retry)",
        system=prompts.RULE_SYSTEM,
        user=retry_user,
        temperature=0.0,
        max_tokens=4096,
    )
    payload = extract_json(raw_retry)
    if payload.get("rule") or payload.get("not_mitigable_reason"):
        return payload, raw_retry

    # Last resort: if the raw text already looks like a rule, accept it and let the self-test
    # flag the missing samples.
    cleaned = re.sub(r"^```.*$|^```$", "", raw_retry, flags=re.MULTILINE).strip()
    if "SecRule" in cleaned:
        return {
            "rule": cleaned,
            "benign_samples": [],
            "attack_samples": [],
            "residual_fp_risk": "unknown — the model did not return the structured self-test data",
            "discriminator": "unknown",
            "vuln_class": "unknown",
        }, raw_retry
    raise PipelineError(
        "The model did not produce a parseable rule. Try a stronger model or re-run the analysis."
    )


def _result_base(
    *,
    ctx: PipelineContext,
    request: RunRequest,
    outcome: str,
    summary: str,
    started_at: str,
    tracker: UsageTracker,
    evidence: List[EvidenceItem],
    gather: Optional[GatherResult],
    poc_brief: str,
    probe_outcome: Optional[ProbeOutcome],
    mitigability: Optional[dict],
    rule_text: str = "",
    rule_id: Optional[int] = None,
    payload: Optional[dict] = None,
    self_test: Optional[SelfTestResult] = None,
    review_required: bool = False,
) -> dict:
    label = OUTCOME_LABELS.get(outcome, outcome)
    if outcome == "rule" and review_required:
        label = "Proposed ModSecurity rule — review self-test"
    return {
        "run_id": ctx.run_id,
        "cve": request.cve,
        "outcome": outcome,
        "outcome_label": label,
        "summary": summary,
        "rule": rule_text,
        "rule_id": rule_id,
        "poc_brief": poc_brief,
        "discriminator": (payload or {}).get("discriminator", ""),
        "residual_fp_risk": (payload or {}).get("residual_fp_risk", ""),
        "benign_samples": (payload or {}).get("benign_samples", []),
        "attack_samples": (payload or {}).get("attack_samples", []),
        "self_test": self_test.public() if self_test else None,
        "review_required": review_required,
        "probe": probe_outcome.public() if probe_outcome else None,
        "mitigability": mitigability,
        "evidence": [item.public() for item in evidence],
        "evidence_counts": (gather.source_counts if gather else {}),
        "evidence_errors": (gather.errors if gather else []),
        "usage": {"stages": [record.public() for record in tracker.records], "totals": tracker.totals()},
        "provider": request.llm.provider,
        "model": request.llm.model,
        "test_site": request.test_site,
        "started_at": started_at,
        "finished_at": iso_now(),
    }


def _finish(
    *,
    ctx: PipelineContext,
    result: dict,
    evidence: List[EvidenceItem],
) -> dict:
    ctx.stage("report", "active")
    files = write_artifacts(state.run_dir(ctx.run_id), result=result, evidence=evidence)
    result["files"] = files
    ctx.stage("report", "done", f"Saved {files.get('report', 'report.md')} and artifacts")
    ctx.emit("result", result=result)
    ctx.progress(100)
    return result


def run_pipeline(request: RunRequest, ctx: PipelineContext) -> dict:
    started_at = iso_now()
    tracker = UsageTracker()
    evidence: List[EvidenceItem] = []
    gather: Optional[GatherResult] = None
    poc_brief = ""
    probe_outcome: Optional[ProbeOutcome] = None
    execution_report = ""
    mitigability: Optional[dict] = None
    payload: Dict[str, Any] = {}
    rule_text = ""
    rule_id: Optional[int] = None
    self_test: Optional[SelfTestResult] = None

    # ------------------------------------------------------------------ preflight
    ctx.stage("preflight", "active")
    ctx.progress(2)
    ctx.check_cancel()
    if request.test_site:
        try:
            validate_outbound_url(
                request.test_site,
                allow_private=settings.allow_private_targets,
                purpose="Test site",
            )
        except ValueError as exc:
            raise PipelineError(str(exc)) from exc
    try:
        client = LLMClient(request.llm, tracker)
    except Exception as exc:
        raise PipelineError(str(exc)) from exc
    ctx.log(
        "info",
        f"Preflight OK · provider={request.llm.provider} · model={request.llm.model}"
        + (f" · test site={request.test_site}" if request.test_site else " · no live test site"),
    )
    ctx.stage("preflight", "done", "Inputs validated")
    ctx.progress(5)

    # ------------------------------------------------------------------ evidence
    ctx.stage("evidence", "active")
    ctx.check_cancel()
    gather = gather_evidence(
        request.cve,
        github_token=request.github_token_value(),
        log=ctx.log,
        cancelled=lambda: ctx.cancel_event.is_set(),
    )
    ctx.check_cancel()
    evidence = gather.items
    if not evidence:
        hints = (
            "No evidence was found from NVD, GitHub, Nuclei or Exploit-DB. "
            "Check the CVE id, try adding a GitHub token for code search, or pick a CVE "
            "with public PoCs."
        )
        raise PipelineError(hints)
    counts = ", ".join(f"{key}={value}" for key, value in gather.source_counts.items())
    ctx.log("info", f"Evidence collected: {len(evidence)} item(s) · {counts}")
    ctx.emit(
        "evidence",
        items=[item.public() for item in evidence],
        counts=gather.source_counts,
        errors=gather.errors,
    )
    ctx.stage("evidence", "done", f"{len(evidence)} item(s) · {counts}")
    ctx.progress(20)

    # ------------------------------------------------------------------ PoC brief
    ctx.stage("brief", "active")
    ctx.check_cancel()
    poc_brief = client.complete(
        stage="PoC brief",
        system=prompts.POC_BRIEF_SYSTEM,
        user=prompts.poc_brief_user(
            request.cve, _compose(cve=request.cve, items=evidence)
        ),
        temperature=0.1,
        max_tokens=1200,
    )
    ctx.emit("brief", brief=poc_brief)
    ctx.usage(tracker)
    ctx.log("info", "PoC brief generated from the collected evidence.")
    ctx.stage("brief", "done", "Attacker-specific brief ready")
    ctx.progress(35)

    # ------------------------------------------------------------------ live probe
    if not request.test_site:
        ctx.stage("probe", "skipped", "No test site supplied — rule will be generated from evidence")
        ctx.progress(45)
    else:
        ctx.stage("probe", "active")
        ctx.check_cancel()
        try:
            raw_spec = client.complete(
                stage="Probe construction",
                system=prompts.TEST_REQUEST_SYSTEM,
                user=prompts.test_request_user(request.cve, poc_brief, request.test_site),
                temperature=0.0,
                max_tokens=1600,
            )
            spec = extract_json(raw_spec)
            if not spec.get("attack_request"):
                raise ValueError("The model did not return an attack_request.")
            spec = validate_request_spec(spec)
            ctx.emit("probe_spec", spec=spec)
            validate_outbound_url(
                request.test_site,
                allow_private=settings.allow_private_targets,
                purpose="Test site",
            )
            probe_outcome = run_probe(
                cve=request.cve,
                spec=spec,
                test_site=request.test_site,
                timeout=request.probe_timeout,
                blocked_status=tuple(request.blocked_status),
                blocked_markers=tuple(request.blocked_markers),
            )
            ctx.emit("probe", probe=probe_outcome.public())
            ctx.usage(tracker)
            if probe_outcome.verdict == "blocked":
                ctx.log(
                    "info",
                    f"Live probe blocked by the target: {probe_outcome.verdict_reason}",
                )
                ctx.stage("probe", "done", "Blocked — existing coverage appears to exist")
                summary = (
                    "The live PoC was blocked by the target "
                    f"({probe_outcome.verdict_reason}). Existing WAF coverage appears to handle "
                    "this CVE, so no new rule was generated. Review the baseline status in the "
                    "report: an application-level 401/403 can look like WAF coverage."
                )
                result = _result_base(
                    ctx=ctx,
                    request=request,
                    outcome="coverage",
                    summary=summary,
                    started_at=started_at,
                    tracker=tracker,
                    evidence=evidence,
                    gather=gather,
                    poc_brief=poc_brief,
                    probe_outcome=probe_outcome,
                    mitigability=None,
                )
                return _finish(ctx=ctx, result=result, evidence=evidence)
            if probe_outcome.verdict == "inconclusive":
                ctx.log("warn", probe_outcome.verdict_reason)
                ctx.stage("probe", "done", "Inconclusive — continuing to rule generation")
            elif probe_outcome.verdict == "error":
                ctx.log("warn", f"Probe could not be completed: {probe_outcome.verdict_reason}")
                ctx.stage("probe", "error", "Probe errored — continuing without a live bypass")
            else:
                ctx.log(
                    "info",
                    f"Live bypass confirmed: {probe_outcome.verdict_reason}. "
                    "The rule will be generated from the confirmed request shape.",
                )
                ctx.stage("probe", "done", "Attack succeeded — generating a rule")
                execution_report = compile_execution_report(request.cve, probe_outcome)
        except Exception as exc:
            ctx.log("warn", f"Live probe skipped: {exc}")
            ctx.stage("probe", "error", "Could not build or run the probe")
        ctx.progress(50)

    # ------------------------------------------------------------------ mitigability gate
    ctx.stage("mitigability", "active")
    ctx.check_cancel()
    try:
        raw_assessment = client.complete(
            stage="WAF-mitigability gate",
            system=prompts.MITIGABILITY_SYSTEM,
            user=prompts.mitigability_user(request.cve, poc_brief),
            temperature=0.0,
            max_tokens=700,
        )
        assessment = extract_json(raw_assessment)
        if not assessment:
            assessment = {
                "mitigable": True,
                "vuln_class": "unknown",
                "reason": "The assessment could not be parsed; defaulting to rule generation.",
                "discriminator_hint": "",
                "residual_risk": "unknown",
            }
        assessment["mitigable"] = _normalise_bool(assessment.get("mitigable"), default=True)
        mitigability = assessment
        ctx.usage(tracker)
        ctx.emit("mitigability", assessment=assessment)
        ctx.log(
            "info",
            f"WAF-mitigable: {assessment['mitigable']} "
            f"(class: {assessment.get('vuln_class', '?')}) — {assessment.get('reason', '')}",
        )
        if not assessment["mitigable"]:
            ctx.stage("mitigability", "done", "Not mitigable — no rule will be generated")
            summary = (
                f"The vulnerability class ({assessment.get('vuln_class', 'unknown')}) cannot be "
                f"safely mitigated by a signature WAF: {assessment.get('reason', '')} "
                "No rule was generated. Fix this in the application layer instead."
            )
            result = _result_base(
                ctx=ctx,
                request=request,
                outcome="not_mitigable",
                summary=summary,
                started_at=started_at,
                tracker=tracker,
                evidence=evidence,
                gather=gather,
                poc_brief=poc_brief,
                probe_outcome=probe_outcome,
                mitigability=assessment,
            )
            return _finish(ctx=ctx, result=result, evidence=evidence)
        ctx.stage("mitigability", "done", "Mitigable — proceeding to rule generation")
    except PipelineError:
        raise
    except Exception as exc:
        ctx.log("warn", f"Mitigability assessment failed ({exc}); continuing.")
        ctx.stage("mitigability", "error", "Assessment failed — continuing conservatively")
    ctx.progress(58)

    # ------------------------------------------------------------------ rule generation
    ctx.stage("rule", "active")
    ctx.check_cancel()
    if request.rule_id:
        rule_id = request.rule_id
        state.claim_rule_id(rule_id)
    else:
        rule_id = state.reserve_rule_id()
    ctx.log("info", f"Using ModSecurity rule id {rule_id}.")
    reference = prompts.load_reference()
    if not reference:
        raise PipelineError("The bundled ModSecurity v2.x reference file is missing.")
    try:
        payload, _raw = _generate_rule_payload(
            client,
            cve=request.cve,
            poc_brief=poc_brief,
            execution_report=execution_report,
            rule_id=rule_id,
            reference=reference,
            ctx=ctx,
        )
        ctx.usage(tracker)
    except PipelineError:
        raise
    except Exception as exc:
        raise PipelineError(f"Rule generation failed: {exc}") from exc

    if not payload.get("rule"):
        reason = payload.get("not_mitigable_reason") or "The model did not identify a safe discriminator."
        mitigability = {
            "mitigable": False,
            "vuln_class": payload.get("vuln_class", "unknown"),
            "reason": reason,
            "discriminator_hint": "",
            "residual_risk": payload.get("residual_fp_risk", "unknown"),
        }
        ctx.emit("mitigability", assessment=mitigability)
        ctx.stage("rule", "done", "No safe discriminator — no rule generated")
        summary = f"No rule was generated: {reason}"
        result = _result_base(
            ctx=ctx,
            request=request,
            outcome="not_mitigable",
            summary=summary,
            started_at=started_at,
            tracker=tracker,
            evidence=evidence,
            gather=gather,
            poc_brief=poc_brief,
            probe_outcome=probe_outcome,
            mitigability=mitigability,
            payload=payload,
        )
        return _finish(ctx=ctx, result=result, evidence=evidence)

    rule_text = ensure_rule_id(finalize_rule(payload["rule"]), rule_id)
    payload["rule"] = rule_text
    ctx.log("info", f"Generated {len(rule_text.splitlines())} rule line(s); running self-test.")
    ctx.stage("rule", "done", f"Rule id {rule_id}")
    ctx.progress(70)

    # ------------------------------------------------------------------ self-test + repair
    ctx.stage("self_test", "active")
    ctx.check_cancel()
    attack_samples = _derive_attack_samples(payload, probe_outcome, rule_text)
    benign_samples = [
        str(value)[:800] for value in (payload.get("benign_samples") or []) if str(value).strip()
    ]
    self_test = run_self_test(
        rule_text,
        attack_samples=attack_samples,
        benign_samples=benign_samples,
    )
    ctx.emit("self_test", self_test=self_test.public())
    ctx.usage(tracker)
    attempt = 0
    while not self_test.passed and attempt < MAX_REPAIR_ATTEMPTS:
        attempt += 1
        ctx.log(
            "warn",
            f"Self-test did not fully pass; repair attempt {attempt}/{MAX_REPAIR_ATTEMPTS}.",
        )
        ctx.check_cancel()
        try:
            raw_repair = client.complete(
                stage=f"Rule repair {attempt}",
                system=prompts.REPAIR_SYSTEM,
                user=prompts.repair_user(
                    request.cve,
                    poc_brief,
                    payload,
                    self_test.public(),
                    self_test.lint_warnings,
                    rule_id,
                    reference,
                ),
                temperature=0.0,
                max_tokens=4096,
            )
            repaired = extract_json(raw_repair)
            ctx.usage(tracker)
        except Exception as exc:
            ctx.log("warn", f"Repair attempt failed: {exc}")
            break
        if not repaired.get("rule"):
            ctx.log("warn", "Repair returned no rule; keeping the best rule so far.")
            break

        repaired_rule = ensure_rule_id(finalize_rule(repaired["rule"]), rule_id)
        repaired_attack_samples = _merge_samples(
            attack_samples,
            [str(value)[:800] for value in (repaired.get("attack_samples") or [])],
        )
        repaired_benign_samples = _merge_samples(
            benign_samples,
            [str(value)[:800] for value in (repaired.get("benign_samples") or [])],
        )
        candidate_test = run_self_test(
            repaired_rule,
            attack_samples=repaired_attack_samples,
            benign_samples=repaired_benign_samples,
        )
        ctx.emit("self_test", self_test=candidate_test.public())
        if _self_test_score(candidate_test) > _self_test_score(self_test):
            rule_text = repaired_rule
            payload = {**payload, **repaired, "rule": repaired_rule}
            attack_samples = repaired_attack_samples
            benign_samples = repaired_benign_samples
            self_test = candidate_test
        else:
            ctx.log("info", "Repair did not improve the self-test; keeping the previous rule.")
        if self_test.passed:
            break

    review_required = not self_test.passed
    if review_required:
        ctx.log(
            "warn",
            "Automated self-test still requires review. The rule is shown with its test evidence.",
        )
        ctx.stage("self_test", "error", "Review required — see benign/attack samples")
    else:
        ctx.log(
            "info",
            f"Self-test passed: {sum(1 for i in self_test.attack_results if i.matched)}/"
            f"{len(self_test.attack_results)} attack samples matched, "
            f"{sum(1 for i in self_test.benign_results if not i.matched)}/"
            f"{len(self_test.benign_results)} benign samples clean.",
        )
        ctx.stage("self_test", "done", "Attack samples matched · benign samples clean")
    ctx.progress(88)

    ctx.emit(
        "rule",
        rule=rule_text,
        rule_id=rule_id,
        discriminator=payload.get("discriminator", ""),
        residual_fp_risk=payload.get("residual_fp_risk", ""),
        self_test=self_test.public(),
        review_required=review_required,
    )

    attack_count = sum(1 for item in self_test.attack_results if item.matched)
    benign_clean = sum(1 for item in self_test.benign_results if not item.matched)
    summary = (
        f"Generated ModSecurity v2.x rule id {rule_id} for {request.cve}. "
        f"Automated self-test: {attack_count}/{len(self_test.attack_results)} attack samples "
        f"matched, {benign_clean}/{len(self_test.benign_results)} benign samples clean. "
        + (
            "Review the remaining false-positive risk before enforcing."
            if review_required
            else "The rule passed the automated self-test."
        )
    )
    result = _result_base(
        ctx=ctx,
        request=request,
        outcome="rule",
        summary=summary,
        started_at=started_at,
        tracker=tracker,
        evidence=evidence,
        gather=gather,
        poc_brief=poc_brief,
        probe_outcome=probe_outcome,
        mitigability=mitigability,
        rule_text=rule_text,
        rule_id=rule_id,
        payload=payload,
        self_test=self_test,
        review_required=review_required,
    )
    return _finish(ctx=ctx, result=result, evidence=evidence)


def _compose(*, cve: str, items: List[EvidenceItem]) -> str:
    # Local import keeps the public evidence module free of pipeline imports.
    from .evidence import compose_evidence_payload

    return compose_evidence_payload(cve, items)
