"""Markdown report and on-disk artifacts."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .evidence import EvidenceItem, compose_evidence_payload, sources_table
from .utils import iso_now


def usage_markdown(usage: Optional[dict]) -> str:
    if not usage:
        return "_No token usage recorded._"
    rows = [
        "| Stage | Provider | Model | Prompt | Completion | Total | Cost (USD) |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for record in usage.get("stages", []):
        cost = record.get("cost_usd")
        rows.append(
            f"| {record.get('stage', '')} | {record.get('provider', '')} | "
            f"{record.get('model', '')} | {record.get('prompt_tokens', 0)} | "
            f"{record.get('completion_tokens', 0)} | {record.get('total_tokens', 0)} | "
            f"{f'${cost:.6f}' if cost is not None else 'n/a'} |"
        )
    totals = usage.get("totals", {})
    cost = totals.get("cost_usd")
    rows.append(
        f"| **Total ({totals.get('calls', 0)} calls)** | | | "
        f"**{totals.get('prompt_tokens', 0)}** | **{totals.get('completion_tokens', 0)}** | "
        f"**{totals.get('total_tokens', 0)}** | "
        f"**{f'${cost:.6f}' if cost is not None else 'n/a'}** |"
    )
    return "\n".join(rows)


def _self_test_markdown(self_test: Optional[dict]) -> str:
    if not self_test:
        return "_No self-test was run._"
    lines = [
        f"- Overall: **{'PASS' if self_test.get('passed') else 'REVIEW REQUIRED'}**",
        f"- Attack samples matched: {self_test.get('attacks_matched', 0)}/"
        f"{self_test.get('attacks_total', 0)}",
        f"- Benign samples clean: {self_test.get('benign_clean', 0)}/"
        f"{self_test.get('benign_total', 0)}",
        "",
        "### Benign samples (must NOT match)",
    ]
    for item in self_test.get("benign_results", []):
        status = "MATCHED — FALSE POSITIVE" if item.get("matched") else "clean"
        pattern = ""
        if item.get("matches"):
            pattern = " · matched " + ", ".join(
                f"line {m.get('line')} ({m.get('operator')})" for m in item["matches"]
            )
        lines.append(f"- `{item.get('sample', '')[:240]}` — **{status}**{pattern}")
    lines += ["", "### Attack samples (must match)"]
    for item in self_test.get("attack_results", []):
        status = "matched" if item.get("matched") else "MISSED"
        lines.append(f"- `{item.get('sample', '')[:240]}` — **{status}**")
    if self_test.get("lint_warnings"):
        lines += ["", "### Lint warnings"] + [
            f"- {warning}" for warning in self_test["lint_warnings"]
        ]
    if self_test.get("unsupported_transforms"):
        lines += ["", "### Transforms not simulated"] + [
            f"- `t:{name}`" for name in self_test["unsupported_transforms"]
        ]
    if self_test.get("notes"):
        lines += ["", "### Notes"] + [f"- {note}" for note in self_test["notes"]]
    return "\n".join(lines)


def build_report(result: dict, evidence: List[EvidenceItem]) -> str:
    cve = result.get("cve", "?")
    outcome = result.get("outcome", "error")
    label = result.get("outcome_label", outcome)
    lines: List[str] = [
        "# CVE2WAF Report",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| CVE | **{cve}** |",
        f"| Generated | {datetime.now(timezone.utc).isoformat()} |",
        f"| Outcome | **{label}** |",
        f"| Evidence items | {len(evidence)} |",
        f"| Model | `{result.get('model', 'n/a')}` |",
        f"| Rule id | {result.get('rule_id') or 'n/a'} |",
        f"| Test site | {result.get('test_site') or 'not supplied'} |",
        "",
        "---",
        "## 1. Summary",
        "",
        result.get("summary") or "_No summary._",
        "",
    ]

    if outcome == "rule" and result.get("rule"):
        lines += [
            "---",
            "## 2. Proposed ModSecurity v2.x rule",
            "",
            "```apache",
            result["rule"],
            "```",
            "",
            "> **Rollout:** deploy with `SecRuleEngine DetectionOnly` first, review the audit log "
            "for false positives, add targeted exclusions if needed, then switch to "
            "`SecRuleEngine On`.",
            "",
        ]
        if result.get("review_required"):
            lines += [
                "> **Review required:** the automated false-positive self-test did not fully pass. "
                "Inspect the self-test section before enforcing this rule.",
                "",
            ]
    else:
        lines += [
            "---",
            "## 2. Rule",
            "",
            f"No rule was generated. Outcome: **{label}**.",
            "",
        ]

    lines += [
        "---",
        "## 3. Automated false-positive self-test",
        "",
        _self_test_markdown(result.get("self_test")),
        "",
    ]

    lines += [
        "---",
        "## 4. Sources & evidence",
        "",
        sources_table(evidence, cve),
        "",
    ]

    lines += [
        "---",
        "## 5. PoC brief",
        "",
        result.get("poc_brief") or "_No brief._",
        "",
    ]

    probe = result.get("probe")
    if probe:
        spec = probe.get("request_spec") or {}
        attack = probe.get("attack_result") or {}
        baseline = probe.get("baseline_result") or {}
        lines += [
            "---",
            "## 6. Live PoC validation",
            "",
            f"- Test site: {probe.get('test_site')}",
            f"- Verdict: **{str(probe.get('verdict', '?')).upper()}** "
            f"({probe.get('verdict_reason', '')})",
            f"- Baseline blocked too: {probe.get('baseline_blocked')}",
            "",
            "### Attack request",
            f"- {attack.get('method', '?')} {attack.get('url', '?')} → "
            f"status {attack.get('status_code', attack.get('error', 'n/a'))}",
            "```json",
            json.dumps(spec.get("attack_request", {}), indent=2),
            "```",
        ]
        if spec.get("baseline_request"):
            lines += [
                "### Baseline request",
                f"- {baseline.get('method', '?')} {baseline.get('url', '?')} → "
                f"status {baseline.get('status_code', baseline.get('error', 'n/a'))}",
                "```json",
                json.dumps(spec.get("baseline_request", {}), indent=2),
                "```",
            ]
        lines += [
            "### Response snippet",
            "```",
            (attack.get("body_snippet") or "")[:1200],
            "```",
            "",
        ]

    mitigability = result.get("mitigability")
    if mitigability:
        lines += [
            "---",
            "## 7. WAF-mitigability assessment",
            "",
            f"- Mitigable: **{mitigability.get('mitigable')}**",
            f"- Class: {mitigability.get('vuln_class', 'n/a')}",
            f"- Reason: {mitigability.get('reason', 'n/a')}",
            f"- Residual risk: {mitigability.get('residual_risk', 'n/a')}",
            "",
        ]

    lines += [
        "---",
        "## 8. Token usage",
        "",
        usage_markdown(result.get("usage")),
        "",
        "---",
        "## Appendix: evidence detail (truncated)",
        "",
    ]
    for index, item in enumerate(evidence, 1):
        lines += [
            f"### [{index}] {item.source} — {item.title}",
            f"URL: {item.url}",
            "```",
            (item.content or "")[:1500],
            "```",
            "",
        ]
    return "\n".join(lines)


def write_artifacts(
    run_dir: Path,
    *,
    result: dict,
    evidence: List[EvidenceItem],
) -> Dict[str, str]:
    run_dir.mkdir(parents=True, exist_ok=True)
    report = build_report(result, evidence)
    report_path = run_dir / "report.md"
    report_path.write_text(report, encoding="utf-8")

    evidence_path = run_dir / "evidence.txt"
    evidence_path.write_text(
        compose_evidence_payload(result.get("cve", "?"), evidence), encoding="utf-8"
    )

    files = {"report": report_path.name, "evidence": evidence_path.name}

    if result.get("rule"):
        rule_path = run_dir / "rule.conf"
        rule_path.write_text(result["rule"].strip() + "\n", encoding="utf-8")
        files["rule"] = rule_path.name

    if result.get("probe"):
        probe_path = run_dir / "probe.json"
        probe_path.write_text(json.dumps(result["probe"], indent=2), encoding="utf-8")
        files["probe"] = probe_path.name

    # Include every artifact name in result.json before it is written. The browser uses this
    # map when a completed run is loaded from disk, not from the live SSE result.
    files["result"] = "result.json"
    files["meta"] = "meta.json"
    public_result = {key: value for key, value in result.items() if key != "report_markdown"}
    public_result["files"] = files
    result_path = run_dir / "result.json"
    result_path.write_text(
        json.dumps(public_result, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )

    meta = {
        "run_id": run_dir.name,
        "cve": result.get("cve"),
        "outcome": result.get("outcome"),
        "outcome_label": result.get("outcome_label"),
        "created_at": result.get("started_at"),
        "finished_at": result.get("finished_at") or iso_now(),
        "model": result.get("model"),
        "provider": result.get("provider"),
        "test_site": result.get("test_site"),
        "rule_id": result.get("rule_id"),
        "tokens": (result.get("usage") or {}).get("totals", {}).get("total_tokens", 0),
        "review_required": result.get("review_required", False),
    }
    meta_path = run_dir / "meta.json"
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    files["meta"] = meta_path.name
    return files
