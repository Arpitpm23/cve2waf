"""Live WAF probe execution and response classification."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

import requests

DEFAULT_BLOCKED_STATUS = (402, 403, 406, 503)
DEFAULT_BLOCKED_MARKERS = (
    "blocked",
    "open rusty",
    "access denied",
    "request rejected",
)

ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
HEADERS_TO_DROP = {"host", "content-length", "transfer-encoding", "connection"}
SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-api-key",
}
MAX_PATH_CHARS = 4096
MAX_BODY_CHARS = 65536
MAX_RESPONSE_CHARS = 6000

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
)
BROWSER_HEADERS = {
    "Accept-Language": "en-GB,en;q=0.9",
    "Upgrade-Insecure-Requests": "1",
    "User-Agent": USER_AGENT,
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
        "image/webp,image/apng,*/*;q=0.8"
    ),
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-User": "?1",
    "Sec-Fetch-Dest": "document",
    "Sec-Ch-Ua": '"Not-A.Brand";v="24", "Chromium";v="146"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"macOS"',
    "Accept-Encoding": "gzip, deflate, br",
}


class ProbeSpecError(ValueError):
    pass


@dataclass
class ProbeOutcome:
    test_site: str
    request_spec: Dict[str, Any]
    baseline_result: Optional[Dict[str, Any]]
    attack_result: Dict[str, Any]
    verdict: str  # blocked | succeeded | inconclusive | error
    verdict_reason: str
    baseline_blocked: bool = False

    def public(self) -> dict:
        return {
            "test_site": self.test_site,
            "request_spec": _public_request_spec(self.request_spec),
            "baseline_result": _public_result(self.baseline_result),
            "attack_result": _public_result(self.attack_result),
            "verdict": self.verdict,
            "verdict_reason": self.verdict_reason,
            "baseline_blocked": self.baseline_blocked,
        }


def _mask_headers(headers: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    masked = {}
    for name, value in (headers or {}).items():
        if str(name).lower() in SENSITIVE_HEADERS:
            masked[name] = "***REDACTED***"
        else:
            masked[name] = value
    return masked


def _public_request_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
    public = dict(spec)
    for key in ("attack_request", "baseline_request"):
        request = spec.get(key)
        if isinstance(request, dict):
            public[key] = {**request, "headers": _mask_headers(request.get("headers"))}
    return public


def _public_result(result: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if result is None:
        return None
    return {
        "ok": result.get("ok"),
        "url": result.get("url"),
        "method": result.get("method"),
        "status_code": result.get("status_code"),
        "response_headers": _mask_headers(result.get("response_headers")),
        "body_snippet": result.get("body_snippet") or "",
        "error": result.get("error"),
    }


def build_url(base_url: str, path: str) -> str:
    return base_url.rstrip("/") + "/" + path.lstrip("/")


def validate_request_spec(spec: Any) -> Dict[str, Any]:
    if not isinstance(spec, dict):
        raise ProbeSpecError("Probe spec must be a JSON object.")
    attack = spec.get("attack_request")
    if not isinstance(attack, dict):
        raise ProbeSpecError("Probe spec is missing attack_request.")

    def clean_request(raw: Any, label: str) -> Dict[str, Any]:
        if not isinstance(raw, dict):
            raise ProbeSpecError(f"{label} must be an object.")
        method = str(raw.get("method") or "GET").upper().strip()
        if method not in ALLOWED_METHODS:
            raise ProbeSpecError(f"{label} uses an unsupported method: {method}")
        path = str(raw.get("path") or "/").strip()
        if not path.startswith("/"):
            raise ProbeSpecError(f"{label} path must start with '/'. Absolute URLs are not allowed.")
        if len(path) > MAX_PATH_CHARS:
            raise ProbeSpecError(f"{label} path is too long.")
        if "\r" in path or "\n" in path:
            raise ProbeSpecError(f"{label} path contains a newline.")
        headers_raw = raw.get("headers") or {}
        if not isinstance(headers_raw, dict):
            raise ProbeSpecError(f"{label} headers must be an object.")
        headers: Dict[str, str] = {}
        header_name_re = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
        for name, value in headers_raw.items():
            name = str(name).strip()
            value = str(value)
            if not name or not header_name_re.fullmatch(name):
                raise ProbeSpecError(f"{label} has an invalid header name.")
            if name.lower() in HEADERS_TO_DROP:
                continue
            if "\r" in value or "\n" in value:
                raise ProbeSpecError(f"{label} header '{name}' contains a newline.")
            headers[name] = value[:4096]
        body = raw.get("body")
        if body is None:
            body = ""
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        body = str(body)
        if len(body) > MAX_BODY_CHARS:
            raise ProbeSpecError(f"{label} body is too large.")
        return {"method": method, "path": path, "headers": headers, "body": body}

    cleaned = {
        "attack_request": clean_request(attack, "attack_request"),
        "what_it_tests": str(spec.get("what_it_tests") or "")[:500],
        "risk_notes": str(spec.get("risk_notes") or "")[:500],
    }
    if spec.get("baseline_request"):
        cleaned["baseline_request"] = clean_request(spec["baseline_request"], "baseline_request")
    return cleaned


def execute_request(
    base_url: str, request_spec: Dict[str, Any], timeout: int = 20
) -> Dict[str, Any]:
    method = request_spec["method"]
    url = build_url(base_url, request_spec["path"])
    headers = dict(BROWSER_HEADERS)
    headers.update(request_spec.get("headers") or {})
    body = request_spec.get("body") or None
    try:
        response = requests.request(
            method,
            url,
            headers=headers,
            data=body.encode("utf-8") if body else None,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
        raw = b""
        try:
            for chunk in response.iter_content(chunk_size=8192):
                raw += chunk
                if len(raw) >= 65536:
                    break
        finally:
            response.close()
        encoding = response.encoding or "utf-8"
        text = raw.decode(encoding, errors="replace")
        return {
            "ok": True,
            "url": url,
            "method": method,
            "status_code": response.status_code,
            "response_headers": dict(response.headers),
            "body_snippet": text[:MAX_RESPONSE_CHARS],
        }
    except Exception as exc:
        return {"ok": False, "url": url, "method": method, "error": str(exc)}


def _response_blob(result: Dict[str, Any]) -> str:
    return " ".join(
        [
            result.get("body_snippet", "") or "",
            " ".join(
                f"{key}: {value}"
                for key, value in (result.get("response_headers") or {}).items()
            ),
        ]
    ).lower()


def classify_single(
    result: Dict[str, Any],
    blocked_status: Tuple[int, ...] = DEFAULT_BLOCKED_STATUS,
    blocked_markers: Tuple[str, ...] = DEFAULT_BLOCKED_MARKERS,
) -> Tuple[bool, str, list[str]]:
    if not result.get("ok"):
        return False, f"request failed: {result.get('error')}", []
    status = result.get("status_code")
    blob = _response_blob(result)
    markers = [marker for marker in blocked_markers if marker.lower() in blob]
    if status in blocked_status:
        reason = f"status {status} is in the blocked set {list(blocked_status)}"
        if markers:
            reason += f"; markers: {markers}"
        return True, reason, markers
    if markers:
        return True, f"status {status}, but blocked markers were present: {markers}", markers
    return False, f"status {status}, no block indicators found", []


def classify_probe(
    attack: Dict[str, Any],
    baseline: Optional[Dict[str, Any]],
    blocked_status: Tuple[int, ...] = DEFAULT_BLOCKED_STATUS,
    blocked_markers: Tuple[str, ...] = DEFAULT_BLOCKED_MARKERS,
) -> Tuple[str, str, bool]:
    if not attack.get("ok"):
        return "error", f"attack request failed: {attack.get('error')}", False
    attack_blocked, attack_reason, _ = classify_single(attack, blocked_status, blocked_markers)
    if not attack_blocked:
        return "succeeded", attack_reason, False

    if baseline is None:
        return (
            "inconclusive",
            f"attack was blocked ({attack_reason}), but no benign baseline request was executed. "
            "Without a clean baseline the block cannot be attributed to CVE-specific coverage.",
            False,
        )
    if not baseline.get("ok"):
        return (
            "inconclusive",
            f"attack was blocked ({attack_reason}), but the benign baseline request failed "
            f"({baseline.get('error', 'unknown error')}). The block cannot be attributed to "
            "CVE-specific coverage.",
            False,
        )

    baseline_blocked, baseline_reason, _ = classify_single(
        baseline, blocked_status, blocked_markers
    )
    if baseline_blocked:
        return (
            "inconclusive",
            f"attack was blocked ({attack_reason}), but the benign baseline was also blocked "
            f"({baseline_reason}). This may be auth, a network appliance, or a WAF challenge — "
            "not proof of CVE-specific coverage.",
            True,
        )
    return "blocked", attack_reason, baseline_blocked


def run_probe(
    *,
    cve: str,
    spec: Dict[str, Any],
    test_site: str,
    timeout: int = 20,
    blocked_status: Tuple[int, ...] = DEFAULT_BLOCKED_STATUS,
    blocked_markers: Tuple[str, ...] = DEFAULT_BLOCKED_MARKERS,
) -> ProbeOutcome:
    cleaned = validate_request_spec(spec)
    baseline_result = (
        execute_request(test_site, cleaned["baseline_request"], timeout)
        if cleaned.get("baseline_request")
        else None
    )
    attack_result = execute_request(test_site, cleaned["attack_request"], timeout)
    verdict, reason, baseline_blocked = classify_probe(
        attack_result, baseline_result, blocked_status, blocked_markers
    )
    return ProbeOutcome(
        test_site=test_site,
        request_spec=cleaned,
        baseline_result=baseline_result,
        attack_result=attack_result,
        verdict=verdict,
        verdict_reason=reason,
        baseline_blocked=baseline_blocked,
    )


def compile_execution_report(cve: str, outcome: ProbeOutcome) -> str:
    spec = outcome.request_spec
    attack = outcome.attack_result
    baseline = outcome.baseline_result
    lines = [
        f"# PoC Execution Report — {cve}",
        f"Test site: {outcome.test_site}",
        f"Verdict: **{outcome.verdict.upper()}** ({outcome.verdict_reason})",
        "",
        f"What it tests: {spec.get('what_it_tests') or 'n/a'}",
        "",
        "## Attack request",
        f"- Method/URL: {attack.get('method')} {attack.get('url')}",
        f"- Status: {attack.get('status_code', attack.get('error', 'n/a'))}",
        f"- Headers: {json.dumps(_mask_headers(spec['attack_request'].get('headers')))}",
        f"- Body: {spec['attack_request'].get('body') or '(empty)'}",
        f"- Response snippet: {(attack.get('body_snippet') or '')[:600]}",
    ]
    if baseline:
        lines += [
            "",
            "## Baseline (benign) request",
            f"- Method/URL: {baseline.get('method')} {baseline.get('url')}",
            f"- Status: {baseline.get('status_code', baseline.get('error', 'n/a'))}",
            f"- Body: {spec.get('baseline_request', {}).get('body') or '(empty)'}",
        ]
    if spec.get("risk_notes"):
        lines += ["", f"Probe notes: {spec['risk_notes']}"]
    return "\n".join(lines)
