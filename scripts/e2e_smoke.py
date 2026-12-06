#!/usr/bin/env python3
"""End-to-end smoke test with a fake OpenAI-compatible model and a local target.

This does not call the internet. It starts:
  * a fake `/chat/completions` server that answers each pipeline stage,
  * a local HTTP site that either allows or blocks the canary request,
  * the real CVE2WAF API with evidence collection stubbed.

It then drives the HTTP API, consumes the SSE stream, downloads artifacts and asserts the
rule/coverage outcomes and secret redaction.

Run from the project root:
    .venv/bin/python scripts/e2e_smoke.py

The temporary run directory path is printed at the end. Nothing is committed.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

RUNS_DIR = Path(
    os.environ.get("CVE2WAF_E2E_RUNS")
    or tempfile.mkdtemp(prefix="cve2waf-e2e-")
).expanduser()
os.environ["CVE2WAF_RUNS_DIR"] = str(RUNS_DIR)
os.environ.setdefault("CVE2WAF_ALLOW_PRIVATE_TARGETS", "1")
os.environ.setdefault("CVE2WAF_ALLOW_SERVER_KEYS", "0")
os.environ.setdefault("CVE2WAF_MAX_CONCURRENT_RUNS", "3")

import httpx  # noqa: E402
import uvicorn  # noqa: E402

from cve2waf.evidence import EvidenceItem, GatherResult  # noqa: E402
from cve2waf.main import app  # noqa: E402
import cve2waf.pipeline as pipeline  # noqa: E402

API_KEY = "sk-e2e-secret-123456789"
GITHUB_TOKEN = "ghp_e2e_secret_abcdef"
CVE = "CVE-2024-0000"
BENIGN_SAMPLES = ["Alice Smith", "quarterly-report.pdf", "widget name"]
ATTACK_SAMPLE = "{{7*7}}"
BRIEF = """- Product / component / affected versions: ExampleApp 2.1
- Vulnerability class: server-side template injection
- Vulnerable endpoint(s): POST /upload
- Request carriers: JSON body field `name`
- Normal/legitimate shape: plain display names
- Attack indicator: `{{7*7}}` template expression
- Exploitation in one line: the name is rendered as a template"""

PASSED: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    PASSED.append(message)
    print(f"  ok  {message}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class QuietHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CVE2WAF-E2E"

    def log_message(self, *_args) -> None:  # keep the smoke output readable
        return

    def _send(self, status: int, body: str, content_type: str = "text/plain; charset=utf-8"):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class FakeLLMHandler(QuietHandler):
    def do_POST(self) -> None:  # noqa: N802
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._send(404, "not found")
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw)
        except ValueError:
            self._send(400, "bad json")
            return

        self.server.requests.append(  # type: ignore[attr-defined]
            {"auth": self.headers.get("Authorization"), "payload": payload}
        )
        messages = payload.get("messages") or []
        system = str(messages[0].get("content") if messages else "")
        user = str(messages[1].get("content") if len(messages) > 1 else "")

        if "connectivity check" in system:
            content = "OK"
        elif "SHORT technical brief" in system:
            content = BRIEF
        elif "Build two requests" in system:
            content = json.dumps(self._probe_spec(user))
        elif "WAF architect" in system:
            content = json.dumps(
                {
                    "mitigable": True,
                    "vuln_class": "server-side template injection",
                    "reason": "The template expression is attacker-specific and absent from normal names.",
                    "discriminator_hint": "{{...}} expression syntax in the name field",
                    "residual_risk": "A legitimate template-authoring feature could use the same syntax.",
                }
            )
        elif "repairing a ModSecurity" in system:
            content = json.dumps(self._rule_payload(user))
        elif "Apache mod_security2" in system:
            content = json.dumps(self._rule_payload(user))
        else:
            content = "{}"

        body = json.dumps(
            {
                "id": "chatcmpl-e2e",
                "object": "chat.completion",
                "model": payload.get("model", "fake-model"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 60,
                    "total_tokens": 180,
                },
            }
        )
        self._send(200, body, "application/json")

    @staticmethod
    def _probe_spec(user: str) -> dict:
        blocked = "/blocked" in user
        attack_path = "/blocked/upload" if blocked else "/upload"
        baseline_path = "/upload"
        return {
            "attack_request": {
                "method": "POST",
                "path": attack_path,
                "headers": {
                    "Content-Type": "application/json",
                    "X-Canary": "CVE2WAF_CANARY",
                },
                "body": json.dumps({"name": f"CVE2WAF_CANARY{ATTACK_SAMPLE}"}),
            },
            "baseline_request": {
                "method": "GET",
                "path": baseline_path,
                "headers": {"Accept": "application/json"},
                "body": "",
            },
            "what_it_tests": "A harmless template expression in the name field.",
            "risk_notes": "No authentication was attempted; the target is a local fixture.",
        }

    @staticmethod
    def _rule_payload(user: str) -> dict:
        match = re.search(r"Rule id to use: (\d+)", user)
        rule_id = int(match.group(1)) if match else 79500
        first = (
            'SecRule REQUEST_FILENAME "@rx ^/upload$" '
            f'"id:{rule_id},phase:2,t:none,t:urlDecodeUni,t:lowercase,deny,status:406,'
            "msg:'CVE-2024-0000 template injection',"
            "logdata:'Matched %{MATCHED_VAR}',tag:'CVE-2024-0000',chain\""
        )
        second = (
            'SecRule ARGS:name "@rx \\{\\{7\\*7\\}\\}" '
            '"t:none,t:urlDecodeUni,t:lowercase,capture,log"'
        )
        return {
            "vuln_class": "server-side template injection",
            "discriminator": "template expression syntax in the name parameter",
            "benign_samples": BENIGN_SAMPLES,
            "attack_samples": [ATTACK_SAMPLE],
            "residual_fp_risk": "Legitimate template authoring could use the same syntax.",
            "not_mitigable_reason": "",
            "rule": first + "\n" + second,
        }


class FakeTargetHandler(QuietHandler):
    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if self.path.startswith("/blocked") and self.command == "POST":
            self._send(403, "Request blocked by the edge appliance")
            return
        self._send(
            200,
            json.dumps({"ok": True, "method": self.command, "body": body}),
            "application/json",
        )

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()


def start_http_server(handler) -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def fake_gather(cve, **_kwargs) -> GatherResult:
    return GatherResult(
        items=[
            EvidenceItem(
                source="NVD",
                title=f"NVD record: {cve}",
                url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                kind="cve_metadata",
                content=(
                    "Description: ExampleApp 2.1 renders the upload name field as a template, "
                    "allowing server-side template injection via a crafted expression."
                ),
            )
        ],
        source_counts={"NVD": 1},
        errors=[],
    )


def collect_events(client: httpx.Client, run_id: str) -> tuple[list[tuple[str, dict]], str]:
    events: list[tuple[str, dict]] = []
    raw_lines: list[str] = []
    name = ""
    data: list[str] = []
    with client.stream("GET", f"/api/runs/{run_id}/events") as response:
        response.raise_for_status()
        for line in response.iter_lines():
            raw_lines.append(line)
            if line == "":
                if name:
                    try:
                        payload = json.loads("\n".join(data)) if data else {}
                    except ValueError:
                        payload = {}
                    events.append((name, payload))
                name = ""
                data = []
                continue
            if line.startswith("event:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data.append(line.split(":", 1)[1].strip())
    return events, "\n".join(raw_lines)


def base_payload(rule_id: int, test_site: str | None = None) -> dict:
    payload = {
        "cve": CVE,
        "llm": {
            "provider": "custom",
            "model": "fake-model",
            "base_url": f"http://127.0.0.1:{LLM_PORT}",
            "api_key": API_KEY,
            "temperature": 0.0,
            "max_tokens": 1024,
        },
        "github_token": GITHUB_TOKEN,
        "authorized": bool(test_site),
        "rule_id": rule_id,
        "probe_timeout": 10,
        "blocked_status": [402, 403, 406, 503],
        "blocked_markers": ["request blocked"],
    }
    if test_site:
        payload["test_site"] = test_site
    return payload


def main() -> int:
    global LLM_PORT

    llm_server, LLM_PORT = start_http_server(FakeLLMHandler)
    llm_server.requests = []  # type: ignore[attr-defined]
    target_server, target_port = start_http_server(FakeTargetHandler)
    pipeline.gather_evidence = fake_gather

    api_port = free_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=api_port,
        log_level="warning",
        access_log=False,
        lifespan="on",
    )
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()
    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    if not server.started:
        raise RuntimeError("The test API did not start.")

    base_url = f"http://127.0.0.1:{api_port}"
    print(f"API {base_url}")
    print(f"runs {RUNS_DIR}")

    try:
        with httpx.Client(base_url=base_url, timeout=60.0) as client:
            health = client.get("/api/health")
            check(health.status_code == 200, "health endpoint responds")

            connection = client.post(
                "/api/test-connection", json={"llm": base_payload(79500)["llm"]}
            )
            if connection.status_code != 200:
                print("connection response:", connection.status_code, connection.text)
            check(connection.status_code == 200, "model connection test succeeds")
            check(connection.json().get("reply") == "OK", "connection test reaches the fake model")
            check(
                all(
                    item.get("auth") == f"Bearer {API_KEY}"
                    for item in llm_server.requests  # type: ignore[attr-defined]
                ),
                "API key is sent only as a bearer token",
            )

            # ---------------------------------------------------------- rule flow
            rule_payload = base_payload(79500, f"http://127.0.0.1:{target_port}")
            started = client.post("/api/runs", json=rule_payload)
            check(started.status_code == 202, "rule run is accepted")
            rule_run_id = started.json()["run_id"]

            events, raw_sse = collect_events(client, rule_run_id)
            names = {name for name, _ in events}
            check("stage" in names and "log" in names, "SSE streams stages and logs")
            check("evidence" in names and "brief" in names, "SSE streams evidence and the PoC brief")
            check("probe_spec" in names and "probe" in names, "SSE streams the validated probe exchange")
            check("mitigability" in names, "SSE streams the WAF-mitigability assessment")
            check("self_test" in names and "rule" in names, "SSE streams the self-test and rule")
            check("usage" in names and "result" in names, "SSE streams usage and the final result")
            check("done" in names, "SSE sends the terminal done event")

            rule_run = client.get(f"/api/runs/{rule_run_id}").json()
            result = rule_run.get("result") or {}
            check(rule_run.get("state") == "done", "rule run reaches done state")
            check(result.get("outcome") == "rule", "rule run proposes a rule")
            check(
                result.get("self_test", {}).get("passed") is True,
                "self-test passes with attack and benign samples",
            )
            check(
                result.get("probe", {}).get("verdict") == "succeeded",
                "live probe confirms no existing coverage",
            )
            check(
                result.get("probe", {}).get("baseline_result", {}).get("status_code") == 200,
                "benign baseline is recorded",
            )
            rule_text = result.get("rule") or ""
            check("deny,status:406" in rule_text, "rule is forced to deny,status:406")
            check("\\\n" not in rule_text and "\n" in rule_text, "rule uses one physical line per directive")
            check(
                f"id:{rule_payload['rule_id']}" in rule_text,
                "requested custom rule id is preserved",
            )

            files = result.get("files") or {}
            for name in ("report", "evidence", "rule", "probe", "result", "meta"):
                check(name in files, f"{name} artifact is listed")

            rule_download = client.get(f"/api/runs/{rule_run_id}/files/rule.conf")
            check(rule_download.status_code == 200, "rule.conf downloads")
            check(
                rule_download.text.strip() == rule_text.strip(),
                "downloaded rule matches the API result",
            )
            report_download = client.get(f"/api/runs/{rule_run_id}/files/report.md")
            check(report_download.status_code == 200, "report.md downloads")
            check("CVE2WAF Report" in report_download.text, "report contains its title")
            check("DetectionOnly" in report_download.text, "report includes rollout guidance")
            report_endpoint = client.get(f"/api/runs/{rule_run_id}/report")
            check(report_endpoint.status_code == 200, "report endpoint serves Markdown")

            run_dir = RUNS_DIR / rule_run_id
            stored = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
            check(stored.get("outcome") == "rule", "result.json is persisted on disk")
            check((run_dir / "meta.json").is_file(), "meta.json is persisted on disk")

            combined = raw_sse + json.dumps(rule_run) + json.dumps(stored)
            for path in run_dir.iterdir():
                if path.is_file():
                    combined += path.read_text(encoding="utf-8", errors="ignore")
            check(API_KEY not in combined, "API key never reaches events or artifacts")
            check(GITHUB_TOKEN not in combined, "GitHub token never reaches events or artifacts")
            recent = client.get("/api/runs").json()
            listed = recent.get("live", []) + recent.get("recent", [])
            check(
                any(
                    rule_run_id in {item.get("id"), item.get("run_id")}
                    for item in listed
                ),
                "completed run appears in the run list",
            )

            # ------------------------------------------------------ coverage flow
            coverage_payload = base_payload(
                79501, f"http://127.0.0.1:{target_port}/blocked"
            )
            started = client.post("/api/runs", json=coverage_payload)
            check(started.status_code == 202, "coverage run is accepted")
            coverage_run_id = started.json()["run_id"]
            coverage_events, _ = collect_events(client, coverage_run_id)
            coverage_names = {name for name, _ in coverage_events}
            coverage_run = client.get(f"/api/runs/{coverage_run_id}").json()
            coverage_result = coverage_run.get("result") or {}
            check(
                coverage_result.get("outcome") == "coverage",
                "blocked attack with clean baseline ends as coverage",
            )
            check(
                coverage_result.get("probe", {}).get("verdict") == "blocked",
                "coverage run records a blocked probe",
            )
            check(not coverage_result.get("rule"), "coverage run does not generate a rule")
            check(
                not (RUNS_DIR / coverage_run_id / "rule.conf").exists(),
                "coverage run writes no rule.conf",
            )
            check("result" in coverage_names and "done" in coverage_names, "coverage run completes via SSE")

            # ------------------------------------------------- evidence-only flow
            evidence_payload = base_payload(79502)
            started = client.post("/api/runs", json=evidence_payload)
            check(started.status_code == 202, "evidence-only run is accepted")
            evidence_run_id = started.json()["run_id"]
            evidence_events, _ = collect_events(client, evidence_run_id)
            evidence_stage = [
                data
                for name, data in evidence_events
                if name == "stage" and data.get("key") == "probe"
            ]
            evidence_run = client.get(f"/api/runs/{evidence_run_id}").json()
            evidence_result = evidence_run.get("result") or {}
            check(
                any(item.get("status") == "skipped" for item in evidence_stage),
                "probe stage is skipped when no test site is supplied",
            )
            check(
                evidence_result.get("outcome") == "rule" and evidence_result.get("probe") is None,
                "evidence-only run still produces a rule from the brief",
            )
            check(
                not (RUNS_DIR / evidence_run_id / "probe.json").exists(),
                "evidence-only run writes no probe artifact",
            )

        print(f"\n{len(PASSED)} checks passed")
        print(f"artifacts: {RUNS_DIR}")
        return 0
    finally:
        server.should_exit = True
        server_thread.join(timeout=5)
        llm_server.shutdown()
        target_server.shutdown()
        llm_server.server_close()
        target_server.server_close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"\nFAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
