"""In-memory job manager with replayable SSE event streams.

Jobs are intentionally ephemeral: the authoritative record of a finished run is the
artifact directory written under `runs/<run_id>/`. The in-memory job exists so the browser
can watch progress live, reconnect using `Last-Event-ID`, and cancel a run.
"""

from __future__ import annotations

import threading
import traceback
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import settings
from .models import RunRequest
from .pipeline import PipelineContext, PipelineCancelled, run_pipeline
from .security import redact_secrets
from .utils import iso_now
from . import state

TERMINAL_STATES = {"done", "error", "cancelled"}


@dataclass
class Job:
    id: str
    cve: str
    public_request: dict
    state: str = "queued"
    created_at: str = field(default_factory=iso_now)
    updated_at: str = field(default_factory=iso_now)
    events: List[dict] = field(default_factory=list)
    result: Optional[dict] = None
    error: Optional[str] = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    condition: threading.Condition = field(default_factory=threading.Condition)
    thread: Optional[threading.Thread] = None
    _seq: int = 0

    # Secrets are kept only for redaction and never serialised.
    _redactions: List[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "id": self.id,
            "cve": self.cve,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "outcome": (self.result or {}).get("outcome"),
            "outcome_label": (self.result or {}).get("outcome_label"),
            "model": (self.result or {}).get("model") or self.public_request.get("llm", {}).get("model"),
            "provider": (self.result or {}).get("provider") or self.public_request.get("llm", {}).get("provider"),
            "test_site": self.public_request.get("test_site"),
            "error": self.error,
        }


class JobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, Job] = {}
        self._order: List[str] = []

    # ------------------------------------------------------------------ creation
    def create(self, request: RunRequest) -> Job:
        job = Job(
            id=state.new_run_id(request.cve),
            cve=request.cve,
            public_request=request.public(),
        )
        job._redactions = [
            value
            for value in (request.llm.api_key_value(), request.github_token_value())
            if value
        ]
        with self._lock:
            self._jobs[job.id] = job
            self._order.append(job.id)
            self._prune()

        job.thread = threading.Thread(
            target=self._run, args=(job, request), name=f"cve2waf-{job.id}", daemon=True
        )
        job.thread.start()
        return job

    def _prune(self) -> None:
        overflow = len(self._order) - settings.max_jobs_in_memory
        if overflow <= 0:
            return
        for job_id in list(self._order):
            if overflow <= 0:
                break
            job = self._jobs.get(job_id)
            if job is None:
                self._order.remove(job_id)
                continue
            if job.state in TERMINAL_STATES:
                self._jobs.pop(job_id, None)
                self._order.remove(job_id)
                overflow -= 1

    # ------------------------------------------------------------------ lookup
    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self, limit: int = 20) -> List[dict]:
        with self._lock:
            jobs = [self._jobs[job_id] for job_id in reversed(self._order) if job_id in self._jobs]
        return [job.summary() for job in jobs[:limit]]

    # ------------------------------------------------------------------ publish
    def _publish(self, job: Job, event_type: str, **data: Any) -> None:
        safe_data = data
        if job._redactions:
            # Redact any accidental secret echo in logs/errors.
            def scrub(value: Any) -> Any:
                if isinstance(value, str):
                    return redact_secrets(value, job._redactions)
                if isinstance(value, list):
                    return [scrub(item) for item in value]
                if isinstance(value, dict):
                    return {key: scrub(item) for key, item in value.items()}
                return value

            safe_data = scrub(data)
        with job.condition:
            job._seq += 1
            event = {
                "id": job._seq,
                "type": event_type,
                "data": safe_data,
                "ts": iso_now(),
            }
            job.events.append(event)
            job.updated_at = event["ts"]
            job.condition.notify_all()

    # ------------------------------------------------------------------ run
    def _run(self, job: Job, request: RunRequest) -> None:
        with job.condition:
            job.state = "running"
            job.condition.notify_all()

        ctx = PipelineContext(
            run_id=job.id,
            publish=lambda event_type, **data: self._publish(job, event_type, **data),
            cancel_event=job.cancel_event,
        )
        self._publish(job, "job", state="running", run_id=job.id, cve=job.cve, request=job.public_request)
        try:
            result = run_pipeline(request, ctx)
            job.result = result
            self._terminate(job, "done", outcome=result.get("outcome"))
        except PipelineCancelled:
            self._terminate(job, "cancelled", message="Run cancelled.")
        except Exception as exc:  # noqa: BLE001 - surface a clean message to the UI
            message = redact_secrets(str(exc) or exc.__class__.__name__, job._redactions)
            job.error = message
            self._terminate(job, "error", message=message)
            # Keep the traceback in the server console for debugging, never in the API.
            traceback.print_exc()

    def _terminate(self, job: Job, state: str, **data: Any) -> None:
        """Publish the terminal event and set state atomically.

        Streams wait on `job.condition`; if the state became terminal before the terminal
        event was appended, a reader could see an empty event list and close without ever
        receiving `done`/`error`/`cancelled`. Holding the condition around both operations
        (it is an RLock) closes that race.
        """
        with job.condition:
            job.state = state
            job.updated_at = iso_now()
            self._publish(job, state, state=state, **data)
            job.condition.notify_all()

    # ------------------------------------------------------------------ cancel
    def cancel(self, job: Job) -> bool:
        # Check the state and publish under the same lock as terminal publication, so a
        # cancellation log can never appear after the run has already finished.
        with job.condition:
            if job.state in TERMINAL_STATES:
                return False
            job.cancel_event.set()
            self._publish(
                job,
                "log",
                level="warn",
                message="Cancellation requested; stopping after the current step.",
            )
            job.condition.notify_all()
        return True

    # ------------------------------------------------------------------ SSE
    def stream(self, job: Job, start_index: int = 0):
        """Yield SSE frames. Runs in a worker thread via StreamingResponse."""
        index = max(0, start_index)
        while True:
            with job.condition:
                while index >= len(job.events) and job.state not in TERMINAL_STATES:
                    job.condition.wait(timeout=15)
                batch = job.events[index:]
                terminal = job.state in TERMINAL_STATES
            if not batch:
                if terminal:
                    break
                yield ": keepalive\n\n"
                continue
            for event in batch:
                payload = event["data"]
                yield (
                    f"id: {event['id']}\n"
                    f"event: {event['type']}\n"
                    f"data: {_sse_json(payload)}\n\n"
                )
                index += 1
            if terminal and index >= len(job.events):
                break


def _sse_json(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, default=str).replace("\n", "\\n")


manager = JobManager()
