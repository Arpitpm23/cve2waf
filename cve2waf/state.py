"""Run IDs, rule-id reservation and on-disk run history."""

from __future__ import annotations

import json
import re
import threading
import uuid
from pathlib import Path
from typing import List, Optional

from .config import settings
from .utils import timestamp_slug

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{4,120}$")
_state_lock = threading.Lock()


def new_run_id(cve: str) -> str:
    safe_cve = re.sub(r"[^A-Za-z0-9-]", "", cve)[:24] or "CVE"
    return f"{timestamp_slug()}-{safe_cve}-{uuid.uuid4().hex[:6]}"


def is_valid_run_id(run_id: str) -> bool:
    return bool(_RUN_ID_RE.match(run_id)) and ".." not in run_id


def run_dir(run_id: str) -> Path:
    if not is_valid_run_id(run_id):
        raise ValueError("Invalid run id.")
    return settings.runs_dir / run_id


def _state_path() -> Path:
    return settings.runs_dir / "state.json"


def _read_next_rule_id() -> int:
    path = _state_path()
    next_id = settings.default_rule_id
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            next_id = int(data.get("next_rule_id", next_id))
        except (ValueError, OSError):
            next_id = settings.default_rule_id
    return next_id


def _write_next_rule_id(next_id: int) -> None:
    _state_path().write_text(
        json.dumps({"next_rule_id": next_id}, indent=2), encoding="utf-8"
    )


def reserve_rule_id() -> int:
    """Atomically reserve the next custom-band rule id. Gaps are harmless."""
    settings.runs_dir.mkdir(parents=True, exist_ok=True)
    with _state_lock:
        next_id = _read_next_rule_id()
        if next_id > 79999:
            raise RuntimeError("The 79300–79999 custom rule-id band is exhausted.")
        _write_next_rule_id(next_id + 1)
        return next_id


def claim_rule_id(rule_id: int) -> None:
    """Advance the allocator past a user-supplied id so later runs cannot reuse it."""
    settings.runs_dir.mkdir(parents=True, exist_ok=True)
    with _state_lock:
        next_id = _read_next_rule_id()
        if rule_id >= next_id:
            _write_next_rule_id(rule_id + 1)


def list_recent_runs(limit: int = 12) -> List[dict]:
    settings.runs_dir.mkdir(parents=True, exist_ok=True)
    entries = []
    for meta_file in settings.runs_dir.glob("*/meta.json"):
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        run_id = data.get("run_id") or meta_file.parent.name
        if not is_valid_run_id(run_id):
            continue
        entries.append(data)
    entries.sort(key=lambda item: item.get("finished_at") or item.get("created_at") or "", reverse=True)
    return entries[:limit]


def load_result(run_id: str) -> Optional[dict]:
    try:
        path = run_dir(run_id) / "result.json"
    except ValueError:
        return None
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
