from __future__ import annotations

from cve2waf.jobs import Job, manager


def make_job():
    return Job(id="20260101T000000Z-CVE-2024-0000-abcdef", cve="CVE-2024-0000", public_request={})


def test_published_events_are_redacted_and_numbered():
    job = make_job()
    job._redactions = ["sk-super-secret"]
    manager._publish(job, "log", level="warn", message="provider said sk-super-secret is invalid")
    assert job.events[0]["id"] == 1
    assert "sk-super-secret" not in job.events[0]["data"]["message"]
    assert "***REDACTED***" in job.events[0]["data"]["message"]


def test_stream_replays_from_the_requested_index_and_terminates():
    job = make_job()
    job.state = "running"
    manager._publish(job, "job", state="running")
    manager._publish(job, "log", level="info", message="second")
    job.state = "done"
    manager._publish(job, "done", state="done")

    frames = list(manager.stream(job))
    assert any("event: log" in frame for frame in frames)
    assert any("second" in frame for frame in frames)

    replay = list(manager.stream(job, start_index=1))
    assert not any("event: job" in frame for frame in replay)
    assert any("event: log" in frame for frame in replay)


def test_cancel_marks_the_event_for_a_live_job():
    job = make_job()
    job.state = "running"
    assert manager.cancel(job) is True
    assert job.cancel_event.is_set() is True
    job.state = "done"
    assert manager.cancel(job) is False


def test_terminal_event_and_state_are_published_together():
    job = make_job()
    job.state = "running"
    manager._terminate(job, "done", outcome="rule")
    assert job.state == "done"
    assert job.events[-1]["type"] == "done"
    assert job.events[-1]["data"]["outcome"] == "rule"
    event_count = len(job.events)
    assert manager.cancel(job) is False
    assert len(job.events) == event_count
