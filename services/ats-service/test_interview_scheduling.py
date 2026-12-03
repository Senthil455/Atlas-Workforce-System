import threading
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import main  # noqa: F401 - initialises the app before the router modules load
import crud
import schemas
from models import Application, Interview
from routers import interviews as interviews_router


def _at(hour, minute=0):
    return datetime(2026, 6, 1, hour, minute, tzinfo=timezone.utc)


def test_intervals_overlap_boundaries():
    assert crud.intervals_overlap(_at(9), 60, _at(9), 60) is True
    assert crud.intervals_overlap(_at(9), 60, _at(9, 30), 60) is True
    assert crud.intervals_overlap(_at(9), 60, _at(8, 30), 60) is True
    assert crud.intervals_overlap(_at(9), 60, _at(10), 60) is False
    assert crud.intervals_overlap(_at(10), 60, _at(9), 60) is False
    assert crud.intervals_overlap(_at(9), 30, _at(9, 30), 30) is False


class FakeQuery:
    def __init__(self, first_value=None, all_value=None):
        self._first = first_value
        self._all = all_value or []

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return self._first

    def all(self):
        return list(self._all)


class FakeSession:
    """Minimal Session stand-in for the scheduler race tests."""

    def __init__(self, interviews, fail_commit=False):
        self.interviews = interviews
        self.fail_commit = fail_commit
        self.staged = []
        self.app = SimpleNamespace(id=uuid.uuid4())

    def query(self, model):
        if model is Application:
            return FakeQuery(first_value=self.app)
        return FakeQuery(all_value=self.interviews)

    def get_bind(self):
        return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

    def add(self, row):
        self.staged.append(row)

    def commit(self):
        if self.fail_commit:
            raise crud.IntegrityError("insert", {}, Exception("exclusion violation"))
        for row in self.staged:
            row.id = uuid.uuid4()
            self.interviews.append(row)
        self.staged = []

    def rollback(self):
        self.staged = []

    def refresh(self, row):
        return row

    def execute(self, *args, **kwargs):
        raise AssertionError("advisory locks must only run on PostgreSQL")


def _payload(**overrides):
    data = {
        "application_id": str(uuid.uuid4()),
        "interview_type": "VIDEO",
        "interviewer_id": "interviewer-1",
        "scheduled_at": _at(9),
        "duration_minutes": 60,
    }
    data.update(overrides)
    return schemas.InterviewCreate(**data)


def test_overlap_matcher_returns_conflict_details():
    existing = SimpleNamespace(
        id=uuid.uuid4(), interviewer_id="interviewer-1",
        scheduled_at=_at(9, 30), duration_minutes=60,
    )
    db = FakeSession([existing])

    conflict = crud.find_interview_conflict(db, "interviewer-1", _at(9), 60)
    assert conflict is not None
    assert conflict["id"] == str(existing.id)
    assert conflict["duration_minutes"] == 60
    # Different interviewer: no rows match the query, so nothing conflicts.
    assert crud.find_interview_conflict(FakeSession([]), "interviewer-2", _at(9), 60) is None


def test_integrity_error_becomes_a_conflict():
    db = FakeSession([], fail_commit=True)
    with pytest.raises(crud.InterviewConflictError):
        crud.create_interview(db, "tenant-a", _payload())


def test_concurrent_scheduling_creates_exactly_one_row():
    interviews = []
    barrier = threading.Barrier(2)
    results = []

    def schedule():
        session = FakeSession(interviews)
        barrier.wait()
        try:
            results.append(crud.create_interview(session, "tenant-a", _payload()))
        except crud.InterviewConflictError as exc:
            results.append(exc)

    threads = [threading.Thread(target=schedule) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)

    created = [r for r in results if isinstance(r, dict)]
    conflicts = [r for r in results if isinstance(r, crud.InterviewConflictError)]
    assert len(created) == 1
    assert len(conflicts) == 1
    assert len(interviews) == 1


def test_router_returns_409_with_conflicting_interview():
    conflict = {
        "id": "existing-id",
        "interviewer_id": "interviewer-1",
        "scheduled_at": "2026-06-01T09:00:00+00:00",
        "duration_minutes": 60,
    }
    with patch("crud.create_interview", side_effect=crud.InterviewConflictError(conflict)):
        with pytest.raises(HTTPException) as excinfo:
            interviews_router.create_interview(_payload(), x_tenant_id="tenant-a", db=SimpleNamespace())

    assert excinfo.value.status_code == 409
    assert excinfo.value.detail["conflicting_interview"] == conflict
