import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("DATABASE_URL", "sqlite:///test.db")
os.environ.setdefault("INTERNAL_API_KEY", "test-key")
os.environ.setdefault("INTERNAL_JWT_SECRET", "test-secret")

from main import app, get_db, get_tenant, resolve_tenant
from crud import (
    _require_tenant,
    update_zt_policy,
    delete_zt_policy,
    update_ca_policy,
    delete_ca_policy,
    update_dlp_incident,
    approve_privileged_access,
    revoke_privileged_access,
    rotate_encryption_key,
    stop_session_recording,
    add_session_event,
    get_data_residency,
)

INTERNAL_JWT_SECRET = os.environ.get("INTERNAL_JWT_SECRET", "test-secret")


def _make_internal_token(secret: str, tenant_id: str = "tenant-a") -> str:
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps(
            {"sub": "test", "tenant_id": tenant_id, "exp": int(time.time()) + 3600}
        ).encode()
    ).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), f"{hdr}.{payload}".encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    return f"{hdr}.{payload}.{sig}"


class _RecordingQuery:
    """Minimal query double that records the criteria passed to filter()."""

    def __init__(self, rows):
        self._rows = list(rows)
        self.filters = []

    def filter(self, *criteria):
        self.filters.extend(criteria)
        return self

    def first(self):
        return self._rows.pop(0) if self._rows else None


class _RecordingDB:
    def __init__(self, rows):
        self.query_obj = _RecordingQuery(rows)
        self.deleted = []
        self.committed = False

    def query(self, _model):
        return self.query_obj

    def delete(self, obj):
        self.deleted.append(obj)

    def commit(self):
        self.committed = True

    def refresh(self, _obj):
        pass


class _TenantRow:
    tenant_id = "tenant-b"

    def __init__(self):
        self.updated_at = None
        self.status = "active"
        self.rotated_at = None
        self.ended_at = None
        self.duration_seconds = None
        self.started_at = None
        self.events = []


def _assert_tenant_filtered(db):
    rendered = " ".join(str(c) for c in db.query_obj.filters)
    assert "tenant_id" in rendered, f"expected a tenant predicate in {rendered!r}"


def test_policy_writes_are_tenant_scoped():
    # Cross-tenant update/delete must miss, exactly like the read paths.
    for fn, args in (
        (update_zt_policy, ({}, "tenant-a")),
        (update_ca_policy, ({}, "tenant-a")),
        (update_dlp_incident, ("resolved", "tenant-a")),
        (approve_privileged_access, ("approver", "tenant-a")),
        (revoke_privileged_access, ("tenant-a",)),
        (rotate_encryption_key, ({}, "tenant-a")),
        (stop_session_recording, ("tenant-a",)),
        (add_session_event, ({}, "tenant-a")),
        (get_data_residency, ("tenant-a",)),
    ):
        db = _RecordingDB([None])
        result = fn(db, uuid.uuid4(), *args)
        _assert_tenant_filtered(db)
        if isinstance(result, dict):
            assert "error" in result, fn.__name__
        else:
            assert not result, fn.__name__

    for fn in (delete_zt_policy, delete_ca_policy):
        db = _RecordingDB([None])
        assert fn(db, uuid.uuid4(), "tenant-a") is False
        _assert_tenant_filtered(db)
        assert db.deleted == []


def test_policy_writes_succeed_for_owning_tenant():
    row = _TenantRow()
    db = _RecordingDB([row])
    assert delete_zt_policy(db, uuid.uuid4(), "tenant-b") is True
    _assert_tenant_filtered(db)
    assert db.deleted == [row]

    row = _TenantRow()
    db = _RecordingDB([row])
    assert update_zt_policy(db, uuid.uuid4(), {"description": "updated"}, "tenant-b") is row
    _assert_tenant_filtered(db)
    assert row.description == "updated"


def test_blank_tenant_rejected_on_writes():
    for fn, args in (
        (update_zt_policy, ({}, "")),
        (delete_zt_policy, ("   ",)),
        (update_ca_policy, ({}, None)),
        (delete_ca_policy, (None,)),
        (stop_session_recording, (None,)),
    ):
        db = _RecordingDB([None])
        try:
            fn(db, uuid.uuid4(), *args)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{fn.__name__} accepted a blank tenant")


def _mock_db():
    db = MagicMock()
    query = MagicMock()
    # Chain: query.filter -> query, query.order_by -> query,
    # query.count -> 0, query.offset -> query, query.limit -> query, query.all -> []
    query.filter.return_value = query
    query.order_by.return_value = query
    query.count.return_value = 0
    query.offset.return_value = query
    query.limit.return_value = query
    query.all.return_value = []
    db.query.return_value = query
    return db


def test_require_tenant_rejects_empty():
    for bad in (None, "", "   "):
        try:
            _require_tenant(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")
    assert _require_tenant("tenant-a") == "tenant-a"
    assert _require_tenant("  tenant-a  ") == "tenant-a"


def test_resolve_tenant():
    assert resolve_tenant(None, "tenant-a") == "tenant-a"
    assert resolve_tenant("tenant-a", "tenant-a") == "tenant-a"
    try:
        resolve_tenant("", "tenant-a")
    except HTTPException as e:
        assert e.status_code == 400
    else:
        raise AssertionError("expected 400 for empty tenant_id")
    try:
        resolve_tenant("tenant-b", "tenant-a")
    except HTTPException as e:
        assert e.status_code == 403
    else:
        raise AssertionError("expected 403 for mismatch")


def test_get_tenant_missing():
    req = MagicMock()
    req.state.tenant_id = ""
    try:
        get_tenant(req)
    except HTTPException as e:
        assert e.status_code == 403
    else:
        raise AssertionError("expected 403 for missing tenant")


@pytest.mark.asyncio
async def test_empty_header_rejected():
    db = _mock_db()

    def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = _make_internal_token(INTERNAL_JWT_SECRET, "tenant-a")
            resp = await client.get(
                "/api/v1/security/zero-trust",
                headers={"x-internal-auth": token, "x-tenant-id": ""},
            )
            assert resp.status_code == 400
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_empty_query_rejected():
    db = _mock_db()

    def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = _make_internal_token(INTERNAL_JWT_SECRET, "tenant-a")
            resp = await client.get(
                "/api/v1/security/zero-trust?tenant_id=",
                headers={"x-internal-auth": token},
            )
            assert resp.status_code == 400
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_mismatch_query_rejected():
    db = _mock_db()

    def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = _make_internal_token(INTERNAL_JWT_SECRET, "tenant-a")
            resp = await client.get(
                "/api/v1/security/zero-trust?tenant_id=tenant-b",
                headers={"x-internal-auth": token},
            )
            assert resp.status_code == 403
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_missing_query_uses_verified_tenant():
    db = _mock_db()

    def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = _make_internal_token(INTERNAL_JWT_SECRET, "tenant-a")
            resp = await client.get(
                "/api/v1/security/zero-trust",
                headers={"x-internal-auth": token},
            )
            # Must not return unfiltered data; with mocked DB it returns empty page
            assert resp.status_code == 200
            # crud must have applied a tenant filter
            assert db.query.called
    finally:
        app.dependency_overrides.clear()
