import base64
import hashlib
import hmac
import json
import os
import time
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("DATABASE_URL", "sqlite:///test.db")
os.environ.setdefault("INTERNAL_API_KEY", "test-key")
os.environ.setdefault("INTERNAL_JWT_SECRET", "test-secret")

from main import app, get_db, get_tenant, resolve_tenant
from crud import _require_tenant, update_policy, delete_policy
import uuid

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


def _mock_db():
    db = MagicMock()
    query = MagicMock()
    query.filter.return_value = query
    query.order_by.return_value = query
    query.count.return_value = 0
    query.offset.return_value = query
    query.limit.return_value = query
    query.all.return_value = []
    db.query.return_value = query
    return db


class _RecordingQuery:
    """Query double that records the criteria passed to filter()."""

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

    def query(self, _model):
        return self.query_obj

    def delete(self, obj):
        self.deleted.append(obj)

    def commit(self):
        pass

    def refresh(self, _obj):
        pass


class _Policy:
    tenant_id = "tenant-b"

    def __init__(self):
        self.updated_at = None


def _assert_tenant_filtered(db):
    rendered = " ".join(str(c) for c in db.query_obj.filters)
    assert "tenant_id" in rendered, f"expected a tenant predicate in {rendered!r}"


def test_policy_update_is_tenant_scoped():
    db = _RecordingDB([None])
    assert update_policy(db, uuid.uuid4(), {"name": "x"}, "tenant-a") is None
    _assert_tenant_filtered(db)

    policy = _Policy()
    db = _RecordingDB([policy])
    assert update_policy(db, uuid.uuid4(), {"name": "renamed"}, "tenant-b") is policy
    _assert_tenant_filtered(db)
    assert policy.name == "renamed"


def test_policy_delete_is_tenant_scoped():
    db = _RecordingDB([None])
    assert delete_policy(db, uuid.uuid4(), "tenant-a") is False
    _assert_tenant_filtered(db)
    assert db.deleted == []

    policy = _Policy()
    db = _RecordingDB([policy])
    assert delete_policy(db, uuid.uuid4(), "tenant-b") is True
    _assert_tenant_filtered(db)
    assert db.deleted == [policy]


def test_policy_writes_reject_blank_tenant():
    for fn, args in ((update_policy, ({}, None)), (delete_policy, (None,))):
        db = _RecordingDB([None])
        try:
            fn(db, uuid.uuid4(), *args)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{fn.__name__} accepted a blank tenant")


def test_require_tenant_rejects_empty():
    for bad in (None, "", "   "):
        try:
            _require_tenant(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")
    assert _require_tenant("tenant-a") == "tenant-a"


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
                "/api/v1/audit/logs",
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
                "/api/v1/audit/logs?tenant_id=",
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
                "/api/v1/audit/logs?tenant_id=tenant-b",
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
                "/api/v1/audit/logs",
                headers={"x-internal-auth": token},
            )
            assert resp.status_code == 200
            assert db.query.called
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_export_empty_tenant_rejected():
    db = _mock_db()

    def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = _make_internal_token(INTERNAL_JWT_SECRET, "tenant-a")
            resp = await client.get(
                "/api/v1/audit/logs/export?tenant_id=",
                headers={"x-internal-auth": token},
            )
            assert resp.status_code == 400
    finally:
        app.dependency_overrides.clear()
