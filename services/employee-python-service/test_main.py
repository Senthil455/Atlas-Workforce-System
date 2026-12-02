"""Tests for the Employee Service API using FastAPI TestClient."""

import base64
import hashlib
import hmac
import json
import os
import time
from types import SimpleNamespace

os.environ.setdefault("INTERNAL_JWT_SECRET", "test-secret")

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from httpx import ASGITransport, AsyncClient
import pymongo.errors
from main import app, lifespan

INTERNAL_JWT_SECRET = os.environ.get("INTERNAL_JWT_SECRET", "test-secret")


def _make_internal_token(secret: str, tenant_id: str = "test-tenant", email=None, role=None) -> str:
    claims = {"sub": "test", "tenant_id": tenant_id, "exp": int(time.time()) + 3600}
    if email is not None:
        claims["email"] = email
    if role is not None:
        claims["user_role"] = role
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps(claims).encode()
    ).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), f"{hdr}.{payload}".encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    return f"{hdr}.{payload}.{sig}"


class AsyncCursorMock:
    """Mocks a MongoDB cursor supporting async iteration and chaining (find.skip.limit)."""

    def __init__(self, items=None):
        self.items = items or []
        self._iter = None

    def sort(self, *args, **kwargs):
        return self

    def skip(self, *args, **kwargs):
        return self

    def limit(self, *args, **kwargs):
        return self

    def __aiter__(self):
        self._iter = iter(self.items)
        return self

    async def __anext__(self):
        try:
            return next(self._iter)
        except StopIteration:
            raise StopAsyncIteration

    async def to_list(self, length):
        return self.items


@pytest.fixture
def client():
    transport = ASGITransport(app=app)
    token = _make_internal_token(INTERNAL_JWT_SECRET, tenant_id="test-tenant")
    return AsyncClient(transport=transport, base_url="http://test", headers={"x-internal-auth": token})


@pytest.fixture(autouse=True)
def mock_mongodb():
    """Mock MongoDB collection to avoid needing a real connection during tests."""
    mock_collection = MagicMock()
    mock_collection.count_documents = AsyncMock(return_value=0)
    mock_collection.find_one = AsyncMock(return_value=None)
    mock_collection.find = MagicMock(return_value=AsyncCursorMock())
    mock_collection.insert_one = AsyncMock()
    mock_collection.update_one = AsyncMock()
    mock_collection.delete_one = AsyncMock()

    with patch("main.employees_collection", mock_collection):
        yield mock_collection


@pytest.mark.asyncio
async def test_health_check(client):
    response = await client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "Employee Service" in data["status"]


@pytest.mark.asyncio
async def test_get_employees_empty(client):
    response = await client.get("/employees")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data
    assert "page" in data
    assert "page_size" in data


@pytest.mark.asyncio
async def test_get_employees_pagination(client):
    response = await client.get(
        "/employees?page=1&page_size=5",
    )
    assert response.status_code == 200
    data = response.json()
    assert data["page"] == 1
    assert data["page_size"] == 5


@pytest.mark.asyncio
async def test_get_nonexistent_employee(client):
    response = await client.get(
        "/employees/nonexistent@test.com",
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "Employee not found"


@pytest.mark.asyncio
async def test_invalid_page_param(client):
    response = await client.get(
        "/employees?page=0",
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_employees_with_search(client):
    response = await client.get(
        "/employees?search=engineering",
    )
    assert response.status_code == 200
    data = response.json()
    assert "items" in data


@pytest.mark.asyncio
async def test_get_employees_requires_auth():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as unauth:
        response = await unauth.get("/employees")
        assert response.status_code == 401
        assert "Missing internal authentication" in response.json().get("detail", "")


@pytest.mark.asyncio
async def test_post_employees_requires_auth():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as unauth:
        response = await unauth.post(
            "/employees",
            json={"name": "x", "department": "y", "position": "z", "email": "x@y.io"},
        )
        assert response.status_code == 401


@pytest.mark.asyncio
async def test_tenant_isolation_ignores_header(client, mock_mongodb):
    # Client token is for tenant-a, but header tries to force tenant-b
    token_b = _make_internal_token(INTERNAL_JWT_SECRET, tenant_id="tenant-a")
    transport = ASGITransport(app=app)
    async with AsyncClient(
        transport=transport, base_url="http://test", headers={"x-internal-auth": token_b, "X-Tenant-Id": "tenant-b"}
    ) as c:
        await c.get("/employees")
        # Verify query used tenant-a from token, not tenant-b from header
        assert mock_mongodb.count_documents.called
        call_kwargs = mock_mongodb.count_documents.call_args[0][0] if mock_mongodb.count_documents.call_args else {}
        # count_documents called with query dict containing tenant_id
        assert call_kwargs.get("tenant_id") == "tenant-a"


class FakeTenantCollection:
    """In-memory stand-in for the employees collection that enforces the
    per-tenant unique index on (tenant_id, email) the way Mongo does."""

    def __init__(self):
        self.docs = []

    async def insert_one(self, doc):
        for existing in self.docs:
            if existing.get("tenant_id") == doc.get("tenant_id") and existing.get("email") == doc.get("email"):
                raise pymongo.errors.DuplicateKeyError("E11000 duplicate key error on tenant_id/email")
        stored = dict(doc)
        stored["_id"] = f"fake-id-{len(self.docs)}"
        self.docs.append(stored)

        class _Result:
            pass

        result = _Result()
        result.inserted_id = stored["_id"]
        return result


def _employee_payload(name="Jane", email="jane@example.com"):
    return {"name": name, "department": "Engineering", "position": "Dev", "email": email}


@pytest.mark.asyncio
async def test_create_same_email_different_tenants():
    fake = FakeTenantCollection()
    transport = ASGITransport(app=app)
    with patch("main.employees_collection", fake):
        async with AsyncClient(
            transport=transport,
            base_url="http://test",
            headers={"x-internal-auth": _make_internal_token(INTERNAL_JWT_SECRET, tenant_id="tenant-a")},
        ) as c:
            resp = await c.post("/employees", json=_employee_payload(name="A"))
            assert resp.status_code == 200
        async with AsyncClient(
            transport=transport,
            base_url="http://test",
            headers={"x-internal-auth": _make_internal_token(INTERNAL_JWT_SECRET, tenant_id="tenant-b")},
        ) as c:
            resp = await c.post("/employees", json=_employee_payload(name="B"))
            assert resp.status_code == 200


@pytest.mark.asyncio
async def test_create_duplicate_email_same_tenant_returns_409():
    fake = FakeTenantCollection()
    transport = ASGITransport(app=app)
    headers = {"x-internal-auth": _make_internal_token(INTERNAL_JWT_SECRET, tenant_id="tenant-a")}
    with patch("main.employees_collection", fake):
        async with AsyncClient(transport=transport, base_url="http://test", headers=headers) as c:
            first = await c.post("/employees", json=_employee_payload())
            assert first.status_code == 200
            second = await c.post("/employees", json=_employee_payload(name="Other"))
            assert second.status_code == 409
            assert "this tenant" in second.json()["detail"]


@pytest.mark.asyncio
async def test_lifespan_migrates_email_index_to_per_tenant():
    mock_collection = MagicMock()
    mock_collection.drop_index = AsyncMock()
    mock_collection.create_index = AsyncMock()
    with patch("main.employees_collection", mock_collection):
        async with lifespan(app):
            pass
    mock_collection.drop_index.assert_called_once_with("email_1")
    created = [(call.args[0], call.kwargs) for call in mock_collection.create_index.call_args_list]
    assert ([("tenant_id", 1), ("email", 1)], {"unique": True}) in created
    for args, kwargs in created:
        assert not (args == "email" and kwargs.get("unique") is True), \
            "global unique email index must not be created"


# ---------------------------------------------------------------------------
# Self-service profile endpoints (/employees/me)
#
# The caller identity must come from the verified internal token only. A
# client-supplied email (path, query or body) must never widen or redirect
# the lookup, so a forged identity returns nothing belonging to another user.
# ---------------------------------------------------------------------------

JANE_DOC = {
    "_id": "fake-jane-id",
    "name": "Jane Doe",
    "department": "Engineering",
    "position": "Developer",
    "email": "jane@acme.io",
    "tenant_id": "test-tenant",
}


def _self_client(email=None, tenant_id="test-tenant"):
    token = _make_internal_token(INTERNAL_JWT_SECRET, tenant_id=tenant_id, email=email)
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="http://test", headers={"x-internal-auth": token})


# ---------------------------------------------------------------------------
# Reporting hierarchy (/employees/hierarchy)
#
# The tree is assembled server-side and scoped from the verified role and
# email claims: admin/hr see the tenant forest, everyone else only their own
# subtree. Hidden subtrees must never be serialized, and dirty manager links
# (missing or cyclic) must not break the response.
# ---------------------------------------------------------------------------

TENANT_TREE = [
    {"_id": "1", "name": "Alice Root", "email": "alice@acme.io",
     "department": "Executive", "position": "CEO", "tenant_id": "test-tenant"},
    {"_id": "2", "name": "Bob Lead", "email": "bob@acme.io",
     "department": "Engineering", "position": "Engineering Manager",
     "manager_id": "alice@acme.io", "tenant_id": "test-tenant"},
    {"_id": "3", "name": "Carol Staff", "email": "carol@acme.io",
     "department": "Engineering", "position": "Developer",
     "manager_id": "bob@acme.io", "tenant_id": "test-tenant"},
    {"_id": "4", "name": "Dave Lead", "email": "dave@acme.io",
     "department": "Sales", "position": "Sales Manager",
     "manager_id": "alice@acme.io", "tenant_id": "test-tenant"},
    {"_id": "5", "name": "Eve Staff", "email": "eve@acme.io",
     "department": "Sales", "position": "Account Executive",
     "manager_id": "dave@acme.io", "tenant_id": "test-tenant"},
]


def _seeded_hierarchy(records):
    return MagicMock(return_value=AsyncCursorMock([dict(record) for record in records]))


def _hierarchy_client(email, role):
    token = _make_internal_token(INTERNAL_JWT_SECRET, email=email, role=role)
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="http://test", headers={"x-internal-auth": token})


@pytest.mark.asyncio
async def test_my_profile_requires_verified_identity_claim():
    # A token without an email claim (service-to-service style) must fail
    # closed instead of falling back to request-supplied identifiers.
    async with _self_client(email=None) as c:
        resp = await c.get("/employees/me")
        assert resp.status_code == 401
        assert "identity" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_my_profile_reads_only_the_verified_identity(mock_mongodb):
    mock_mongodb.find_one = AsyncMock(return_value=dict(JANE_DOC))
    async with _self_client(email="jane@acme.io") as c:
        # Forged identity in the query string must be ignored.
        resp = await c.get("/employees/me?email=mallory@acme.io")
    assert resp.status_code == 200
    assert resp.json()["email"] == "jane@acme.io"
    query = mock_mongodb.find_one.call_args[0][0]
    assert query == {"email": "jane@acme.io", "tenant_id": "test-tenant", "deleted_at": None}


@pytest.mark.asyncio
async def test_my_profile_unknown_identity_returns_404(mock_mongodb):
    mock_mongodb.find_one = AsyncMock(return_value=None)
    async with _self_client(email="ghost@acme.io") as c:
        resp = await c.get("/employees/me")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_my_profile_update_is_scoped_to_the_verified_identity(mock_mongodb):
    mock_mongodb.find_one = AsyncMock(side_effect=[
        dict(JANE_DOC),
        {**JANE_DOC, "name": "Jane D.", "phone": "+1 555 0100"},
    ])
    async with _self_client(email="jane@acme.io") as c:
        resp = await c.put(
            "/employees/me",
            json={
                "name": "Jane D.",
                "phone": "+1 555 0100",
                # Fields outside the self-service allowlist must not land.
                "email": "mallory@acme.io",
                "department": "Sales",
            },
        )
    assert resp.status_code == 200
    assert resp.json()["name"] == "Jane D."

    filter_arg = mock_mongodb.update_one.call_args[0][0]
    update_arg = mock_mongodb.update_one.call_args[0][1]
    assert filter_arg == {"email": "jane@acme.io", "tenant_id": "test-tenant", "deleted_at": None}
    assert set(update_arg["$set"].keys()) == {"name", "phone"}


@pytest.mark.asyncio
async def test_my_profile_update_rejects_invalid_phone(mock_mongodb):
    mock_mongodb.find_one = AsyncMock(return_value=dict(JANE_DOC))
    async with _self_client(email="jane@acme.io") as c:
        resp = await c.put("/employees/me", json={"phone": "not-a-phone"})
    assert resp.status_code == 422
    assert not mock_mongodb.update_one.called


@pytest.mark.asyncio
async def test_my_profile_update_requires_at_least_one_field(mock_mongodb):
    mock_mongodb.find_one = AsyncMock(return_value=dict(JANE_DOC))
    async with _self_client(email="jane@acme.io") as c:
        resp = await c.put("/employees/me", json={})
    assert resp.status_code == 400
    assert not mock_mongodb.update_one.called


def _emails_in(roots):
    found = []
    stack = list(roots)
    while stack:
        node = stack.pop()
        found.append(node["email"])
        stack.extend(node.get("children", []))
    return found


@pytest.mark.asyncio
async def test_hierarchy_admin_sees_whole_tenant_tree(mock_mongodb):
    mock_mongodb.find = _seeded_hierarchy(TENANT_TREE)
    async with _hierarchy_client("admin@acme.io", "admin") as c:
        resp = await c.get("/employees/hierarchy")

    assert resp.status_code == 200
    body = resp.json()
    assert body["scope"] == "tenant"
    assert body["total_visible"] == 5
    assert sorted(_emails_in(body["roots"])) == [
        "alice@acme.io", "bob@acme.io", "carol@acme.io", "dave@acme.io", "eve@acme.io",
    ]
    alice = body["roots"][0]
    assert alice["email"] == "alice@acme.io"
    assert alice["direct_reports"] == 2
    assert alice["total_reports"] == 4
    bob = next(node for node in alice["children"] if node["email"] == "bob@acme.io")
    assert bob["direct_reports"] == 1
    assert bob["total_reports"] == 1
    # Tenant comes from the verified token; the query must stay tenant-scoped.
    assert mock_mongodb.find.call_args[0][0] == {"tenant_id": "test-tenant", "deleted_at": None}


@pytest.mark.asyncio
async def test_hierarchy_manager_sees_only_own_subtree(mock_mongodb):
    mock_mongodb.find = _seeded_hierarchy(TENANT_TREE)
    async with _hierarchy_client("bob@acme.io", "manager") as c:
        resp = await c.get("/employees/hierarchy")

    assert resp.status_code == 200
    body = resp.json()
    assert body["scope"] == "subtree"
    assert body["total_visible"] == 2
    visible = _emails_in(body["roots"])
    assert sorted(visible) == ["bob@acme.io", "carol@acme.io"]
    # The sibling subtree must not leak in any form.
    assert "dave@acme.io" not in json.dumps(body)
    assert body["roots"][0]["total_reports"] == 1


@pytest.mark.asyncio
async def test_hierarchy_employee_sees_only_themselves(mock_mongodb):
    mock_mongodb.find = _seeded_hierarchy(TENANT_TREE)
    async with _hierarchy_client("eve@acme.io", "employee") as c:
        resp = await c.get("/employees/hierarchy")

    body = resp.json()
    assert body["scope"] == "subtree"
    assert body["total_visible"] == 1
    assert _emails_in(body["roots"]) == ["eve@acme.io"]


@pytest.mark.asyncio
async def test_hierarchy_unknown_viewer_gets_empty_tree(mock_mongodb):
    mock_mongodb.find = _seeded_hierarchy(TENANT_TREE)
    async with _hierarchy_client("ghost@acme.io", "manager") as c:
        resp = await c.get("/employees/hierarchy")

    body = resp.json()
    assert body["scope"] == "none"
    assert body["roots"] == []
    assert body["total_visible"] == 0


@pytest.mark.asyncio
async def test_hierarchy_survives_cycles_and_dangling_managers(mock_mongodb):
    records = [
        {"_id": "1", "name": "Root", "email": "root@acme.io",
         "department": "Executive", "position": "CEO", "tenant_id": "test-tenant"},
        {"_id": "2", "name": "Xing", "email": "x@acme.io",
         "department": "Ops", "position": "Lead", "manager_id": "y@acme.io",
         "tenant_id": "test-tenant"},
        {"_id": "3", "name": "Yara", "email": "y@acme.io",
         "department": "Ops", "position": "Lead", "manager_id": "x@acme.io",
         "tenant_id": "test-tenant"},
        {"_id": "4", "name": "Zoe", "email": "z@acme.io",
         "department": "Ops", "position": "Analyst", "manager_id": "missing@acme.io",
         "tenant_id": "test-tenant"},
    ]
    mock_mongodb.find = _seeded_hierarchy(records)
    async with _hierarchy_client("admin@acme.io", "admin") as c:
        resp = await c.get("/employees/hierarchy")

    assert resp.status_code == 200
    body = resp.json()
    visible = sorted(_emails_in(body["roots"]))
    # Every employee is still surfaced; the cycle pair is split so that one
    # node becomes a root instead of hanging the traversal.
    assert visible == ["root@acme.io", "x@acme.io", "y@acme.io", "z@acme.io"]
    assert body["total_visible"] == 4


@pytest.mark.asyncio
async def test_create_employee_validates_and_normalizes_manager(mock_mongodb):
    manager_doc = {"_id": "1", "name": "Alice Root", "email": "alice@acme.io",
                   "department": "Executive", "position": "CEO", "tenant_id": "test-tenant"}
    mock_mongodb.find_one = AsyncMock(side_effect=[manager_doc])
    mock_mongodb.insert_one = AsyncMock(return_value=SimpleNamespace(inserted_id="new-id"))

    async with _hierarchy_client("admin@acme.io", "admin") as c:
        resp = await c.post("/employees", json={
            "name": "New Hire", "email": "new@acme.io",
            "department": "Engineering", "position": "Developer",
            "manager_id": "Alice@Acme.io",
        })

    assert resp.status_code == 200
    inserted = mock_mongodb.insert_one.call_args[0][0]
    assert inserted["manager_id"] == "alice@acme.io"


@pytest.mark.asyncio
async def test_create_employee_rejects_unknown_and_self_manager(mock_mongodb):
    async with _hierarchy_client("admin@acme.io", "admin") as c:
        mock_mongodb.find_one = AsyncMock(return_value=None)
        unknown = await c.post("/employees", json={
            "name": "New Hire", "email": "new@acme.io",
            "department": "Engineering", "position": "Developer",
            "manager_id": "ghost@acme.io",
        })
        assert unknown.status_code == 400
        assert "tenant" in unknown.json()["detail"]

        self_ref = await c.post("/employees", json={
            "name": "New Hire", "email": "new@acme.io",
            "department": "Engineering", "position": "Developer",
            "manager_id": "new@acme.io",
        })
        assert self_ref.status_code == 400
        assert "themselves" in self_ref.json()["detail"]

    assert not mock_mongodb.insert_one.called


@pytest.mark.asyncio
async def test_update_employee_rejects_reporting_cycle(mock_mongodb):
    carol = {"_id": "3", "name": "Carol Staff", "email": "carol@acme.io",
             "department": "Engineering", "position": "Developer", "tenant_id": "test-tenant"}
    bob = {"_id": "2", "name": "Bob Lead", "email": "bob@acme.io",
           "department": "Engineering", "position": "Engineering Manager",
           "manager_id": "carol@acme.io", "tenant_id": "test-tenant"}
    mock_mongodb.find_one = AsyncMock(side_effect=[carol, bob])

    async with _hierarchy_client("admin@acme.io", "admin") as c:
        resp = await c.put("/employees/carol@acme.io", json={"manager_id": "bob@acme.io"})

    assert resp.status_code == 400
    assert "cycle" in resp.json()["detail"]
    assert not mock_mongodb.update_one.called


@pytest.mark.asyncio
async def test_update_employee_can_clear_manager(mock_mongodb):
    alice = {"_id": "1", "name": "Alice Root", "email": "alice@acme.io",
             "department": "Executive", "position": "CEO",
             "manager_id": "bob@acme.io", "tenant_id": "test-tenant"}
    cleared = {key: value for key, value in alice.items() if key != "manager_id"}
    mock_mongodb.find_one = AsyncMock(side_effect=[alice, cleared])

    async with _hierarchy_client("admin@acme.io", "admin") as c:
        resp = await c.put("/employees/alice@acme.io", json={"manager_id": ""})

    assert resp.status_code == 200
    update_doc = mock_mongodb.update_one.call_args[0][1]
    assert update_doc["$unset"] == {"manager_id": ""}
    assert "$set" not in update_doc


# ------------------------------------------------
# Search pattern safety (ReDoS)
# ------------------------------------------------
@pytest.mark.asyncio
async def test_search_rejects_oversized_query(client):
    response = await client.get("/employees", params={"search": "a" * 201})
    assert response.status_code == 400
    assert "too long" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_search_rejects_catastrophic_patterns_quickly(client):
    pathological = [
        "(a+)+$",
        "(a|aa)+$",
        "a{1,100000}",
        "^(([a-z])+.)+[A-Z]([a-z])+$",
        "(.*a){20}",
    ]
    for pattern in pathological:
        started = time.monotonic()
        response = await client.get("/employees", params={"search": pattern})
        elapsed = time.monotonic() - started
        assert response.status_code == 400, pattern
        assert elapsed < 0.5, f"{pattern!r} took {elapsed:.3f}s"


@pytest.mark.asyncio
async def test_search_treats_regex_metacharacters_literally(client):
    # Query text is escaped, so a dot can never act as a wildcard.
    from main import employees_collection

    employees_collection.find_one = AsyncMock(return_value=None)
    response = await client.get("/employees", params={"search": "a.b"})
    assert response.status_code == 200


# ------------------------------------------------
# Bulk onboarding import
# ------------------------------------------------
def _bulk_row(email: str, **overrides) -> dict:
    row = {
        "name": "Bulk Employee",
        "department": "Engineering",
        "position": "Engineer",
        "email": email,
    }
    row.update(overrides)
    return row


@pytest.mark.asyncio
async def test_bulk_import_clean_batch(client, mock_mongodb):
    response = await client.post(
        "/employees/bulk",
        json={"employees": [_bulk_row("a@example.com"), _bulk_row("b@example.com")]},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["accepted"] == 2
    assert data["rejected"] == 0
    assert data["errors"] == []
    assert mock_mongodb.insert_one.await_count == 2
    for call in mock_mongodb.insert_one.await_args_list:
        assert call.args[0]["tenant_id"] == "test-tenant"


@pytest.mark.asyncio
async def test_bulk_import_rejects_duplicate_in_payload(client, mock_mongodb):
    response = await client.post(
        "/employees/bulk",
        json={"employees": [_bulk_row("dup@example.com"), _bulk_row("dup@example.com")]},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["accepted"] == 1
    assert data["rejected"] == 1
    assert data["errors"][0]["row"] == 2
    assert "duplicate in payload" in data["errors"][0]["reason"]


@pytest.mark.asyncio
async def test_bulk_import_reports_existing_database_email(client, mock_mongodb):
    mock_mongodb.insert_one.side_effect = pymongo.errors.DuplicateKeyError("dup")
    response = await client.post(
        "/employees/bulk",
        json={"employees": [_bulk_row("existing@example.com")]},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["accepted"] == 0
    assert data["rejected"] == 1
    assert "already exists" in data["errors"][0]["reason"]


@pytest.mark.asyncio
async def test_bulk_import_reports_missing_and_invalid_fields(client, mock_mongodb):
    incomplete = {"name": "No Email", "department": "Ops", "position": "Analyst"}
    response = await client.post(
        "/employees/bulk",
        json={"employees": [incomplete, _bulk_row("bad-address")]},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["accepted"] == 0
    assert data["rejected"] == 2
    reasons = {error["row"]: error["reason"] for error in data["errors"]}
    assert "email" in reasons[1]
    assert "email" in reasons[2]
    assert mock_mongodb.insert_one.await_count == 0


@pytest.mark.asyncio
async def test_bulk_import_rejects_oversized_batch(client, mock_mongodb):
    rows = [_bulk_row(f"user{i}@example.com") for i in range(501)]
    response = await client.post("/employees/bulk", json={"employees": rows})
    assert response.status_code == 400
    assert "500" in response.json()["detail"]
    assert mock_mongodb.insert_one.await_count == 0


@pytest.mark.asyncio
async def test_bulk_import_ignores_row_tenant(client, mock_mongodb):
    response = await client.post(
        "/employees/bulk",
        json={"employees": [_bulk_row("attacker@example.com", tenant_id="other-tenant")]},
    )
    assert response.status_code == 200
    inserted = mock_mongodb.insert_one.await_args.args[0]
    assert inserted["tenant_id"] == "test-tenant"


# ------------------------------------------------
# Soft delete / restore
# ------------------------------------------------
def _role_client(role: str):
    token = _make_internal_token(INTERNAL_JWT_SECRET, tenant_id="test-tenant", role=role)
    return AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"x-internal-auth": token},
    )


@pytest.mark.asyncio
async def test_soft_delete_hides_employee_from_lookups(client, mock_mongodb):
    mock_mongodb.update_one = AsyncMock(return_value=SimpleNamespace(matched_count=1, modified_count=1))
    with patch("main.publish_delete_event", AsyncMock()) as publish:
        response = await client.delete("/employees/gone@example.com")
    assert response.status_code == 200
    publish.assert_awaited_once_with("gone@example.com", "test-tenant")

    query, update = mock_mongodb.update_one.await_args.args
    assert query["email"] == "gone@example.com"
    assert query["deleted_at"] is None
    assert "deleted_at" in update["$set"] and "deleted_by" in update["$set"]

    # Mocked find_one returns None, which is what an active-only lookup sees.
    lookup = await client.get("/employees/gone@example.com")
    assert lookup.status_code == 404
    query = mock_mongodb.find_one.await_args.args[0]
    assert query["deleted_at"] is None


@pytest.mark.asyncio
async def test_restore_clears_deletion_fields(mock_mongodb):
    restored_doc = {
        "_id": "abc123",
        "name": "Back Again",
        "department": "Ops",
        "position": "Analyst",
        "email": "back@example.com",
        "tenant_id": "test-tenant",
    }
    mock_mongodb.update_one = AsyncMock(return_value=SimpleNamespace(matched_count=1, modified_count=1))
    mock_mongodb.find_one = AsyncMock(return_value=restored_doc)

    async with _role_client("hr") as hr:
        response = await hr.post("/employees/back@example.com/restore")
    assert response.status_code == 200
    assert response.json()["email"] == "back@example.com"

    query, update = mock_mongodb.update_one.await_args.args
    assert query["deleted_at"] == {"$ne": None}
    assert set(update["$unset"]) == {"deleted_at", "deleted_by"}


@pytest.mark.asyncio
async def test_restore_requires_privileged_role(mock_mongodb):
    async with _role_client("employee") as employee:
        response = await employee.post("/employees/back@example.com/restore")
    assert response.status_code == 403
    mock_mongodb.update_one.assert_not_awaited()


@pytest.mark.asyncio
async def test_restore_reports_non_deleted_employee(mock_mongodb):
    mock_mongodb.update_one = AsyncMock(return_value=SimpleNamespace(matched_count=0, modified_count=0))
    mock_mongodb.find_one = AsyncMock(return_value={"_id": "x", "email": "active@example.com"})

    async with _role_client("admin") as admin:
        response = await admin.post("/employees/active@example.com/restore")
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_create_duplicate_email_while_deleted_conflicts(client, mock_mongodb):
    mock_mongodb.insert_one.side_effect = pymongo.errors.DuplicateKeyError("dup")
    response = await client.post("/employees", json=_bulk_row("deleted@example.com"))
    assert response.status_code == 409
    assert "already exists" in response.json()["detail"]


@pytest.mark.asyncio
async def test_include_deleted_requires_privileged_role(client, mock_mongodb):
    response = await client.get("/employees", params={"include_deleted": "true"})
    assert response.status_code == 403

    async with _role_client("auditor") as auditor:
        allowed = await auditor.get("/employees", params={"include_deleted": "true"})
    assert allowed.status_code == 200


@pytest.mark.asyncio
async def test_default_listing_filters_deleted(client, mock_mongodb):
    await client.get("/employees")
    query = mock_mongodb.count_documents.await_args.args[0]
    assert query["deleted_at"] is None

    mock_mongodb.count_documents.reset_mock()
    async with _role_client("hr") as hr:
        await hr.get("/employees", params={"include_deleted": "true"})
    query = mock_mongodb.count_documents.await_args.args[0]
    assert "deleted_at" not in query
