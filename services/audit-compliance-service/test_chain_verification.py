"""Bounded/resumable audit-chain verification tests.

These use SQLite with hand-built tables: the production models use JSONB,
which SQLite cannot create, but the chain verifier only reads the scalar
columns declared here.
"""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import crud
from models import AuditLog


DDL = [
    """
    CREATE TABLE audit_logs (
        id CHAR(36) PRIMARY KEY,
        tenant_id VARCHAR(50) NOT NULL,
        event_type VARCHAR(100) NOT NULL,
        actor_id VARCHAR(100) NOT NULL,
        actor_email VARCHAR(255),
        action VARCHAR(50),
        resource_type VARCHAR(100),
        resource_id VARCHAR(100),
        old_value TEXT,
        new_value TEXT,
        ip_address VARCHAR(45),
        user_agent TEXT,
        session_id VARCHAR(100),
        device_fingerprint VARCHAR(255),
        hash VARCHAR(64) NOT NULL,
        previous_hash VARCHAR(64),
        sequence INTEGER,
        metadata TEXT,
        created_at DATETIME NOT NULL
    )
    """,
    """
    CREATE TABLE audit_chain_anchors (
        tenant_id VARCHAR(50) PRIMARY KEY,
        head_hash VARCHAR(64) NOT NULL,
        last_sequence INTEGER NOT NULL,
        entry_count INTEGER NOT NULL,
        signature VARCHAR(64) NOT NULL,
        anchored_at DATETIME NOT NULL
    )
    """,
    """
    CREATE TABLE audit_chain_checkpoints (
        tenant_id VARCHAR(50) PRIMARY KEY,
        last_verified_id INTEGER NOT NULL,
        last_hash VARCHAR(64) NOT NULL,
        verified_at DATETIME NOT NULL
    )
    """,
]


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    with engine.begin() as connection:
        for statement in DDL:
            connection.execute(text(statement))
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _seed_chain(db, tenant="tenant-a", count=5):
    import uuid

    previous = ""
    created = []
    base = datetime(2026, 1, 1)
    for sequence in range(1, count + 1):
        created_at = base + timedelta(minutes=sequence)
        row = AuditLog(
            id=uuid.uuid4(),
            tenant_id=tenant,
            event_type="audit.test",
            actor_id="actor-1",
            action="update",
            resource_type="employee",
            resource_id=str(sequence),
            previous_hash=previous,
            sequence=sequence,
            created_at=created_at,
        )
        row.hash = crud._compute_hash(
            previous_hash=previous,
            event_type=row.event_type,
            actor_id=row.actor_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            created_at=created_at,
        )
        previous = row.hash
        db.add(row)
        created.append(row)
    db.commit()
    return created


def test_bounded_verification_scans_only_the_limit(db):
    _seed_chain(db, count=5)

    result = crud.verify_audit_chain(db, "tenant-a", limit=2)
    assert result["total_entries"] == 2
    assert result["scanned_batches"] == 1
    assert result["chain_intact"] is True
    assert result["has_more"] is True
    assert result["verified_range"] == {"from_id": 1, "to_id": 2}
    assert result["anchor"]["checked"] is False


def test_resume_with_from_id_reaches_the_head(db):
    _seed_chain(db, count=5)

    result = crud.verify_audit_chain(db, "tenant-a", from_id=2)
    assert result["total_entries"] == 3
    assert result["has_more"] is False
    assert result["verified_range"] == {"from_id": 3, "to_id": 5}
    assert result["anchor"]["checked"] is True


def test_checkpoint_resumes_and_persists(db):
    _seed_chain(db, count=5)

    first = crud.verify_audit_chain(db, "tenant-a", limit=2, use_checkpoint=True)
    assert first["checkpoint"]["used"] is True
    assert first["checkpoint"]["last_verified_id"] == 2
    assert first["has_more"] is True

    second = crud.verify_audit_chain(db, "tenant-a", use_checkpoint=True)
    assert second["total_entries"] == 3
    assert second["verified_range"]["from_id"] == 3
    assert second["checkpoint"]["last_verified_id"] == 5


def test_tampered_middle_row_is_reported_with_its_id(db):
    rows = _seed_chain(db, count=5)
    tampered = rows[2]
    original_hash = tampered.hash
    db.execute(
        text("UPDATE audit_logs SET hash = :hash WHERE sequence = :sequence"),
        {"hash": "0" * 64, "sequence": 3},
    )
    db.commit()

    result = crud.verify_audit_chain(db, "tenant-a")
    assert result["chain_intact"] is False
    broken = result["first_broken_link"]
    assert broken["id"] == str(tampered.id)
    assert broken["issue"].startswith("hash mismatch")
    assert any(issue["id"] == str(rows[3].id) for issue in result["issues"])

    # A tampered scan must not advance the checkpoint.
    checkpoint = crud.verify_audit_chain(db, "tenant-a", limit=3, use_checkpoint=True)
    assert checkpoint["chain_intact"] is False
    stored = db.execute(
        text("SELECT COUNT(*) FROM audit_chain_checkpoints")
    ).scalar()
    assert stored == 0
