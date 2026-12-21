import csv
import hashlib
import hmac
import io
import json
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import and_, func, or_, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from models import (
    AuditChainAnchor,
    AuditChainCheckpoint,
    AuditLog,
    CompliancePolicy,
    ComplianceViolation,
    DataRetentionPolicy,
    GDPRConsentRecord,
    ReportDefinition,
    ReportRun,
)


HASH_SALT: str = ""
ANCHOR_SIGNING_KEY: str = ""

# Fallback serialization for dialects without advisory locks (SQLite in local
# runs). PostgreSQL writers are serialized by a transaction-scoped advisory
# lock so every service instance shares the same mutex.
_tenant_thread_locks: dict[str, threading.Lock] = {}
_tenant_thread_locks_guard = threading.Lock()

CHAIN_RETRY_ATTEMPTS = 5

_VERIFY_BATCH_SIZE = 500


def configure_hash_salt(salt: str) -> None:
    global HASH_SALT
    HASH_SALT = salt


def configure_anchor_signing_key(key: str) -> None:
    global ANCHOR_SIGNING_KEY
    ANCHOR_SIGNING_KEY = key or HASH_SALT


def _compute_hash(
    previous_hash: str,
    event_type: str,
    actor_id: str,
    action: Optional[str],
    resource_type: Optional[str],
    resource_id: Optional[str],
    created_at: datetime,
) -> str:
    raw = (
        str(previous_hash or "")
        + str(event_type or "")
        + str(actor_id or "")
        + str(action or "")
        + str(resource_type or "")
        + str(resource_id or "")
        + created_at.isoformat()
        + HASH_SALT
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _advisory_lock_key(tenant_id: str) -> int:
    digest = hashlib.sha256(f"audit-chain::{tenant_id}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


@contextmanager
def _tenant_write_lock(db: Session, tenant_id: str):
    """Serialize chain writers for a tenant.

    PostgreSQL takes a transaction-scoped advisory lock so writers in other
    processes and service instances are serialized too; the in-process lock
    covers dialects without advisory locks and keeps local test runs honest
    about ordering.
    """
    with _tenant_thread_locks_guard:
        lock = _tenant_thread_locks.get(tenant_id)
        if lock is None:
            lock = threading.Lock()
            _tenant_thread_locks[tenant_id] = lock
    with lock:
        bind = db.get_bind()
        dialect = getattr(getattr(bind, "dialect", None), "name", "")
        if dialect == "postgresql":
            db.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": _advisory_lock_key(tenant_id)},
            )
        yield


def _sign_anchor(
    tenant_id: str, head_hash: str, last_sequence: int, entry_count: int
) -> str:
    key = ANCHOR_SIGNING_KEY or HASH_SALT
    raw = f"{tenant_id}|{head_hash}|{last_sequence}|{entry_count}"
    return hmac.new(key.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()


def _verify_anchor_signature(
    tenant_id: str, head_hash: str, last_sequence: int, entry_count: int, signature: str
) -> bool:
    expected = _sign_anchor(tenant_id, head_hash, last_sequence, entry_count)
    return hmac.compare_digest(expected, signature or "")


def _get_latest_entry_for_tenant(db: Session, tenant_id: str) -> Optional[AuditLog]:
    return (
        db.query(AuditLog)
        .filter(AuditLog.tenant_id == tenant_id)
        .order_by(
            AuditLog.sequence.desc(),
            AuditLog.created_at.desc(),
            AuditLog.id.desc(),
        )
        .first()
    )


def _get_latest_hash_for_tenant(db: Session, tenant_id: str) -> Optional[str]:
    entry = _get_latest_entry_for_tenant(db, tenant_id)
    return entry.hash if entry else None


def _next_sequence_for_tenant(db: Session, tenant_id: str) -> int:
    with db.no_autoflush:
        current_max = (
            db.query(func.max(AuditLog.sequence))
            .filter(AuditLog.tenant_id == tenant_id)
            .scalar()
        )
    return int(current_max or 0) + 1


def _upsert_chain_anchor(
    db: Session, tenant_id: str, head_hash: str, last_sequence: int, now: datetime
) -> AuditChainAnchor:
    anchor = (
        db.query(AuditChainAnchor)
        .filter(AuditChainAnchor.tenant_id == tenant_id)
        .first()
    )
    if anchor is None:
        anchor = AuditChainAnchor(
            tenant_id=tenant_id,
            head_hash=head_hash,
            last_sequence=last_sequence,
            entry_count=0,
            signature="",
            anchored_at=now,
        )
        db.add(anchor)
    anchor.head_hash = head_hash
    anchor.last_sequence = last_sequence
    anchor.entry_count = int(anchor.entry_count or 0) + 1
    anchor.signature = _sign_anchor(
        tenant_id, head_hash, last_sequence, anchor.entry_count
    )
    anchor.anchored_at = now
    return anchor


def get_chain_anchor(db: Session, tenant_id: str) -> Optional[AuditChainAnchor]:
    tenant_id = _require_tenant(tenant_id)
    return (
        db.query(AuditChainAnchor)
        .filter(AuditChainAnchor.tenant_id == tenant_id)
        .first()
    )


def _require_tenant(tenant_id) -> str:
    if not tenant_id or not str(tenant_id).strip():
        raise ValueError("tenant_id is required")
    return str(tenant_id).strip()


def _paginate_query(query, page: int, page_size: int):
    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


def _build_date_filter(model_field, start_date: Optional[datetime], end_date: Optional[datetime]):
    clauses = []
    if start_date:
        clauses.append(model_field >= start_date)
    if end_date:
        clauses.append(model_field <= end_date)
    return clauses


def require_fields(data: dict, fields: list) -> None:
    if not isinstance(data, dict):
        raise ValueError("Request body must be a JSON object")
    missing = [f for f in fields if data.get(f) in (None, "")]
    if missing:
        raise ValueError(f"Missing required fields: {', '.join(missing)}")


def resolve_tenant(data: dict, context_tenant: Optional[str] = None) -> str:
    body_tenant = data.get("tenant_id") if isinstance(data, dict) else None
    if context_tenant:
        if body_tenant and body_tenant != context_tenant:
            raise ValueError("Tenant mismatch between context and body")
        return context_tenant
    if not body_tenant:
        raise ValueError("Missing required fields: tenant_id")
    return body_tenant


class MassAssignmentError(ValueError):
    pass


def apply_updates(obj, data: dict[str, Any], allowed_fields: set):
    unknown = [k for k in data.keys() if k not in allowed_fields]
    if unknown:
        raise MassAssignmentError(f"Unknown or read-only fields: {', '.join(sorted(unknown))}")
    for key in allowed_fields:
        if key in data and data[key] is not None:
            setattr(obj, key, data[key])
    return obj


COMPLIANCE_POLICY_UPDATE_FIELDS = frozenset({"name", "description", "category", "severity", "rules", "enabled"})


# ── Audit Logs ──────────────────────────────────────────────────────────────

def create_audit_log(db: Session, data: dict[str, Any], salt: str) -> AuditLog:
    require_fields(data, ["tenant_id", "event_type", "actor_id"])
    tenant_id = _require_tenant(data["tenant_id"])

    last_error: Optional[Exception] = None
    for _ in range(CHAIN_RETRY_ATTEMPTS):
        try:
            return _create_audit_log_once(db, data, salt, tenant_id)
        except IntegrityError as exc:
            # Belt and braces behind the tenant lock: if a competing writer
            # (for example an older instance without the lock) still races the
            # unique (tenant_id, sequence) index, re-read and retry.
            db.rollback()
            last_error = exc
    raise last_error if last_error else RuntimeError("Could not append audit log entry")


def _create_audit_log_once(
    db: Session, data: dict[str, Any], salt: str, tenant_id: str
) -> AuditLog:
    with _tenant_write_lock(db, tenant_id):
        previous_entry = _get_latest_entry_for_tenant(db, tenant_id)
        previous_hash = previous_entry.hash if previous_entry else ""
        sequence = _next_sequence_for_tenant(db, tenant_id)
        now = datetime.now(timezone.utc)

        entry_hash = _compute_hash(
            previous_hash=previous_hash,
            event_type=data["event_type"],
            actor_id=data["actor_id"],
            action=data.get("action"),
            resource_type=data.get("resource_type"),
            resource_id=data.get("resource_id"),
            created_at=now,
        )

        log = AuditLog(
            tenant_id=tenant_id,
            event_type=data["event_type"],
            actor_id=data["actor_id"],
            actor_email=data.get("actor_email"),
            action=data.get("action"),
            resource_type=data.get("resource_type"),
            resource_id=data.get("resource_id"),
            old_value=data.get("old_value"),
            new_value=data.get("new_value"),
            ip_address=data.get("ip_address"),
            user_agent=data.get("user_agent"),
            session_id=data.get("session_id"),
            device_fingerprint=data.get("device_fingerprint"),
            hash=entry_hash,
            previous_hash=previous_hash or None,
            sequence=sequence,
            metadata=data.get("metadata"),
            created_at=now,
        )
        db.add(log)
        _upsert_chain_anchor(db, tenant_id, entry_hash, sequence, now)
        db.commit()
        db.refresh(log)
        return log


def get_audit_log(db: Session, log_id: UUID) -> Optional[AuditLog]:
    return db.query(AuditLog).filter(AuditLog.id == log_id).first()


def list_audit_logs(
    db: Session,
    tenant_id: str,
    event_type: Optional[str] = None,
    actor_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    action: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    page: int = 1,
    page_size: int = 50,
):
    tenant_id = _require_tenant(tenant_id)
    q = db.query(AuditLog)

    filters = [AuditLog.tenant_id == tenant_id]
    if event_type:
        filters.append(AuditLog.event_type == event_type)
    if actor_id:
        filters.append(AuditLog.actor_id == actor_id)
    if resource_type:
        filters.append(AuditLog.resource_type == resource_type)
    if action:
        filters.append(AuditLog.action == action)

    date_filters = _build_date_filter(AuditLog.created_at, start_date, end_date)
    filters.extend(date_filters)

    if filters:
        q = q.filter(and_(*filters))

    q = q.order_by(
        AuditLog.created_at.desc(), AuditLog.sequence.desc(), AuditLog.id.desc()
    )
    return _paginate_query(q, page, page_size)


def export_audit_logs_csv(
    db: Session,
    tenant_id: str,
    event_type: Optional[str] = None,
    actor_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> str:
    tenant_id = _require_tenant(tenant_id)
    q = db.query(AuditLog)
    filters = [AuditLog.tenant_id == tenant_id]
    if event_type:
        filters.append(AuditLog.event_type == event_type)
    if actor_id:
        filters.append(AuditLog.actor_id == actor_id)
    if resource_type:
        filters.append(AuditLog.resource_type == resource_type)
    date_filters = _build_date_filter(AuditLog.created_at, start_date, end_date)
    filters.extend(date_filters)
    if filters:
        q = q.filter(and_(*filters))
    q = q.order_by(
        AuditLog.created_at.asc(), AuditLog.sequence.asc(), AuditLog.id.asc()
    )

    logs = q.all()

    # Neutralise cells that would be evaluated as formulas by Excel/
    # LibreOffice (OWASP CSV injection). Actor id, action, resource id and
    # similar fields can originate from attacker-influenced data.
    def _safe(v):
        text = str(v) if v is not None else ""
        if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + text
        return text

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "tenant_id", "event_type", "actor_id", "actor_email",
        "action", "resource_type", "resource_id", "ip_address",
        "session_id", "hash", "previous_hash", "created_at",
    ])
    for log in logs:
        writer.writerow([
            _safe(log.id), _safe(log.tenant_id), _safe(log.event_type), _safe(log.actor_id),
            _safe(log.actor_email or ""), _safe(log.action or ""), _safe(log.resource_type or ""),
            _safe(log.resource_id or ""), _safe(log.ip_address or ""), _safe(log.session_id or ""),
            _safe(log.hash), _safe(log.previous_hash or ""),
            _safe(log.created_at.isoformat() if log.created_at else ""),
        ])
    return output.getvalue()


def export_audit_logs_json(
    db: Session,
    tenant_id: str,
    event_type: Optional[str] = None,
    actor_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> str:
    tenant_id = _require_tenant(tenant_id)
    q = db.query(AuditLog)
    filters = [AuditLog.tenant_id == tenant_id]
    if event_type:
        filters.append(AuditLog.event_type == event_type)
    if actor_id:
        filters.append(AuditLog.actor_id == actor_id)
    if resource_type:
        filters.append(AuditLog.resource_type == resource_type)
    date_filters = _build_date_filter(AuditLog.created_at, start_date, end_date)
    filters.extend(date_filters)
    if filters:
        q = q.filter(and_(*filters))
    q = q.order_by(
        AuditLog.created_at.asc(), AuditLog.sequence.asc(), AuditLog.id.asc()
    )

    logs = q.all()
    result = []
    for log in logs:
        result.append({
            "id": str(log.id),
            "tenant_id": log.tenant_id,
            "event_type": log.event_type,
            "actor_id": log.actor_id,
            "actor_email": log.actor_email,
            "action": log.action,
            "resource_type": log.resource_type,
            "resource_id": log.resource_id,
            "ip_address": log.ip_address,
            "user_agent": log.user_agent,
            "session_id": log.session_id,
            "device_fingerprint": log.device_fingerprint,
            "hash": log.hash,
            "previous_hash": log.previous_hash,
            "created_at": log.created_at.isoformat() if log.created_at else None,
        })
    return json.dumps(result, indent=2, default=str)


# ── Compliance Policies ─────────────────────────────────────────────────────

def list_policies(
    db: Session,
    tenant_id: str,
    category: Optional[str] = None,
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
):
    tenant_id = _require_tenant(tenant_id)
    q = db.query(CompliancePolicy)
    filters = [CompliancePolicy.tenant_id == tenant_id]
    if category:
        filters.append(CompliancePolicy.category == category)
    if enabled is not None:
        filters.append(CompliancePolicy.enabled == enabled)
    if filters:
        q = q.filter(and_(*filters))
    q = q.order_by(CompliancePolicy.created_at.desc())
    return _paginate_query(q, page, page_size)


def get_policy(db: Session, policy_id: UUID) -> Optional[CompliancePolicy]:
    return db.query(CompliancePolicy).filter(CompliancePolicy.id == policy_id).first()


def create_policy(db: Session, data: dict[str, Any]) -> CompliancePolicy:
    require_fields(data, ["tenant_id", "name"])
    policy = CompliancePolicy(
        tenant_id=data["tenant_id"],
        name=data["name"],
        description=data.get("description"),
        category=data.get("category"),
        severity=data.get("severity"),
        rules=data.get("rules"),
        enabled=data.get("enabled", True),
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


def update_policy(
    db: Session, policy_id: UUID, data: dict[str, Any], tenant_id: str
) -> Optional[CompliancePolicy]:
    tenant_id = _require_tenant(tenant_id)
    policy = (
        db.query(CompliancePolicy)
        .filter(
            CompliancePolicy.id == policy_id,
            CompliancePolicy.tenant_id == tenant_id,
        )
        .first()
    )
    if not policy:
        return None
    apply_updates(policy, data, COMPLIANCE_POLICY_UPDATE_FIELDS)
    policy.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(policy)
    return policy


def delete_policy(db: Session, policy_id: UUID, tenant_id: str) -> bool:
    tenant_id = _require_tenant(tenant_id)
    policy = (
        db.query(CompliancePolicy)
        .filter(
            CompliancePolicy.id == policy_id,
            CompliancePolicy.tenant_id == tenant_id,
        )
        .first()
    )
    if not policy:
        return False
    db.delete(policy)
    db.commit()
    return True


# ── Compliance Violations ───────────────────────────────────────────────────

def list_violations(
    db: Session,
    tenant_id: str,
    policy_id: Optional[UUID] = None,
    employee_id: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    page: int = 1,
    page_size: int = 50,
):
    tenant_id = _require_tenant(tenant_id)
    q = db.query(ComplianceViolation)
    filters = [ComplianceViolation.tenant_id == tenant_id]
    if policy_id:
        filters.append(ComplianceViolation.policy_id == policy_id)
    if employee_id:
        filters.append(ComplianceViolation.employee_id == employee_id)
    if severity:
        filters.append(ComplianceViolation.severity == severity)
    if status:
        filters.append(ComplianceViolation.status == status)
    date_filters = _build_date_filter(ComplianceViolation.detected_at, start_date, end_date)
    filters.extend(date_filters)
    if filters:
        q = q.filter(and_(*filters))
    q = q.order_by(ComplianceViolation.detected_at.desc())
    return _paginate_query(q, page, page_size)


def create_violation(db: Session, data: dict[str, Any]) -> ComplianceViolation:
    require_fields(data, ["tenant_id", "description"])
    violation = ComplianceViolation(
        tenant_id=data["tenant_id"],
        policy_id=data.get("policy_id"),
        employee_id=data.get("employee_id"),
        description=data["description"],
        severity=data.get("severity"),
        evidence=data.get("evidence"),
        assigned_to=data.get("assigned_to"),
    )
    db.add(violation)
    db.commit()
    db.refresh(violation)
    return violation


def update_violation_status(
    db: Session, violation_id: UUID, status: str
) -> Optional[ComplianceViolation]:
    violation = db.query(ComplianceViolation).filter(ComplianceViolation.id == violation_id).first()
    if not violation:
        return None
    violation.status = status
    if status == "REMEDIATED":
        violation.remediated_at = datetime.now(timezone.utc)
    else:
        violation.remediated_at = None
    db.commit()
    db.refresh(violation)
    return violation


# ── Compliance Summary ──────────────────────────────────────────────────────

def get_compliance_summary(db: Session, tenant_id: str) -> dict:
    total = db.query(ComplianceViolation).filter(
        ComplianceViolation.tenant_id == tenant_id
    ).count()
    open_count = db.query(ComplianceViolation).filter(
        ComplianceViolation.tenant_id == tenant_id,
        ComplianceViolation.status.in_(["OPEN", "INVESTIGATING"]),
    ).count()

    severity_rows = (
        db.query(ComplianceViolation.severity, func.count(ComplianceViolation.id))
        .filter(ComplianceViolation.tenant_id == tenant_id)
        .group_by(ComplianceViolation.severity)
        .all()
    )
    by_severity = {row[0] or "UNKNOWN": row[1] for row in severity_rows}

    status_rows = (
        db.query(ComplianceViolation.status, func.count(ComplianceViolation.id))
        .filter(ComplianceViolation.tenant_id == tenant_id)
        .group_by(ComplianceViolation.status)
        .all()
    )
    by_status = {row[0]: row[1] for row in status_rows}

    policy_rows = (
        db.query(
            CompliancePolicy.name, func.count(ComplianceViolation.id)
        )
        .join(ComplianceViolation, ComplianceViolation.policy_id == CompliancePolicy.id)
        .filter(ComplianceViolation.tenant_id == tenant_id)
        .group_by(CompliancePolicy.name)
        .all()
    )
    by_policy = {row[0]: row[1] for row in policy_rows}

    seven_days_ago = datetime.now(timezone.utc) - timedelta(days=7)
    trend_rows = (
        db.query(
            func.date_trunc("day", ComplianceViolation.detected_at).label("day"),
            func.count(ComplianceViolation.id),
        )
        .filter(
            ComplianceViolation.tenant_id == tenant_id,
            ComplianceViolation.detected_at >= seven_days_ago,
        )
        .group_by(func.date_trunc("day", ComplianceViolation.detected_at))
        .order_by(func.date_trunc("day", ComplianceViolation.detected_at).asc())
        .all()
    )
    recent_trend = [
        {"date": str(row[0]), "count": row[1]} for row in trend_rows
    ]

    return {
        "total_violations": total,
        "open_violations": open_count,
        "by_severity": by_severity,
        "by_policy": by_policy,
        "by_status": by_status,
        "recent_trend": recent_trend,
    }


# ── Compliance Scan ─────────────────────────────────────────────────────────

def trigger_compliance_scan(db: Session, tenant_id: str) -> list[ComplianceViolation]:
    policies = (
        db.query(CompliancePolicy)
        .filter(
            CompliancePolicy.tenant_id == tenant_id,
            CompliancePolicy.enabled == True,
        )
        .all()
    )
    new_violations: list[ComplianceViolation] = []

    for policy in policies:
        if not policy.rules:
            continue
        rules = policy.rules if isinstance(policy.rules, dict) else {}

        conditions = rules.get("conditions", [])
        for condition in conditions:
            violation = _evaluate_condition(db, tenant_id, policy, condition)
            if violation:
                db.add(violation)
                new_violations.append(violation)

    if new_violations:
        db.commit()
        for v in new_violations:
            db.refresh(v)

    return new_violations


def _evaluate_condition(
    db: Session, tenant_id: str, policy: CompliancePolicy, condition: dict
) -> Optional[ComplianceViolation]:
    field = condition.get("field", "")
    operator = condition.get("operator", "eq")
    value = condition.get("value")

    if field == "audit.action" and operator == "eq":
        count = (
            db.query(AuditLog)
            .filter(
                AuditLog.tenant_id == tenant_id,
                AuditLog.action == value,
            )
            .count()
        )
        threshold = condition.get("threshold", 0)
        if count > threshold:
            return ComplianceViolation(
                tenant_id=tenant_id,
                policy_id=policy.id,
                description=condition.get(
                    "message", f"Policy '{policy.name}' violated: {condition}"
                ),
                severity=policy.severity or "MEDIUM",
                evidence={"condition": condition, "triggered_count": count},
            )

    if field == "audit.event_type" and operator == "exists":
        count = (
            db.query(AuditLog)
            .filter(
                AuditLog.tenant_id == tenant_id,
                AuditLog.event_type == value,
            )
            .count()
        )
        if count > 0:
            return ComplianceViolation(
                tenant_id=tenant_id,
                policy_id=policy.id,
                description=condition.get(
                    "message", f"Policy '{policy.name}' violated: {condition}"
                ),
                severity=policy.severity or "MEDIUM",
                evidence={"condition": condition, "triggered_count": count},
            )

    if field == "consent" and operator == "missing":
        employee_id = condition.get("employee_id")
        consent_type = condition.get("consent_type")
        if employee_id and consent_type:
            existing = (
                db.query(GDPRConsentRecord)
                .filter(
                    GDPRConsentRecord.employee_id == employee_id,
                    GDPRConsentRecord.consent_type == consent_type,
                    GDPRConsentRecord.granted == True,
                )
                .first()
            )
            if not existing:
                return ComplianceViolation(
                    tenant_id=tenant_id,
                    policy_id=policy.id,
                    employee_id=employee_id,
                    description=condition.get(
                        "message",
                        f"Missing {consent_type} consent for employee {employee_id}",
                    ),
                    severity=policy.severity or "HIGH",
                    evidence={"condition": condition},
                )

    return None


# ── Compliance Reports ──────────────────────────────────────────────────────

def generate_compliance_report(
    db: Session, tenant_id: str, report_type: str
) -> dict:
    policies = (
        db.query(CompliancePolicy)
        .filter(CompliancePolicy.tenant_id == tenant_id)
        .all()
    )
    violations = (
        db.query(ComplianceViolation)
        .filter(ComplianceViolation.tenant_id == tenant_id)
        .all()
    )

    total_policies = len(policies)
    enabled_policies = sum(1 for p in policies if p.enabled)
    total_violations = len(violations)
    open_violations = sum(
        1 for v in violations if v.status in ("OPEN", "INVESTIGATING")
    )
    remediated_violations = sum(1 for v in violations if v.status == "REMEDIATED")

    findings = []
    recommendations = []

    if report_type.upper() == "SOC2":
        security_policies = [p for p in policies if p.category == "SOC2"]
        if not security_policies:
            recommendations.append(
                "Define SOC2-specific security policies"
            )
        for v in violations:
            if v.status in ("OPEN", "INVESTIGATING"):
                findings.append({
                    "type": "SOC2 Security",
                    "description": v.description,
                    "severity": v.severity,
                    "status": v.status,
                })
        if open_violations > 0:
            recommendations.append(
                f"Remediate {open_violations} open violations to achieve SOC2 compliance"
            )
        recommendations.append("Implement access controls and monitoring (CC6)")
        recommendations.append("Establish change management procedures (CC8)")

    elif report_type.upper() == "GDPR":
        consent_count = (
            db.query(GDPRConsentRecord)
            .filter(GDPRConsentRecord.tenant_id == tenant_id)
            .count()
        )
        if consent_count == 0:
            findings.append({
                "type": "GDPR Consent",
                "description": "No GDPR consent records found",
                "severity": "HIGH",
                "status": "OPEN",
            })
            recommendations.append("Implement consent management system")
        recommendations.append("Ensure Data Processing Agreements are in place")
        recommendations.append("Verify Right to be Forgotten mechanism")
        recommendations.append("Review data retention policies")

    elif report_type.upper() == "ISO27001":
        if total_policies == 0:
            recommendations.append("Define ISMS policies and controls")
        recommendations.append("Implement risk assessment framework (Clause 6.1)")
        recommendations.append("Establish internal audit program (Clause 9.2)")
        recommendations.append("Define corrective action process (Clause 10.1)")
        if open_violations > 0:
            findings.append({
                "type": "ISO27001 Non-conformity",
                "description": f"{open_violations} open non-conformities detected",
                "severity": "HIGH",
                "status": "OPEN",
            })

    status = "NON_COMPLIANT" if open_violations > 0 else "COMPLIANT"

    return {
        "category": report_type.upper(),
        "generated_at": datetime.now(timezone.utc),
        "tenant_id": tenant_id,
        "total_policies": total_policies,
        "enabled_policies": enabled_policies,
        "total_violations": total_violations,
        "open_violations": open_violations,
        "remediated_violations": remediated_violations,
        "status": status,
        "findings": findings,
        "recommendations": recommendations,
    }


# ── Data Retention Policies ─────────────────────────────────────────────────

def list_retention_policies(db: Session, tenant_id: str):
    tenant_id = _require_tenant(tenant_id)
    q = db.query(DataRetentionPolicy).filter(DataRetentionPolicy.tenant_id == tenant_id)
    return q.all()


def create_retention_policy(db: Session, data: dict[str, Any]) -> DataRetentionPolicy:
    require_fields(data, ["resource_type", "retention_days"])
    policy = DataRetentionPolicy(
        tenant_id=data.get("tenant_id"),
        resource_type=data["resource_type"],
        retention_days=data["retention_days"],
        action=data.get("action"),
        enabled=data.get("enabled", True),
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


# ── GDPR ────────────────────────────────────────────────────────────────────

def get_consents(
    db: Session, employee_id: str, tenant_id: str
) -> list[GDPRConsentRecord]:
    tenant_id = _require_tenant(tenant_id)
    q = db.query(GDPRConsentRecord).filter(
        GDPRConsentRecord.employee_id == employee_id
    )
    q = q.filter(GDPRConsentRecord.tenant_id == tenant_id)
    return q.order_by(GDPRConsentRecord.granted_at.desc()).all()


def record_consent(db: Session, data: dict[str, Any]) -> GDPRConsentRecord:
    require_fields(data, ["employee_id", "consent_type"])
    if data.get("granted") is None:
        raise ValueError("Missing required fields: granted")
    if data.get("granted"):
        revoked_at = None
    else:
        revoked_at = datetime.now(timezone.utc)

    consent = GDPRConsentRecord(
        tenant_id=data.get("tenant_id"),
        employee_id=data["employee_id"],
        consent_type=data["consent_type"],
        granted=data["granted"],
        revoked_at=revoked_at,
        ip_address=data.get("ip_address"),
    )
    db.add(consent)
    db.commit()
    db.refresh(consent)
    return consent


def right_to_be_forgotten(
    db: Session, employee_id: str, tenant_id: str
) -> dict:
    tenant_id = _require_tenant(tenant_id)
    base_filters = [GDPRConsentRecord.employee_id == employee_id]
    base_filters.append(GDPRConsentRecord.tenant_id == tenant_id)

    consent_records = (
        db.query(GDPRConsentRecord)
        .filter(and_(*base_filters))
        .all()
    )
    deleted_consent_count = len(consent_records)
    for record in consent_records:
        db.delete(record)

    audit_filters = [AuditLog.actor_id == employee_id]
    audit_filters.append(AuditLog.tenant_id == tenant_id)

    audit_logs = (
        db.query(AuditLog)
        .filter(and_(*audit_filters))
        .all()
    )
    deleted_audit_count = len(audit_logs)
    for log in audit_logs:
        db.delete(log)

    db.commit()

    return {
        "employee_id": employee_id,
        "deleted_consent_records": deleted_consent_count,
        "deleted_audit_logs": deleted_audit_count,
        "anonymized_audit_logs": 0,
        "message": "Right to be forgotten executed successfully",
    }


def data_portability(
    db: Session, employee_id: str, tenant_id: str
) -> dict:
    tenant_id = _require_tenant(tenant_id)
    consents = get_consents(db, employee_id, tenant_id)

    v_filters = [ComplianceViolation.employee_id == employee_id]
    v_filters.append(ComplianceViolation.tenant_id == tenant_id)
    violations = (
        db.query(ComplianceViolation)
        .filter(and_(*v_filters))
        .all()
    )

    a_filters = [AuditLog.actor_id == employee_id]
    a_filters.append(AuditLog.tenant_id == tenant_id)

    from schemas import AuditLogResponse, ComplianceViolationResponse, GDPRConsentResponse

    audit_events_raw = (
        db.query(AuditLog)
        .filter(and_(*a_filters))
        .order_by(
            AuditLog.created_at.desc(), AuditLog.sequence.desc(), AuditLog.id.desc()
        )
        .limit(500)
        .all()
    )

    return {
        "employee_id": employee_id,
        "consents": [
            {
                "id": str(c.id),
                "tenant_id": c.tenant_id,
                "employee_id": c.employee_id,
                "consent_type": c.consent_type,
                "granted": c.granted,
                "granted_at": c.granted_at.isoformat() if c.granted_at else None,
                "revoked_at": c.revoked_at.isoformat() if c.revoked_at else None,
                "ip_address": c.ip_address,
            }
            for c in consents
        ],
        "violations": [
            {
                "id": str(v.id),
                "tenant_id": v.tenant_id,
                "policy_id": str(v.policy_id) if v.policy_id else None,
                "employee_id": v.employee_id,
                "description": v.description,
                "severity": v.severity,
                "status": v.status,
                "detected_at": v.detected_at.isoformat() if v.detected_at else None,
                "remediated_at": v.remediated_at.isoformat() if v.remediated_at else None,
                "evidence": v.evidence,
                "assigned_to": v.assigned_to,
            }
            for v in violations
        ],
        "audit_events": [
            {
                "id": str(a.id),
                "tenant_id": a.tenant_id,
                "event_type": a.event_type,
                "actor_id": a.actor_id,
                "actor_email": a.actor_email,
                "action": a.action,
                "resource_type": a.resource_type,
                "resource_id": a.resource_id,
                "ip_address": a.ip_address,
                "user_agent": a.user_agent,
                "session_id": a.session_id,
                "hash": a.hash,
                "previous_hash": a.previous_hash,
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "metadata": a.metadata,
            }
            for a in audit_events_raw
        ],
        "exported_at": datetime.now(timezone.utc).isoformat(),
    }


# ── Chain Integrity ─────────────────────────────────────────────────────────

MAX_VERIFY_LIMIT = 10000


def verify_audit_chain(
    db: Session,
    tenant_id: str,
    batch_size: int = _VERIFY_BATCH_SIZE,
    from_id: Optional[int] = None,
    to_id: Optional[int] = None,
    limit: Optional[int] = None,
    use_checkpoint: bool = False,
) -> dict:
    """Walk the tenant chain in bounded, resumable batches.

    Ordering is (sequence, created_at, id) so tied timestamps and batched
    reads always see the same order. ``limit`` caps how many entries this
    call scans; ``from_id``/``to_id`` bound the sequence range. With
    ``use_checkpoint`` the walk resumes after the tenant's stored checkpoint
    and advances it only when the scanned prefix was intact. The stored head
    anchor (which catches entries removed from the newest end) is compared
    only when the walk actually reaches the head of the chain.
    """
    tenant_id = _require_tenant(tenant_id)
    if limit is not None:
        if limit < 1:
            raise ValueError("limit must be positive")
        limit = min(limit, MAX_VERIFY_LIMIT)

    checkpoint = None
    resumed_from: Optional[int] = None
    if use_checkpoint and from_id is None:
        checkpoint = (
            db.query(AuditChainCheckpoint)
            .filter(AuditChainCheckpoint.tenant_id == tenant_id)
            .first()
        )
        if checkpoint is not None and checkpoint.last_verified_id:
            resumed_from = checkpoint.last_verified_id
            from_id = resumed_from

    issues: list[dict] = []
    index = 0
    total_entries = 0
    batches = 0
    first_sequence: Optional[int] = None
    expected_prev_hash = ""
    if resumed_from is not None and checkpoint is not None:
        expected_prev_hash = checkpoint.last_hash or ""
    elif from_id is not None:
        predecessor = (
            db.query(AuditLog)
            .filter(
                AuditLog.tenant_id == tenant_id,
                AuditLog.sequence.isnot(None),
                AuditLog.sequence <= from_id,
            )
            .order_by(AuditLog.sequence.desc())
            .first()
        )
        if predecessor is not None:
            expected_prev_hash = predecessor.hash or ""

    last_hash = expected_prev_hash
    last_sequence = from_id if resumed_from is not None else (from_id or 0)
    cursor = from_id

    while True:
        take = batch_size
        if limit is not None:
            remaining = limit - total_entries
            if remaining <= 0:
                break
            take = min(batch_size, remaining)
        query = db.query(AuditLog).filter(
            AuditLog.tenant_id == tenant_id,
            AuditLog.sequence.isnot(None),
        )
        if cursor is not None:
            query = query.filter(AuditLog.sequence > cursor)
        if to_id is not None:
            query = query.filter(AuditLog.sequence <= to_id)
        batch = (
            query
            .order_by(
                AuditLog.sequence.asc(),
                AuditLog.created_at.asc(),
                AuditLog.id.asc(),
            )
            .limit(take)
            .all()
        )
        if not batch:
            break
        batches += 1
        for entry in batch:
            if (entry.previous_hash or "") != expected_prev_hash:
                issues.append({
                    "index": index,
                    "id": str(entry.id),
                    "issue": "previous_hash mismatch",
                    "expected": expected_prev_hash,
                    "found": entry.previous_hash or "",
                })

            expected_hash = _compute_hash(
                previous_hash=expected_prev_hash,
                event_type=entry.event_type,
                actor_id=entry.actor_id,
                action=entry.action,
                resource_type=entry.resource_type,
                resource_id=entry.resource_id,
                created_at=entry.created_at,
            )
            if entry.hash != expected_hash:
                issues.append({
                    "index": index,
                    "id": str(entry.id),
                    "issue": "hash mismatch - entry has been tampered with",
                    "expected": expected_hash,
                    "found": entry.hash,
                })
            if first_sequence is None:
                first_sequence = entry.sequence
            expected_prev_hash = entry.hash
            last_hash = entry.hash
            last_sequence = entry.sequence or last_sequence
            index += 1
        total_entries += len(batch)
        cursor = batch[-1].sequence
        if len(batch) < take:
            break

    has_more = False
    if cursor is not None:
        remaining_query = db.query(func.count(AuditLog.id)).filter(
            AuditLog.tenant_id == tenant_id,
            AuditLog.sequence.isnot(None),
            AuditLog.sequence > cursor,
        )
        if to_id is not None:
            remaining_query = remaining_query.filter(AuditLog.sequence <= to_id)
        has_more = (remaining_query.scalar() or 0) > 0

    checkpoint_result: dict = {"used": False, "present": checkpoint is not None}
    if use_checkpoint and total_entries > 0 and not issues:
        if checkpoint is None:
            checkpoint = AuditChainCheckpoint(tenant_id=tenant_id)
        checkpoint.last_verified_id = last_sequence
        checkpoint.last_hash = last_hash or ""
        checkpoint.verified_at = datetime.now(timezone.utc)
        db.merge(checkpoint)
        db.commit()
        checkpoint_result = {
            "used": True,
            "present": True,
            "last_verified_id": last_sequence,
            "last_hash": last_hash,
        }
    elif checkpoint is not None:
        checkpoint_result.update({
            "last_verified_id": checkpoint.last_verified_id,
            "last_hash": checkpoint.last_hash,
        })

    reached_head = to_id is None and limit is None and not has_more
    anchor = (
        db.query(AuditChainAnchor)
        .filter(AuditChainAnchor.tenant_id == tenant_id)
        .first()
    )
    anchor_result: dict = {"present": False, "checked": bool(reached_head)}
    if anchor is not None and reached_head:
        signature_valid = _verify_anchor_signature(
            tenant_id,
            anchor.head_hash,
            anchor.last_sequence,
            anchor.entry_count,
            anchor.signature,
        )
        anchor_result = {
            "present": True,
            "head_hash": anchor.head_hash,
            "last_sequence": anchor.last_sequence,
            "entry_count": anchor.entry_count,
            "anchored_at": (
                anchor.anchored_at.isoformat() if anchor.anchored_at else None
            ),
            "signature_valid": signature_valid,
        }
        if not signature_valid:
            issues.append({
                "index": None,
                "id": None,
                "issue": "head anchor signature is invalid",
                "expected": "signed by the audit service key",
                "found": anchor.signature,
            })
        elif (
            anchor.entry_count != total_entries
            or anchor.head_hash != last_hash
            or anchor.last_sequence != last_sequence
        ):
            issues.append({
                "index": None,
                "id": None,
                "issue": (
                    "head anchor mismatch - entries were removed from the end "
                    "of the chain or appended outside the service"
                ),
                "expected": anchor.head_hash,
                "found": last_hash,
            })

    return {
        "tenant_id": tenant_id,
        "total_entries": total_entries,
        "chain_intact": len(issues) == 0,
        "issues": issues,
        "first_broken_link": issues[0] if issues else None,
        "verified_range": {
            "from_id": first_sequence,
            "to_id": last_sequence if total_entries else None,
        },
        "scanned_batches": batches,
        "has_more": has_more,
        "head": {
            "hash": last_hash,
            "sequence": last_sequence,
            "entry_count": total_entries,
        },
        "checkpoint": checkpoint_result,
        "anchor": anchor_result,
    }


def backfill_audit_sequences(db: Session, batch_size: int = 1000, max_batches: int = 100) -> int:
    """Assign sequence numbers to rows written before the column existed.

    Idempotent and ordered by (created_at, id) so the legacy chain keeps its
    original relative order; only rows with a NULL sequence are touched.
    """
    updated_total = 0
    for _ in range(max_batches):
        batch = (
            db.query(AuditLog)
            .filter(AuditLog.sequence.is_(None))
            .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
            .limit(batch_size)
            .all()
        )
        if not batch:
            break
        next_by_tenant: dict[str, int] = {}
        for row in batch:
            if row.tenant_id not in next_by_tenant:
                with db.no_autoflush:
                    current_max = (
                        db.query(func.max(AuditLog.sequence))
                        .filter(AuditLog.tenant_id == row.tenant_id)
                        .scalar()
                    )
                next_by_tenant[row.tenant_id] = int(current_max or 0)
            next_by_tenant[row.tenant_id] += 1
            row.sequence = next_by_tenant[row.tenant_id]
        db.commit()
        updated_total += len(batch)
    return updated_total


def sync_chain_anchors(db: Session) -> int:
    """Anchor tenants that have entries but no stored head anchor yet.

    Runs at startup so tenants predating the anchor table get a signed
    baseline from their current head; later tail deletions are then visible.
    """
    tenant_rows = (
        db.query(AuditLog.tenant_id)
        .outerjoin(
            AuditChainAnchor, AuditChainAnchor.tenant_id == AuditLog.tenant_id
        )
        .filter(AuditChainAnchor.tenant_id.is_(None))
        .distinct()
        .all()
    )
    created = 0
    for (tenant_id,) in tenant_rows:
        head = _get_latest_entry_for_tenant(db, tenant_id)
        if head is None:
            continue
        with db.no_autoflush:
            count = (
                db.query(func.count(AuditLog.id))
                .filter(AuditLog.tenant_id == tenant_id)
                .scalar()
            )
        now = datetime.now(timezone.utc)
        db.add(
            AuditChainAnchor(
                tenant_id=tenant_id,
                head_hash=head.hash,
                last_sequence=head.sequence or 0,
                entry_count=int(count or 0),
                signature=_sign_anchor(
                    tenant_id, head.hash, head.sequence or 0, int(count or 0)
                ),
                anchored_at=now,
            )
        )
        db.commit()
        created += 1
    return created

# ── Report Definitions & Runs ───────────────────────────────────────────────

REPORT_DEFINITION_UPDATE_FIELDS = frozenset({
    "name", "dataset", "filters", "columns", "schedule",
    "recipients", "required_role", "enabled",
})

REPORT_RUN_UPDATE_FIELDS = frozenset({
    "status", "rows", "attachment_name", "delivery_status",
    "delivery_detail", "error", "finished_at",
})


def list_report_definitions(
    db: Session,
    tenant_id: str,
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
):
    tenant_id = _require_tenant(tenant_id)
    q = db.query(ReportDefinition).filter(ReportDefinition.tenant_id == tenant_id)
    if enabled is not None:
        q = q.filter(ReportDefinition.enabled == enabled)
    q = q.order_by(ReportDefinition.created_at.desc())
    return _paginate_query(q, page, page_size)


def get_report_definition(
    db: Session, definition_id: UUID, tenant_id: Optional[str] = None
) -> Optional[ReportDefinition]:
    q = db.query(ReportDefinition).filter(ReportDefinition.id == definition_id)
    if tenant_id:
        q = q.filter(ReportDefinition.tenant_id == _require_tenant(tenant_id))
    return q.first()


def create_report_definition(
    db: Session,
    tenant_id: str,
    data: dict[str, Any],
    created_by: Optional[str] = None,
    next_run_at: Optional[datetime] = None,
) -> ReportDefinition:
    require_fields(data, ["name", "dataset"])
    definition = ReportDefinition(
        tenant_id=_require_tenant(tenant_id),
        name=data["name"],
        dataset=data["dataset"],
        filters=data.get("filters") or {},
        columns=data.get("columns") or [],
        schedule=data.get("schedule") or {},
        recipients=data.get("recipients") or [],
        required_role=data.get("required_role"),
        enabled=data.get("enabled", True),
        created_by=created_by or data.get("created_by"),
        next_run_at=next_run_at,
    )
    db.add(definition)
    db.commit()
    db.refresh(definition)
    return definition


def update_report_definition(
    db: Session,
    definition_id: UUID,
    data: dict[str, Any],
    tenant_id: Optional[str] = None,
) -> Optional[ReportDefinition]:
    definition = get_report_definition(db, definition_id, tenant_id)
    if not definition:
        return None
    apply_updates(definition, data, REPORT_DEFINITION_UPDATE_FIELDS)
    definition.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(definition)
    return definition


def delete_report_definition(
    db: Session, definition_id: UUID, tenant_id: Optional[str] = None
) -> bool:
    definition = get_report_definition(db, definition_id, tenant_id)
    if not definition:
        return False
    db.delete(definition)
    db.commit()
    return True


def mark_report_definition_ran(
    db: Session,
    definition: ReportDefinition,
    when: Optional[datetime] = None,
    next_run_at: Optional[datetime] = None,
) -> ReportDefinition:
    definition.last_run_at = when or datetime.now(timezone.utc)
    definition.next_run_at = next_run_at
    db.commit()
    db.refresh(definition)
    return definition


def create_report_run(
    db: Session,
    tenant_id: str,
    definition_id: UUID,
    trigger: str = "manual",
    run_as_role: Optional[str] = None,
) -> ReportRun:
    run = ReportRun(
        tenant_id=_require_tenant(tenant_id),
        definition_id=definition_id,
        status="RUNNING",
        trigger=trigger,
        run_as_role=run_as_role,
        started_at=datetime.now(timezone.utc),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def finish_report_run(db: Session, run_id: UUID, data: dict[str, Any]) -> Optional[ReportRun]:
    run = db.query(ReportRun).filter(ReportRun.id == run_id).first()
    if not run:
        return None
    apply_updates(run, data, REPORT_RUN_UPDATE_FIELDS)
    db.commit()
    db.refresh(run)
    return run


def list_report_runs(
    db: Session,
    tenant_id: str,
    definition_id: Optional[UUID] = None,
    status: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
):
    tenant_id = _require_tenant(tenant_id)
    q = db.query(ReportRun).filter(ReportRun.tenant_id == tenant_id)
    if definition_id:
        q = q.filter(ReportRun.definition_id == definition_id)
    if status:
        q = q.filter(ReportRun.status == status)
    q = q.order_by(ReportRun.created_at.desc())
    return _paginate_query(q, page, page_size)


def get_report_run(db: Session, run_id: UUID, tenant_id: str) -> Optional[ReportRun]:
    return (
        db.query(ReportRun)
        .filter(ReportRun.id == run_id, ReportRun.tenant_id == _require_tenant(tenant_id))
        .first()
    )


def set_report_definition_next_run(
    db: Session, definition: ReportDefinition, next_run_at: Optional[datetime]
) -> ReportDefinition:
    definition.next_run_at = next_run_at
    db.commit()
    db.refresh(definition)
    return definition


def get_due_report_definitions(
    db: Session, now: datetime, limit: int = 20, tenant_id: Optional[str] = None
):
    q = db.query(ReportDefinition).filter(
        ReportDefinition.enabled.is_(True),
        ReportDefinition.next_run_at.isnot(None),
        ReportDefinition.next_run_at <= now,
    )
    if tenant_id:
        q = q.filter(ReportDefinition.tenant_id == _require_tenant(tenant_id))
    return q.order_by(ReportDefinition.next_run_at.asc()).limit(limit).all()
