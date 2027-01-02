"""Database storage backends and schema migrations for Agent Firewall v4.0.

Supports SQLite out of the box and PostgreSQL via an optional DB-API 2.0 driver
(``psycopg`` or ``psycopg2``). Never constructs ``AuthorizationResult`` and
never touches private SDK control-plane state.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass, field
import os
import uuid
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence


class StorageError(RuntimeError):
    """Raised when storage configuration, connection, or migration fails."""


@dataclass(frozen=True)
class StorageConfig:
    """Validated configuration for durable platform storage."""

    backend: str = "sqlite"
    dsn: str = field(default="firewall.db", repr=False)

    @classmethod
    def from_env(cls) -> Optional[StorageConfig]:
        backend = os.environ.get("FIREWALL_STORAGE_BACKEND", "memory").lower().strip()
        if backend == "memory":
            if os.getenv("FIREWALL_POSTGRES_DSN") or os.getenv("FIREWALL_SQLITE_PATH"):
                raise StorageError("set FIREWALL_STORAGE_BACKEND for the configured database")
            return None
        if backend == "postgres":
            return cls(backend, os.getenv("FIREWALL_POSTGRES_DSN", ""))
        if backend == "sqlite":
            return cls(backend, os.getenv("FIREWALL_SQLITE_PATH", "firewall.db"))
        raise StorageError("invalid FIREWALL_STORAGE_BACKEND")

    def __post_init__(self) -> None:
        backend = str(self.backend).strip().lower()
        if backend not in ("sqlite", "postgres"):
            raise StorageError(f"unsupported storage backend: {self.backend!r}")
        if not isinstance(self.dsn, str) or not self.dsn.strip():
            raise StorageError("storage dsn must be a non-empty string")
        dsn = self.dsn.strip()
        if backend == "postgres" and not (
            dsn.startswith("postgres://") or dsn.startswith("postgresql://")
        ):
            raise StorageError("postgres dsn must start with postgres:// or postgresql://")
        object.__setattr__(self, "backend", backend)
        object.__setattr__(self, "dsn", dsn)

    def to_dict(self) -> dict[str, Any]:
        # Redact credentials if present in a PostgreSQL DSN.
        safe_dsn = self.dsn
        if self.backend == "postgres":
            safe_dsn = "postgresql://***"
        return {"backend": self.backend, "dsn": safe_dsn}


@dataclass(frozen=True)
class Migration:
    """One versioned, checksum-verified database schema migration."""

    version: int
    name: str
    sqlite_sql: str
    postgres_sql: str

    @property
    def checksum(self) -> str:
        payload = json.dumps(
            {
                "version": self.version,
                "name": self.name,
                "sqlite_sql": self.sqlite_sql.strip(),
                "postgres_sql": self.postgres_sql.strip(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def sql_for(self, dialect: str) -> str:
        if dialect == "sqlite":
            return self.sqlite_sql
        if dialect == "postgres":
            return self.postgres_sql
        raise StorageError(f"unsupported SQL dialect: {dialect!r}")


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="schema_migrations_and_audit_events",
        sqlite_sql="""
CREATE TABLE IF NOT EXISTS afw_audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    transport TEXT NOT NULL,
    action TEXT NOT NULL,
    allowed INTEGER,
    reason TEXT NOT NULL,
    execution_id TEXT,
    lease_id TEXT,
    payload_json TEXT NOT NULL,
    row_digest TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_audit_tenant_seq
    ON afw_audit_events (tenant_id, sequence);
""",
        postgres_sql="""
CREATE TABLE IF NOT EXISTS afw_audit_events (
    sequence BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    transport TEXT NOT NULL,
    action TEXT NOT NULL,
    allowed BOOLEAN,
    reason TEXT NOT NULL,
    execution_id TEXT,
    lease_id TEXT,
    payload_json JSONB NOT NULL,
    row_digest TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_audit_tenant_seq
    ON afw_audit_events (tenant_id, sequence);
""",
    ),
    Migration(
        version=2,
        name="tenants_and_policies",
        sqlite_sql="""
CREATE TABLE IF NOT EXISTS afw_tenants (
    tenant_id TEXT PRIMARY KEY,
    default_profile TEXT NOT NULL,
    require_witness_quorum INTEGER NOT NULL DEFAULT 0,
    config_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS afw_policy_versions (
    policy_version_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    policy_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_policy_tenant
    ON afw_policy_versions (tenant_id, created_at);
""",
        postgres_sql="""
CREATE TABLE IF NOT EXISTS afw_tenants (
    tenant_id TEXT PRIMARY KEY,
    default_profile TEXT NOT NULL,
    require_witness_quorum BOOLEAN NOT NULL DEFAULT FALSE,
    config_json JSONB NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS afw_policy_versions (
    policy_version_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    policy_json JSONB NOT NULL,
    status TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_policy_tenant
    ON afw_policy_versions (tenant_id, created_at);
""",
    ),
    Migration(
        version=3,
        name="execution_checkpoints",
        sqlite_sql="""
CREATE TABLE IF NOT EXISTS afw_execution_checkpoints (
    execution_id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    state TEXT NOT NULL,
    executed INTEGER NOT NULL DEFAULT 0,
    effect_id TEXT,
    effect_verified INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_exec_tenant_state
    ON afw_execution_checkpoints (tenant_id, state);
""",
        postgres_sql="""
CREATE TABLE IF NOT EXISTS afw_execution_checkpoints (
    execution_id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    state TEXT NOT NULL,
    executed BOOLEAN NOT NULL DEFAULT FALSE,
    effect_id TEXT,
    effect_verified BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_exec_tenant_state
    ON afw_execution_checkpoints (tenant_id, state);
""",
    ),
    Migration(
        version=4,
        name="witness_and_incident_index",
        sqlite_sql="""
CREATE TABLE IF NOT EXISTS afw_witness_epochs (
    epoch_number INTEGER PRIMARY KEY,
    head_digest TEXT NOT NULL UNIQUE,
    threshold INTEGER NOT NULL,
    locked INTEGER NOT NULL DEFAULT 0,
    witnesses_json TEXT NOT NULL,
    recorded_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS afw_incidents (
    incident_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_incidents_tenant_status
    ON afw_incidents (tenant_id, status);
""",
        postgres_sql="""
CREATE TABLE IF NOT EXISTS afw_witness_epochs (
    epoch_number INTEGER PRIMARY KEY,
    head_digest TEXT NOT NULL UNIQUE,
    threshold INTEGER NOT NULL,
    locked BOOLEAN NOT NULL DEFAULT FALSE,
    witnesses_json JSONB NOT NULL,
    recorded_at DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS afw_incidents (
    incident_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_afw_incidents_tenant_status
    ON afw_incidents (tenant_id, status);
""",
    ),
)


def connect_postgres(dsn: str) -> Any:
    """Open a PostgreSQL DB-API 2.0 connection using ``psycopg`` or ``psycopg2``."""
    cfg = StorageConfig(backend="postgres", dsn=dsn)
    for module_name in ("psycopg", "psycopg2"):
        try:
            driver = __import__(module_name)
            return driver.connect(cfg.dsn, connect_timeout=5, options="-c statement_timeout=10000")
        except ImportError:
            continue
        except Exception as exc:
            raise StorageError(f"postgres connection failed ({type(exc).__name__})") from None
    raise StorageError(
        "postgres backend requires optional dependency 'psycopg' or 'psycopg2' "
        "(install with: pip install 'agent-firewall-security[postgres]')"
    )


def _split_statements(sql: str) -> list[str]:
    return [stmt.strip() for stmt in sql.split(";") if stmt.strip()]


class MigrationRunner:
    """Apply and verify versioned schema migrations for SQLite or PostgreSQL."""

    def __init__(
        self,
        connection: Any,
        *,
        backend: str = "sqlite",
        migrations: Sequence[Migration] = MIGRATIONS,
    ) -> None:
        if backend not in ("sqlite", "postgres"):
            raise StorageError(f"unsupported backend: {backend!r}")
        self.connection = connection
        self.backend = backend
        self.migrations = tuple(sorted(migrations, key=lambda m: m.version))
        self._placeholder = "?" if backend == "sqlite" else "%s"

    @classmethod
    def for_sqlite(cls, path: str | Path, *, check_same_thread: bool = True) -> MigrationRunner:
        target = Path(path)
        if str(path) != ":memory:" and target.parent:
            target.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), check_same_thread=check_same_thread)
        return cls(conn, backend="sqlite")

    def _ensure_tracking_table(self) -> None:
        cur = self.connection.cursor()
        try:
            cur.execute(
                """
CREATE TABLE IF NOT EXISTS afw_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at DOUBLE PRECISION NOT NULL
)
"""
            )
            self.connection.commit()
        finally:
            cur.close()

    def _applied_rows(self) -> dict[int, tuple[str, str]]:
        self._ensure_tracking_table()
        cur = self.connection.cursor()
        try:
            cur.execute("SELECT version, name, checksum FROM afw_schema_migrations ORDER BY version")
            return {int(row[0]): (str(row[1]), str(row[2])) for row in cur.fetchall()}
        finally:
            cur.close()

    def status(self) -> dict[str, Any]:
        """Return migration status and verify checksums of applied migrations."""
        applied = self._applied_rows()
        checksum_ok = True
        mismatches: list[int] = []
        for migration in self.migrations:
            if migration.version in applied:
                _name, stored_checksum = applied[migration.version]
                if stored_checksum != migration.checksum:
                    checksum_ok = False
                    mismatches.append(migration.version)
        pending = [m.version for m in self.migrations if m.version not in applied]
        return {
            "backend": self.backend,
            "current_version": max(applied.keys(), default=0),
            "applied_versions": sorted(applied.keys()),
            "pending_versions": pending,
            "checksum_verified": checksum_ok,
            "mismatched_versions": mismatches,
        }

    def apply(self) -> list[int]:
        """Apply all pending migrations transactionally, failing closed on checksum drift."""
        applied = self._applied_rows()
        for migration in self.migrations:
            if migration.version in applied:
                _name, stored_checksum = applied[migration.version]
                if stored_checksum != migration.checksum:
                    raise StorageError(
                        f"migration_checksum_mismatch: version {migration.version} ({migration.name})"
                    )
        newly_applied: list[int] = []
        ph = self._placeholder
        for migration in self.migrations:
            if migration.version in applied:
                continue
            cur = self.connection.cursor()
            try:
                for stmt in _split_statements(migration.sql_for(self.backend)):
                    cur.execute(stmt)
                cur.execute(
                    f"INSERT INTO afw_schema_migrations (version, name, checksum, applied_at) "
                    f"VALUES ({ph}, {ph}, {ph}, {ph})",
                    (migration.version, migration.name, migration.checksum, time.time()),
                )
                self.connection.commit()
                newly_applied.append(migration.version)
            except Exception as exc:
                try:
                    self.connection.rollback()
                except Exception:  # noqa: BLE001
                    pass
                raise StorageError(
                    f"migration {migration.version} ({migration.name}) failed: {exc}"
                ) from exc
            finally:
                cur.close()
        return newly_applied

    @classmethod
    def export_ddl(
        cls,
        dialect: str = "postgres",
        migrations: Sequence[Migration] = MIGRATIONS,
    ) -> str:
        """Render complete deterministic DDL for ``postgres`` or ``sqlite``."""
        if dialect not in ("sqlite", "postgres"):
            raise StorageError(f"unsupported SQL dialect: {dialect!r}")
        parts = [
            f"-- Agent Firewall v4.0 Schema ({dialect})",
            (
                "CREATE TABLE IF NOT EXISTS afw_schema_migrations (\n"
                "    version INTEGER PRIMARY KEY,\n"
                "    name TEXT NOT NULL,\n"
                "    checksum TEXT NOT NULL,\n"
                "    applied_at DOUBLE PRECISION NOT NULL\n"
                ");"
            ),
        ]
        for migration in sorted(migrations, key=lambda m: m.version):
            parts.append(
                f"\n-- Migration {migration.version:03d}: {migration.name} "
                f"(sha256={migration.checksum})\n{migration.sql_for(dialect).strip()}"
            )
        return "\n".join(parts) + "\n"

    def close(self) -> None:
        try:
            self.connection.close()
        except Exception:  # noqa: BLE001
            pass


def _event_digest(event_id: str, tenant_id: str, agent_id: str, transport: str, action: str, allowed: Optional[bool], reason: str, payload_json: str) -> str:
    canonical = json.dumps(
        {
            "event_id": event_id,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "transport": transport,
            "action": action,
            "allowed": allowed,
            "reason": reason,
            "payload_json": payload_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class DurableEventStore:
    """Tamper-evident audit event table backed by SQLite or PostgreSQL."""

    def __init__(self, connection: Any, *, backend: str = "sqlite") -> None:
        if backend not in ("sqlite", "postgres"):
            raise StorageError(f"unsupported backend: {backend!r}")
        self.connection = connection
        self.backend = backend
        self._ph = "?" if backend == "sqlite" else "%s"

    def append(self, event: Mapping[str, Any]) -> str:
        return self.insert(event)[1]

    def insert(self, event: Mapping[str, Any]) -> tuple[int, str]:
        event_id = str(event.get("event_id") or f"evt-{uuid.uuid4().hex}")
        tenant_id = str(event.get("tenant_id") or "default")
        agent_id = str(event.get("agent_id") or "")
        transport = str(event.get("transport") or "sdk")
        action = str(event.get("action") or "")
        raw_allowed = event.get("allowed")
        allowed = None if raw_allowed is None else bool(raw_allowed)
        reason = str(event.get("reason") or "")
        execution_id = event.get("execution_id")
        lease_id = event.get("lease_id")
        created_at = float(event.get("timestamp") or time.time())
        payload_json = json.dumps(dict(event), sort_keys=True, separators=(",", ":"), default=str)
        digest = _event_digest(event_id, tenant_id, agent_id, transport, action, allowed, reason, payload_json)
        allowed_db: Any = (
            None if allowed is None else (int(allowed) if self.backend == "sqlite" else allowed)
        )
        ph = self._ph
        cur = self.connection.cursor()
        try:
            cur.execute(
                f"INSERT INTO afw_audit_events "
                f"(event_id, tenant_id, agent_id, transport, action, allowed, reason, "
                f"execution_id, lease_id, payload_json, row_digest, created_at) "
                f"VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})"
                + (" RETURNING sequence" if self.backend == "postgres" else ""),
                (
                    event_id,
                    tenant_id,
                    agent_id,
                    transport,
                    action,
                    allowed_db,
                    reason,
                    execution_id,
                    lease_id,
                    payload_json,
                    digest,
                    created_at,
                ),
            )
            sequence = int(cur.fetchone()[0] if self.backend == "postgres" else cur.lastrowid)
            self.connection.commit()
            return sequence, digest
        except Exception:
            self.connection.rollback()
            raise
        finally:
            cur.close()

    def query(
        self,
        *,
        tenant_id: Optional[str] = None,
        limit: int = 100,
        verify: bool = False,
    ) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        ph = self._ph
        cur = self.connection.cursor()
        try:
            if tenant_id is not None:
                cur.execute(
                    f"SELECT sequence, event_id, tenant_id, agent_id, transport, action, allowed, "
                    f"reason, execution_id, lease_id, payload_json, row_digest, created_at "
                    f"FROM afw_audit_events WHERE tenant_id = {ph} ORDER BY sequence DESC LIMIT {ph}",
                    (tenant_id, int(limit)),
                )
            else:
                cur.execute(
                    f"SELECT sequence, event_id, tenant_id, agent_id, transport, action, allowed, "
                    f"reason, execution_id, lease_id, payload_json, row_digest, created_at "
                    f"FROM afw_audit_events ORDER BY sequence DESC LIMIT {ph}",
                    (int(limit),),
                )
            rows = cur.fetchall()
        finally:
            cur.close()
        result: list[dict[str, Any]] = []
        for row in reversed(rows):
            payload = row[10] if isinstance(row[10], Mapping) else json.loads(str(row[10]))
            if verify:
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
                expected = _event_digest(
                    *row[1:6], None if row[6] is None else bool(row[6]), row[7], canonical
                )
                if expected != row[11]:
                    raise StorageError("audit event integrity check failed")
            result.append(
                {
                    "sequence": int(row[0]),
                    "event_id": str(row[1]),
                    "tenant_id": str(row[2]),
                    "agent_id": str(row[3]),
                    "transport": str(row[4]),
                    "action": str(row[5]),
                    "allowed": None if row[6] is None else bool(row[6]),
                    "reason": str(row[7]),
                    "execution_id": row[8],
                    "lease_id": row[9],
                    "payload": dict(payload),
                    "row_digest": str(row[11]),
                    "created_at": float(row[12]),
                }
            )
        return result

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Re-derive SHA-256 digests for every stored audit event row."""
        cur = self.connection.cursor()
        try:
            cur.execute(
                "SELECT event_id, tenant_id, agent_id, transport, action, allowed, "
                "reason, payload_json, row_digest FROM afw_audit_events ORDER BY sequence"
            )
            rows = cur.fetchall()
        finally:
            cur.close()
        findings: list[str] = []
        for row in rows:
            event_id, tenant_id, agent_id, transport, action, raw_allowed, reason, raw_payload, stored = row
            allowed = None if raw_allowed is None else bool(raw_allowed)
            payload_json = (
                json.dumps(dict(raw_payload), sort_keys=True, separators=(",", ":"), default=str)
                if isinstance(raw_payload, Mapping)
                else str(raw_payload)
            )
            expected = _event_digest(
                str(event_id),
                str(tenant_id),
                str(agent_id),
                str(transport),
                str(action),
                allowed,
                str(reason),
                payload_json,
            )
            if expected != str(stored):
                findings.append(f"event {event_id} digest mismatch")
        return len(findings) == 0, findings
