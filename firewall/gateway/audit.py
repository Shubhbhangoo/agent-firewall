"""One serialized database connection per gateway for durable audit events."""

from __future__ import annotations

import threading

from firewall.ops.storage import (
    DurableEventStore,
    MigrationRunner,
    StorageConfig,
    StorageError,
    connect_postgres,
)


class AuditUnavailable(StorageError):
    """A durable write failed. Reconcile in-flight work before restarting."""


class GatewayAudit:
    def __init__(self, config: StorageConfig):
        self._lock = threading.Lock()
        self._failed = False
        self.backend = config.backend
        self.runner = None
        try:
            if self.backend == "postgres":
                db = connect_postgres(config.dsn)
                self.runner = MigrationRunner(db, backend="postgres")
                # Session lock spans the migration runner's individual commits.
                with db.cursor() as cur:
                    cur.execute("SELECT pg_advisory_lock(1748632041)")
            else:
                self.runner = MigrationRunner.for_sqlite(
                    config.dsn, check_same_thread=False
                )
                db = self.runner.connection
            self.runner.apply()
            self.migrations = self.runner.status()
            if self.migrations["current_version"] > self.runner.migrations[-1].version:
                raise StorageError("database schema is newer than this gateway")
            if self.backend == "postgres":
                with db.cursor() as cur:
                    cur.execute("SELECT pg_advisory_unlock(1748632041)")
            db.commit()
            self.store = DurableEventStore(db, backend=self.backend)
        except Exception:
            if self.runner is not None:
                self.runner.close()
            raise StorageError("cannot initialize gateway audit storage") from None

    def recover(self, limit: int) -> list[dict]:
        with self._lock:
            rows = self.store.query(limit=limit, verify=True)
            self.runner.connection.commit()
            # The database sequence is authoritative across processes and restarts.
            return [
                dict(row["payload"], sequence=row["sequence"])
                for row in rows
                if row["payload"].get("event_type", "").startswith("gateway.")
            ]

    def append(self, payload: dict) -> int:
        with self._lock:
            if not self._failed:
                try:
                    return self.store.insert(payload)[0]
                except Exception:
                    self._failed = True
            raise AuditUnavailable("audit storage unavailable")

    def ready(self) -> bool:
        with self._lock:
            if self._failed:
                return False
            try:
                db = self.runner.connection
                cur = db.cursor()
                try:
                    cur.execute("SELECT sequence FROM afw_audit_events LIMIT 0")
                    db.commit()
                finally:
                    cur.close()
                return True
            except Exception:
                self._failed = True
                return False

    def close(self):
        with self._lock:
            self._failed = True
            self.runner.close()
