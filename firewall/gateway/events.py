"""Real-time, tenant-scoped security event streaming for the v3.9 gateway."""

from __future__ import annotations

import collections
import json
import queue
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Mapping, Optional

from firewall.gateway.audit import GatewayAudit
from firewall.ops.storage import StorageConfig, StorageError


_REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "capability_token",
        "token",
        "private_key",
        "secret",
        "password",
        "authorization",
        "passphrase",
        "master_key",
    }
)


def _sanitize(value: Any) -> Any:
    """Recursively scrub secret-bearing keys from event metadata."""
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _REDACTED_KEYS:
                cleaned[key_str] = "[redacted]"
            else:
                cleaned[key_str] = _sanitize(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


@dataclass(frozen=True)
class SecurityEvent:
    """One structured security event emitted by the enforcement gateway."""

    sequence: int
    timestamp: float
    event_type: str
    tenant_id: str
    agent_id: str
    transport: str
    action: str
    allowed: Optional[bool]
    reason: str
    execution_id: Optional[str] = None
    lease_id: Optional[str] = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "tenant_id": self.tenant_id,
            "agent_id": self.agent_id,
            "transport": self.transport,
            "action": self.action,
            "allowed": self.allowed,
            "reason": self.reason,
            "execution_id": self.execution_id,
            "lease_id": self.lease_id,
            "details": dict(self.details),
        }

    def to_sse(self) -> str:
        """Encode the event as a Server-Sent Events (SSE) frame."""
        payload = json.dumps(self.to_dict(), sort_keys=True, default=str)
        return f"id: {self.sequence}\nevent: {self.event_type}\ndata: {payload}\n\n"


class SecurityEventStream:
    """Thread-safe ring buffer, SSE fan-out hub, and optional JSONL sink."""

    def __init__(
        self,
        *,
        buffer_size: int = 1000,
        audit_log_path: Optional[str | Path] = None,
        storage: Optional[StorageConfig] = None,
    ) -> None:
        if isinstance(buffer_size, bool) or not isinstance(buffer_size, int) or buffer_size <= 0:
            raise ValueError("buffer_size must be a positive integer")
        self._lock = threading.RLock()
        self._sequence = 0
        self._buffer: collections.deque[SecurityEvent] = collections.deque(maxlen=buffer_size)
        self._subscribers: list[tuple[queue.Queue[SecurityEvent], Optional[str]]] = []
        self._audit_log_path = Path(audit_log_path) if audit_log_path else None
        self._audit_errors = 0
        self.audit = GatewayAudit(storage) if storage is not None else None
        if self.audit:
            try:
                for row in self.audit.recover(buffer_size):
                    self._buffer.append(SecurityEvent(**row))
                    self._sequence = row["sequence"]
            except Exception:
                self.audit.close()
                raise StorageError("cannot restore recent gateway events") from None

    def close(self) -> None:
        if self.audit:
            self.audit.close()

    @property
    def audit_errors(self) -> int:
        with self._lock:
            return self._audit_errors

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def emit(
        self,
        event_type: str,
        *,
        tenant_id: str,
        agent_id: str,
        transport: str,
        action: str,
        allowed: Optional[bool],
        reason: str,
        execution_id: Optional[str] = None,
        lease_id: Optional[str] = None,
        details: Optional[Mapping[str, Any]] = None,
    ) -> SecurityEvent:
        """Record, persist (if configured), and fan out a security event."""
        safe_details = _sanitize(dict(details)) if details else {}
        with self._lock:
            self._sequence += 1
            event = SecurityEvent(
                sequence=self._sequence,
                timestamp=time.time(),
                event_type=str(event_type),
                tenant_id=str(tenant_id),
                agent_id=str(agent_id),
                transport=str(transport),
                action=str(action),
                allowed=allowed,
                reason=str(reason),
                execution_id=execution_id,
                lease_id=lease_id,
                details=safe_details,
            )
            if self.audit:
                payload = event.to_dict()
                del payload["sequence"]
                sequence = self.audit.append(payload)
                self._sequence = sequence
                event = replace(event, sequence=sequence)
            self._buffer.append(event)
            subscribers = list(self._subscribers)
            if self._audit_log_path is not None:
                try:
                    self._audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                    line = json.dumps(event.to_dict(), sort_keys=True, default=str) + "\n"
                    with self._audit_log_path.open("a", encoding="utf-8") as handle:
                        handle.write(line)
                except OSError:
                    self._audit_errors += 1

        # Deliver outside the stream lock; drop oldest if a slow subscriber fills up
        # so observers can never stall authorization enforcement.
        for sub_queue, tenant_filter in subscribers:
            if tenant_filter is not None and tenant_filter != event.tenant_id:
                continue
            try:
                sub_queue.put_nowait(event)
            except queue.Full:
                try:
                    sub_queue.get_nowait()
                except queue.Empty:
                    pass
                try:
                    sub_queue.put_nowait(event)
                except queue.Full:
                    pass
        return event

    def recent(
        self,
        *,
        tenant_id: Optional[str] = None,
        limit: int = 100,
    ) -> list[SecurityEvent]:
        """Return recent events, strictly scoped to ``tenant_id`` when provided."""
        if limit <= 0:
            return []
        with self._lock:
            items = list(self._buffer)
        if tenant_id is not None:
            items = [event for event in items if event.tenant_id == tenant_id]
        return items[-limit:]

    def subscribe(
        self,
        *,
        tenant_id: Optional[str] = None,
        maxsize: int = 256,
    ) -> queue.Queue[SecurityEvent]:
        """Subscribe to live events, optionally filtered to a single tenant."""
        sub_queue: queue.Queue[SecurityEvent] = queue.Queue(maxsize=maxsize)
        with self._lock:
            self._subscribers.append((sub_queue, tenant_id))
        return sub_queue

    def unsubscribe(self, sub_queue: queue.Queue[SecurityEvent]) -> None:
        """Remove a previously registered subscriber queue."""
        with self._lock:
            self._subscribers = [
                pair for pair in self._subscribers if pair[0] is not sub_queue
            ]
