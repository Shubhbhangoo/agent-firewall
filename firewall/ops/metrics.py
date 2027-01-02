"""Prometheus metrics exposition and OpenTelemetry tracing bridge."""

from __future__ import annotations

import collections
import contextlib
import threading
import time
from typing import Any, Iterator, Mapping, Optional


LATENCY_BUCKETS: tuple[float, ...] = (
    0.0005,
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.5,
    1.0,
)

_REDACTED_ATTRS: frozenset[str] = frozenset(
    {
        "capability_token",
        "token",
        "authorization",
        "private_key",
        "secret",
        "password",
        "passphrase",
    }
)


def _escape_label(value: Any) -> str:
    text = str(value)
    return text.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(pairs: Mapping[str, Any]) -> str:
    if not pairs:
        return ""
    inner = ",".join(f'{k}="{_escape_label(v)}"' for k, v in sorted(pairs.items()))
    return "{" + inner + "}"


class PrometheusMetricsRegistry:
    """Thread-safe metrics registry rendering Prometheus 0.0.4 text format."""

    def __init__(self, *, invariant_count: int = 33) -> None:
        self._lock = threading.RLock()
        self._decisions: dict[tuple[str, str, str], int] = collections.defaultdict(int)
        self._denials: dict[tuple[str, str, str], int] = collections.defaultdict(int)
        self._bucket_counts: list[int] = [0] * len(LATENCY_BUCKETS)
        self._latency_count = 0
        self._latency_sum = 0.0
        self._samples: collections.deque[float] = collections.deque(maxlen=2000)
        self._active_tenants = 0
        self._errors = 0
        self._invariant_count = int(invariant_count)

    def set_active_tenants(self, count: int) -> None:
        with self._lock:
            self._active_tenants = max(0, int(count))

    def record_error(self) -> None:
        with self._lock:
            self._errors += 1

    def record_decision(
        self,
        *,
        transport: str,
        tenant_id: str,
        allowed: bool,
        reason: str,
        latency_seconds: float,
    ) -> None:
        outcome = "allow" if allowed else "deny"
        latency = max(0.0, float(latency_seconds))
        reason_head = str(reason).split(":", 1)[0]
        with self._lock:
            self._decisions[(str(transport), str(tenant_id), outcome)] += 1
            if not allowed:
                self._denials[(str(transport), str(tenant_id), reason_head)] += 1
            for idx, bound in enumerate(LATENCY_BUCKETS):
                if latency <= bound:
                    self._bucket_counts[idx] += 1
            self._latency_count += 1
            self._latency_sum += latency
            self._samples.append(latency)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            total = sum(self._decisions.values())
            allowed = sum(v for (_, _, out), v in self._decisions.items() if out == "allow")
            denied = sum(v for (_, _, out), v in self._decisions.items() if out == "deny")
            samples = sorted(self._samples)
            p50_ms = samples[int(0.50 * (len(samples) - 1))] * 1000.0 if samples else 0.0
            p95_ms = samples[int(0.95 * (len(samples) - 1))] * 1000.0 if samples else 0.0
            p99_ms = samples[int(0.99 * (len(samples) - 1))] * 1000.0 if samples else 0.0
            return {
                "total_decisions": total,
                "allowed": allowed,
                "denied": denied,
                "errors": self._errors,
                "active_tenants": self._active_tenants,
                "enforced_invariants": self._invariant_count,
                "latency_ms": {
                    "p50": round(p50_ms, 3),
                    "p95": round(p95_ms, 3),
                    "p99": round(p99_ms, 3),
                },
            }

    def render_prometheus(self) -> str:
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP firewall_gateway_decisions_total Total gateway authorization decisions.")
            lines.append("# TYPE firewall_gateway_decisions_total counter")
            for (transport, tenant_id, outcome), count in sorted(self._decisions.items()):
                lbl = _labels({"transport": transport, "tenant": tenant_id, "outcome": outcome})
                lines.append(f"firewall_gateway_decisions_total{lbl} {count}")

            lines.append("# HELP firewall_gateway_denials_total Total gateway denials by reason.")
            lines.append("# TYPE firewall_gateway_denials_total counter")
            for (transport, tenant_id, reason), count in sorted(self._denials.items()):
                lbl = _labels({"transport": transport, "tenant": tenant_id, "reason": reason})
                lines.append(f"firewall_gateway_denials_total{lbl} {count}")

            lines.append("# HELP firewall_gateway_auth_latency_seconds Gateway authorization latency.")
            lines.append("# TYPE firewall_gateway_auth_latency_seconds histogram")
            for idx, bound in enumerate(LATENCY_BUCKETS):
                lines.append(
                    f'firewall_gateway_auth_latency_seconds_bucket{{le="{bound}"}} {self._bucket_counts[idx]}'
                )
            lines.append(
                f'firewall_gateway_auth_latency_seconds_bucket{{le="+Inf"}} {self._latency_count}'
            )
            lines.append(f"firewall_gateway_auth_latency_seconds_sum {self._latency_sum:.9f}")
            lines.append(f"firewall_gateway_auth_latency_seconds_count {self._latency_count}")

            lines.append("# HELP firewall_gateway_active_tenants Number of active tenant boundaries.")
            lines.append("# TYPE firewall_gateway_active_tenants gauge")
            lines.append(f"firewall_gateway_active_tenants {self._active_tenants}")

            lines.append("# HELP firewall_enforced_invariants Number of registered security invariants.")
            lines.append("# TYPE firewall_enforced_invariants gauge")
            lines.append(f"firewall_enforced_invariants {self._invariant_count}")

            lines.append("# HELP firewall_gateway_errors_total Total internal gateway errors.")
            lines.append("# TYPE firewall_gateway_errors_total counter")
            lines.append(f"firewall_gateway_errors_total {self._errors}")
        return "\n".join(lines) + "\n"


def _scrub_attrs(attrs: Optional[Mapping[str, Any]]) -> dict[str, Any]:
    if not attrs:
        return {}
    cleaned: dict[str, Any] = {}
    for k, v in attrs.items():
        key = str(k)
        if key.lower() in _REDACTED_ATTRS:
            cleaned[key] = "[redacted]"
        elif isinstance(v, (str, int, float, bool)):
            cleaned[key] = v
        elif v is None:
            cleaned[key] = ""
        else:
            cleaned[key] = str(v)
    return cleaned


class TelemetryBridge:
    """OpenTelemetry tracing bridge with optional local ring-buffer fallback."""

    def __init__(
        self,
        *,
        service_name: str = "agent-firewall-gateway",
        record_local: bool = True,
        max_local_spans: int = 500,
    ) -> None:
        self.service_name = service_name
        self.record_local = bool(record_local)
        self._lock = threading.RLock()
        self._spans: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_local_spans)
        self._otel_tracer: Any = None
        try:
            from opentelemetry import trace  # type: ignore[import-not-found]

            self._otel_tracer = trace.get_tracer(service_name)
        except Exception:
            self._otel_tracer = None

    @property
    def otel_available(self) -> bool:
        return self._otel_tracer is not None

    @contextlib.contextmanager
    def span(
        self,
        name: str,
        attributes: Optional[Mapping[str, Any]] = None,
    ) -> Iterator[dict[str, Any]]:
        safe_attrs = _scrub_attrs(attributes)
        span_record: dict[str, Any] = {
            "name": str(name),
            "attributes": safe_attrs,
            "started_at": time.time(),
            "status": "ok",
        }
        start_perf = time.perf_counter()
        if self._otel_tracer is not None:
            cm = self._otel_tracer.start_as_current_span(name, attributes=safe_attrs)
        else:
            cm = contextlib.nullcontext()
        with cm as otel_span:
            try:
                yield span_record
            except Exception as exc:
                span_record["status"] = "error"
                span_record["error"] = type(exc).__name__
                if otel_span is not None and hasattr(otel_span, "record_exception"):
                    otel_span.record_exception(exc)
                raise
            finally:
                span_record["duration_ms"] = round((time.perf_counter() - start_perf) * 1000.0, 3)
                if self.record_local:
                    with self._lock:
                        self._spans.append(span_record)

    def recent_spans(self, limit: int = 50) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        with self._lock:
            return list(self._spans)[-limit:]

    def status(self) -> dict[str, Any]:
        with self._lock:
            buffered = len(self._spans)
        return {
            "service_name": self.service_name,
            "opentelemetry_installed": self.otel_available,
            "local_recording": self.record_local,
            "buffered_spans": buffered,
        }
