"""End-to-end demonstration of the v4.0 Agent Firewall Platform."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from firewall.gateway import EnforcementGateway, GatewayRequest
from firewall.ops import (
    DurableEventStore,
    MemorySecretProvider,
    MigrationRunner,
    SecretResolver,
    create_backup,
    generate_sbom,
    restore_backup,
    verify_backup,
)
from firewall.ui.v40 import PlatformDashboardV40


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 1. Secret manager resolution (never prints secret material).
        resolver = SecretResolver({"mem": MemorySecretProvider({"pg_password": "demo-only-value"})})
        secret = resolver.resolve("${secret:mem:pg_password}")
        assert str(secret) == "[redacted]" and secret.reveal() == "demo-only-value"

        # 2. Schema migrations + tamper-evident durable event store.
        db_path = root / "platform.db"
        runner = MigrationRunner.for_sqlite(db_path)
        applied = runner.apply()
        store = DurableEventStore(runner.connection, backend="sqlite")

        # 3. Gateway + metrics + telemetry + dashboard API.
        with EnforcementGateway() as gw:
            sdk = gw.tenants.get("default").sdk
            cap = sdk.issue(agent="demo-agent", capability="payments.send", constraints={"amount_max": 100})
            tok = sdk.encode(cap)
            outcome = gw.execute(
                GatewayRequest("sdk", "default", "demo-agent", "payments.send", {"amount": 25}, tok, nonce="p-1"),
                handler=lambda args: {"paid": args["amount"]},
            )
            assert outcome.allowed
            for event in gw.events.recent():
                store.append(event.to_dict())
            integrity_ok, findings = store.verify_integrity()
            assert integrity_ok, findings
            prom_text = gw.metrics.render_prometheus()
            assert "firewall_gateway_decisions_total" in prom_text

            dash = PlatformDashboardV40(gateway=gw)
            overview = dash.overview()
            infra = dash.infrastructure()

        runner.close()

        # 4. Signed backup -> verify -> restore.
        key = Ed25519PrivateKey.generate()
        archive = root / "backup.tar.gz"
        create_backup([db_path], archive, signing_key=key, key_id="demo-backup-key")
        verify_backup(archive, public_key=key.public_key(), require_signature=True)
        restored = root / "restored"
        restore_backup(archive, restored, public_key=key.public_key(), require_signature=True)
        assert (restored / "platform.db").is_file()

        # 5. CycloneDX 1.5 SBOM.
        sbom = generate_sbom(Path(__file__).resolve().parents[1])

        summary = {
            "migrations_applied": applied,
            "event_integrity_ok": integrity_ok,
            "secret_redacted_repr": repr(secret),
            "backup_restored": (restored / "platform.db").is_file(),
            "dashboard_decisions": overview["decisions"],
            "dashboard_invariants": overview["enforced_invariants"],
            "otel_installed": infra["telemetry"]["opentelemetry_installed"],
            "sbom_format": sbom["bomFormat"],
            "sbom_spec": sbom["specVersion"],
            "sbom_components": len(sbom["components"]),
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
