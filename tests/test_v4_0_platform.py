"""Tests for v4.0 Agent Firewall Platform."""

from __future__ import annotations

import io
import json
import sqlite3
import tarfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from firewall.cli import main as cli_main
from firewall.gateway import EnforcementGateway, GatewayRequest, build_gateway_server
from firewall.ops import (
    BackupError,
    DurableEventStore,
    EnvSecretProvider,
    FileSecretProvider,
    MemorySecretProvider,
    MigrationRunner,
    SecretError,
    SecretResolver,
    StorageConfig,
    StorageError,
    TelemetryBridge,
    compute_reproducible_manifest,
    create_backup,
    generate_sbom,
    restore_backup,
    scan_dependencies,
    sign_artifact,
    verify_artifact_signature,
    verify_backup,
    verify_reproducible_manifest,
)
from firewall.ui.server import build_server


ROOT = Path(__file__).resolve().parents[1]


def _http_get(url: str):
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.read().decode("utf-8"), dict(resp.headers)


def _http_post_json(url: str, body: dict):
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


# ======================================================================
# 1. Eight-section v4.0 dashboard API & static assets
# ======================================================================


def test_v40_dashboard_sections_and_assets():
    server = build_server(port=0, quiet=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        for path in (
            "/api/v40/overview",
            "/api/v40/agents",
            "/api/v40/policies",
            "/api/v40/executions",
            "/api/v40/witnesses",
            "/api/v40/incidents",
            "/api/v40/evidence",
            "/api/v40/evidence/export",
            "/api/v40/infrastructure",
        ):
            code, raw, _ = _http_get(f"{base}{path}")
            assert code == 200, path
            data = json.loads(raw)
            assert isinstance(data, dict)

        code, overview_raw, _ = _http_get(f"{base}/api/v40/overview")
        overview = json.loads(overview_raw)
        assert overview["version"] == "4.1.0"
        assert overview["enforced_invariants"] == 33
        assert overview["authorization_origins"] == 1
        assert overview["decisions"] >= 8
        assert overview["denied"] >= 3

        code, valid = _http_post_json(
            f"{base}/api/v40/policies/validate",
            {"yaml": 'version: "3.9"\ntrusted_issuers: [trusted-issuer]\nrules: []\n'},
        )
        assert code == 200 and valid["valid"] is True

        code, invalid = _http_post_json(
            f"{base}/api/v40/policies/validate",
            {"yaml": "rules: not-a-list\n"},
        )
        assert code == 200 and invalid["valid"] is False

        for asset in ("/assets/v40.css", "/assets/v40.js"):
            code, body, _ = _http_get(f"{base}{asset}")
            assert code == 200 and len(body) > 50
    finally:
        server.shutdown()
        server.server_close()


# ======================================================================
# 2. Storage migrations (SQLite & simulated PostgreSQL DB-API)
# ======================================================================


def test_storage_migrations_sqlite_and_checksum_tamper(tmp_path):
    with pytest.raises(StorageError):
        StorageConfig(backend="mysql", dsn="mysql://localhost/db")
    with pytest.raises(StorageError):
        StorageConfig(backend="postgres", dsn="sqlite:///tmp/a.db")

    pg_cfg = StorageConfig(backend="postgres", dsn="postgresql://admin:supersecret@db:5432/afw")
    assert "supersecret" not in str(pg_cfg.to_dict())

    db_path = tmp_path / "afw.db"
    runner = MigrationRunner.for_sqlite(db_path)
    try:
        assert runner.apply() == [1, 2, 3, 4]
        assert runner.apply() == []  # idempotent
        status = runner.status()
        assert status["current_version"] == 4
        assert status["checksum_verified"] is True

        store = DurableEventStore(runner.connection, backend="sqlite")
        store.append(
            {
                "event_id": "e1",
                "tenant_id": "t1",
                "agent_id": "a1",
                "transport": "sdk",
                "action": "pay",
                "allowed": True,
                "reason": "authorized",
            }
        )
        assert store.verify_integrity() == (True, [])
        assert len(store.query(tenant_id="t1")) == 1
        assert store.query(tenant_id="t2") == []

        # Tamper with event payload -> integrity fails.
        runner.connection.execute("UPDATE afw_audit_events SET reason = 'forged' WHERE event_id = 'e1'")
        runner.connection.commit()
        ok, findings = store.verify_integrity()
        assert ok is False and len(findings) == 1

        # Tamper with migration checksum -> apply fails closed.
        runner.connection.execute("UPDATE afw_schema_migrations SET checksum = 'bad' WHERE version = 1")
        runner.connection.commit()
        with pytest.raises(StorageError, match="migration_checksum_mismatch"):
            runner.apply()
    finally:
        runner.close()

    pg_ddl = MigrationRunner.export_ddl("postgres")
    assert "BIGSERIAL PRIMARY KEY" in pg_ddl
    assert "JSONB NOT NULL" in pg_ddl


def test_storage_migrations_postgres_dialect_with_fake_dbapi():
    """Verify PostgreSQL %s placeholders and DDL run cleanly against a DB-API stub."""

    executed: list[tuple[str, tuple]] = []

    class FakeCursor:
        def __init__(self):
            self._rows = []

        def execute(self, sql, params=()):
            executed.append((sql, tuple(params)))
            if sql.strip().upper().startswith("SELECT VERSION"):
                self._rows = []
            else:
                self._rows = []

        def fetchall(self):
            return list(self._rows)

        def close(self):
            pass

    class FakeConn:
        def cursor(self):
            return FakeCursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    runner = MigrationRunner(FakeConn(), backend="postgres")
    applied = runner.apply()
    assert applied == [1, 2, 3, 4]
    assert any("BIGSERIAL PRIMARY KEY" in sql for sql, _ in executed)
    assert any("%s" in sql for sql, _ in executed)


# ======================================================================
# 3. Secret manager integration
# ======================================================================


def test_secret_providers_redaction_and_traversal_defense(tmp_path, monkeypatch):
    monkeypatch.setenv("FIREWALL_SECRET_DB_PASS", "s3cr3t-env")
    secret_file = tmp_path / "api_key"
    secret_file.write_text("s3cr3t-file\n", encoding="utf-8")

    resolver = SecretResolver(
        {
            "env": EnvSecretProvider(),
            "file": FileSecretProvider(tmp_path),
            "mem": MemorySecretProvider({"tok": "s3cr3t-mem"}),
        }
    )

    resolved = resolver.resolve_mapping(
        {
            "db": "${secret:env:DB_PASS}",
            "api": "${secret:file:api_key}",
            "nested": ["${secret:mem:tok}", "plain"],
        }
    )
    assert str(resolved["db"]) == "[redacted]"
    assert repr(resolved["api"]) == "SecretValue([redacted])"
    assert resolved["db"].reveal() == "s3cr3t-env"
    assert resolved["api"].reveal() == "s3cr3t-file"
    assert resolved["nested"][0].reveal() == "s3cr3t-mem"
    assert resolved["nested"][1] == "plain"

    # Traversal and absolute paths must fail closed.
    with pytest.raises(SecretError):
        resolver.resolve("${secret:file:../outside}")
    with pytest.raises(SecretError):
        resolver.resolve("${secret:file:/etc/passwd}")
    with pytest.raises(SecretError):
        resolver.resolve("${secret:missing:key}")


# ======================================================================
# 4. Signed backup & restore
# ======================================================================


def test_signed_backup_verify_restore_and_tamper_rejection(tmp_path):
    src_dir = tmp_path / "state"
    src_dir.mkdir()
    (src_dir / "a.txt").write_text("alpha", encoding="utf-8")
    (src_dir / "b.txt").write_text("beta", encoding="utf-8")

    key = Ed25519PrivateKey.generate()
    archive = tmp_path / "backup.tar.gz"
    manifest = create_backup([src_dir], archive, signing_key=key, key_id="k1")
    assert manifest.signature is not None

    verified = verify_backup(archive, public_key=key.public_key(), require_signature=True)
    assert verified.manifest_digest == manifest.manifest_digest

    # Wrong key fails verification.
    wrong = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(BackupError, match="signature"):
        verify_backup(archive, public_key=wrong)

    # Restore works into empty directory and refuses non-empty without overwrite.
    restored = tmp_path / "restored"
    restore_backup(archive, restored, public_key=key.public_key(), require_signature=True)
    assert (restored / "state" / "a.txt").read_text(encoding="utf-8") == "alpha"
    with pytest.raises(BackupError, match="not empty"):
        restore_backup(archive, restored, public_key=key.public_key())

    # Craft malicious tar with path traversal -> must fail closed.
    bad_tar = tmp_path / "evil.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        info = tarfile.TarInfo("../escape.txt")
        data = b"pwn"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(BackupError):
        verify_backup(bad_tar)


# ======================================================================
# 5. Prometheus /metrics and OpenTelemetry bridge
# ======================================================================


def test_gateway_prometheus_metrics_and_telemetry_scrubbing():
    bridge = TelemetryBridge(record_local=True)
    with bridge.span("test.op", {"capability_token": "top-secret", "agent_id": "a1"}):
        pass
    span = bridge.recent_spans(1)[0]
    assert span["attributes"]["capability_token"] == "[redacted]"
    assert span["attributes"]["agent_id"] == "a1"

    with EnforcementGateway() as gw:
        sdk = gw.tenants.get("default").sdk
        cap = sdk.issue(agent="m-agent", capability="ping")
        tok = sdk.encode(cap)
        gw.evaluate(GatewayRequest("sdk", "default", "m-agent", "ping", {}, tok, nonce="m1"))
        gw.evaluate(GatewayRequest("sdk", "default", "m-agent", "ping", {}, "bad-tok", nonce="m2"))

        server = build_gateway_server(gw, host="127.0.0.1", port=0, quiet=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, text, hdrs = _http_get(f"http://127.0.0.1:{server.server_address[1]}/metrics")
            assert code == 200
            assert "text/plain" in hdrs.get("Content-Type", "")
            assert "firewall_gateway_decisions_total" in text
            assert 'outcome="allow"' in text
            assert 'outcome="deny"' in text
            assert "firewall_enforced_invariants 33" in text
        finally:
            server.shutdown()
            server.server_close()


# ======================================================================
# 6. Release engineering: SBOM, artifact signing, manifests, dep scan
# ======================================================================


def test_release_engineering_sbom_sign_manifest_and_scan(tmp_path):
    sbom = generate_sbom(ROOT)
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["metadata"]["component"]["version"] == "4.1.0"
    assert any(c["name"] == "cryptography" for c in sbom["components"])

    artifact = tmp_path / "release.whl"
    artifact.write_bytes(b"wheel-bytes-v4")
    key = Ed25519PrivateKey.generate()
    sig = sign_artifact(artifact, key, key_id="rel-1")
    assert verify_artifact_signature(artifact, sig, key.public_key()) is True
    artifact.write_bytes(b"tampered-bytes")
    assert verify_artifact_signature(artifact, sig, key.public_key()) is False

    manifest = compute_reproducible_manifest(tmp_path, ["release.whl"])
    assert verify_reproducible_manifest(tmp_path, manifest) == (True, [])
    artifact.write_bytes(b"drift")
    ok, mismatches = verify_reproducible_manifest(tmp_path, manifest)
    assert ok is False and mismatches == ["changed: release.whl"]

    scan = scan_dependencies(ROOT / "pyproject.toml")
    assert scan["ok"] is True


# ======================================================================
# 7. Deployment assets, docs site, and CLI commands
# ======================================================================


def test_deployment_assets_and_docs_site_are_valid():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER firewall" in dockerfile
    assert "HEALTHCHECK" in dockerfile

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for svc in ("gateway", "postgres", "prometheus"):
        assert svc in compose["services"]
    gateway = compose["services"]["gateway"]
    assert "--dashboard-port" in gateway["command"]
    assert "127.0.0.1:8441:8441" in gateway["ports"]
    assert gateway["environment"]["FIREWALL_STORAGE_BACKEND"] == "postgres"

    prom = yaml.safe_load((ROOT / "deploy/prometheus.yml").read_text(encoding="utf-8"))
    assert prom["scrape_configs"][0]["metrics_path"] == "/metrics"

    for k8s_file in sorted((ROOT / "deploy/k8s").glob("*.yaml")):
        doc = yaml.safe_load(k8s_file.read_text(encoding="utf-8"))
        assert "apiVersion" in doc and "kind" in doc

    for site_file in ("site/index.html", "site/styles.css", "site/app.js"):
        assert (ROOT / site_file).is_file()


def test_v40_cli_ops_commands(tmp_path, capsys):
    db_path = tmp_path / "ops.db"
    assert cli_main(["migrate", "--db", str(db_path)]) == 0
    assert cli_main(["migrate", "--db", str(db_path), "--status"]) == 0
    capsys.readouterr()

    key = Ed25519PrivateKey.generate()
    priv_path = tmp_path / "key.bin"
    pub_path = tmp_path / "pub.bin"
    priv_path.write_bytes(key.private_bytes_raw())
    pub_path.write_bytes(key.public_key().public_bytes_raw())
    archive = tmp_path / "bak.tar.gz"
    restored = tmp_path / "restored"

    assert cli_main(["backup", "create", "--source", str(db_path), "--out", str(archive), "--key", str(priv_path)]) == 0
    assert cli_main(["backup", "verify", "--archive", str(archive), "--public", str(pub_path), "--require-signature"]) == 0
    assert cli_main(["backup", "restore", "--archive", str(archive), "--target", str(restored), "--public", str(pub_path)]) == 0
    assert (restored / "ops.db").is_file()

    sbom_path = tmp_path / "sbom.cdx.json"
    assert cli_main(["sbom", "--out", str(sbom_path)]) == 0
    assert json.loads(sbom_path.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"

    art = tmp_path / "dist.bin"
    art.write_bytes(b"payload")
    sig_file = tmp_path / "dist.sig.json"
    assert cli_main(["release", "sign", "--artifact", str(art), "--key", str(priv_path), "--out", str(sig_file)]) == 0
    assert cli_main(["release", "verify", "--artifact", str(art), "--sig", str(sig_file), "--public", str(pub_path)]) == 0
    assert cli_main(["release", "scan-deps"]) == 0
    assert cli_main(["benchmark", "--iterations", "50", "--max-p95-ms", "10.0"]) == 0
