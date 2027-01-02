"""v4.0 production operations: storage, migrations, secrets, backups, metrics, release."""

from __future__ import annotations

from firewall.ops.backup import (
    BACKUP_VERSION,
    BackupError,
    BackupManifest,
    MANIFEST_NAME,
    create_backup,
    restore_backup,
    verify_backup,
)
from firewall.ops.metrics import (
    LATENCY_BUCKETS,
    PrometheusMetricsRegistry,
    TelemetryBridge,
)
from firewall.ops.release import (
    compute_reproducible_manifest,
    generate_sbom,
    scan_dependencies,
    sign_artifact,
    verify_artifact_signature,
    verify_reproducible_manifest,
)
from firewall.ops.secrets import (
    EnvSecretProvider,
    FileSecretProvider,
    MemorySecretProvider,
    SecretError,
    SecretProvider,
    SecretResolver,
    SecretValue,
    VaultSecretProvider,
)
from firewall.ops.storage import (
    DurableEventStore,
    MIGRATIONS,
    Migration,
    MigrationRunner,
    StorageConfig,
    StorageError,
    connect_postgres,
)

__all__ = [
    "BACKUP_VERSION",
    "BackupError",
    "BackupManifest",
    "DurableEventStore",
    "EnvSecretProvider",
    "FileSecretProvider",
    "LATENCY_BUCKETS",
    "MANIFEST_NAME",
    "MIGRATIONS",
    "MemorySecretProvider",
    "Migration",
    "MigrationRunner",
    "PrometheusMetricsRegistry",
    "SecretError",
    "SecretProvider",
    "SecretResolver",
    "SecretValue",
    "StorageConfig",
    "StorageError",
    "TelemetryBridge",
    "VaultSecretProvider",
    "compute_reproducible_manifest",
    "connect_postgres",
    "create_backup",
    "generate_sbom",
    "restore_backup",
    "scan_dependencies",
    "sign_artifact",
    "verify_artifact_signature",
    "verify_backup",
    "verify_reproducible_manifest",
]
