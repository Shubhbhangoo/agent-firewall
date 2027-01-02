"""CLI operations for v4.0: migrations, backups, SBOM, release signing, and benchmarks."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from firewall.gateway.core import EnforcementGateway, GatewayRequest
from firewall.ops.backup import BackupError, create_backup, restore_backup, verify_backup
from firewall.ops.release import (
    generate_sbom,
    scan_dependencies,
    sign_artifact,
    verify_artifact_signature,
)
from firewall.ops.storage import MigrationRunner, StorageError


def register(subparsers: Any) -> None:
    mig = subparsers.add_parser("migrate", help="Apply or inspect database schema migrations.")
    mig.add_argument("--db", default="firewall.db", help="SQLite database path.")
    mig.add_argument("--dialect", choices=("sqlite", "postgres"), default="sqlite")
    mig.add_argument("--status", action="store_true", help="Show status without applying migrations.")
    mig.add_argument("--export-ddl", action="store_true", help="Print full schema DDL and exit.")
    mig.add_argument("--json", action="store_true", dest="as_json")

    bak = subparsers.add_parser("backup", help="Create, verify, or restore tamper-evident backups.")
    bak_sub = bak.add_subparsers(dest="backup_command", required=True)
    b_create = bak_sub.add_parser("create", help="Create a backup archive.")
    b_create.add_argument("--source", action="append", required=True, help="File or directory to include.")
    b_create.add_argument("--out", required=True, help="Output .tar.gz path.")
    b_create.add_argument("--key", default=None, help="Optional Ed25519 raw private key path.")
    b_create.add_argument("--key-id", default="backup-key")

    b_verify = bak_sub.add_parser("verify", help="Verify a backup archive.")
    b_verify.add_argument("--archive", required=True)
    b_verify.add_argument("--public", default=None, help="Optional Ed25519 raw public key path.")
    b_verify.add_argument("--require-signature", action="store_true")
    b_verify.add_argument("--json", action="store_true", dest="as_json")

    b_restore = bak_sub.add_parser("restore", help="Verify and restore a backup archive.")
    b_restore.add_argument("--archive", required=True)
    b_restore.add_argument("--target", required=True)
    b_restore.add_argument("--public", default=None)
    b_restore.add_argument("--overwrite", action="store_true")

    sbom = subparsers.add_parser("sbom", help="Generate a CycloneDX 1.5 JSON SBOM.")
    sbom.add_argument("--root", default=".", help="Project root containing pyproject.toml.")
    sbom.add_argument("--out", default=None, help="Optional output file path.")

    rel = subparsers.add_parser("release", help="Release engineering: signing and dependency scan.")
    rel_sub = rel.add_subparsers(dest="release_command", required=True)
    r_sign = rel_sub.add_parser("sign", help="Sign a release artifact with Ed25519.")
    r_sign.add_argument("--artifact", required=True)
    r_sign.add_argument("--key", required=True)
    r_sign.add_argument("--key-id", default="release-key")
    r_sign.add_argument("--out", required=True)

    r_verify = rel_sub.add_parser("verify", help="Verify a detached Ed25519 artifact signature.")
    r_verify.add_argument("--artifact", required=True)
    r_verify.add_argument("--sig", required=True)
    r_verify.add_argument("--public", required=True)

    r_scan = rel_sub.add_parser("scan-deps", help="Audit declared dependencies in pyproject.toml.")
    r_scan.add_argument("--pyproject", default="pyproject.toml")
    r_scan.add_argument("--json", action="store_true", dest="as_json")

    bench = subparsers.add_parser("benchmark", help="Run local authorization latency benchmark gate.")
    bench.add_argument("--iterations", type=int, default=200)
    bench.add_argument("--max-p95-ms", type=float, default=10.0)
    bench.add_argument("--json", action="store_true", dest="as_json")


def _percentiles(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    n = len(ordered)
    if n == 0:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0, "ops_per_sec": 0.0}
    total_s = sum(ordered) / 1000.0
    return {
        "p50": round(ordered[int(0.50 * (n - 1))], 3),
        "p95": round(ordered[int(0.95 * (n - 1))], 3),
        "p99": round(ordered[int(0.99 * (n - 1))], 3),
        "max": round(ordered[-1], 3),
        "ops_per_sec": round(n / total_s, 1) if total_s > 0 else 0.0,
    }


def run_benchmark(*, iterations: int = 200, max_p95_ms: float = 10.0) -> dict[str, Any]:
    with EnforcementGateway() as gw:
        boundary = gw.tenants.get("default")
        assert boundary is not None
        sdk = boundary.sdk
        cap = sdk.issue(agent="bench-agent", capability="bench.read", constraints={"amount_max": 1000})
        tok = sdk.encode(cap)

        # Warm up once.
        sdk.authorize(cap, "bench.read", {"amount": 1}, refusal_scope="request")
        gw.evaluate(GatewayRequest("sdk", "default", "bench-agent", "bench.read", {"amount": 1}, tok, nonce="warm"))

        sdk_samples: list[float] = []
        gw_samples: list[float] = []
        for i in range(max(1, iterations)):
            t0 = time.perf_counter()
            res = sdk.authorize(cap, "bench.read", {"amount": 1}, refusal_scope="request")
            sdk_samples.append((time.perf_counter() - t0) * 1000.0)
            assert res.allowed

            t1 = time.perf_counter()
            out = gw.evaluate(
                GatewayRequest("sdk", "default", "bench-agent", "bench.read", {"amount": 1}, tok, nonce=f"b-{i}")
            )
            gw_samples.append((time.perf_counter() - t1) * 1000.0)
            assert out.allowed

    sdk_stats = _percentiles(sdk_samples)
    gw_stats = _percentiles(gw_samples)
    passed = sdk_stats["p95"] <= max_p95_ms and gw_stats["p95"] <= max_p95_ms
    return {
        "ok": passed,
        "iterations": max(1, iterations),
        "max_p95_ms": max_p95_ms,
        "sdk_authorize_ms": sdk_stats,
        "gateway_evaluate_ms": gw_stats,
    }


def _emit(payload: Any, as_json: bool = True) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(payload)


def run(args: argparse.Namespace) -> int:
    try:
        if args.command == "migrate":
            if args.export_ddl:
                print(MigrationRunner.export_ddl(args.dialect))
                return 0
            runner = MigrationRunner.for_sqlite(args.db)
            try:
                if args.status:
                    status = runner.status()
                    _emit(status, args.as_json or True)
                    return 0 if status["checksum_verified"] else 1
                applied = runner.apply()
                status = runner.status()
                _emit({"applied": applied, **status}, True)
                return 0
            finally:
                runner.close()

        if args.command == "backup":
            if args.backup_command == "create":
                priv = (
                    Ed25519PrivateKey.from_private_bytes(Path(args.key).read_bytes())
                    if args.key
                    else None
                )
                manifest = create_backup(args.source, args.out, signing_key=priv, key_id=args.key_id if priv else None)
                _emit({"ok": True, "archive": args.out, "manifest": manifest.to_dict()})
                return 0
            if args.backup_command == "verify":
                pub = (
                    Ed25519PublicKey.from_public_bytes(Path(args.public).read_bytes())
                    if args.public
                    else None
                )
                manifest = verify_backup(args.archive, public_key=pub, require_signature=args.require_signature)
                _emit({"ok": True, "manifest": manifest.to_dict()})
                return 0
            if args.backup_command == "restore":
                pub = (
                    Ed25519PublicKey.from_public_bytes(Path(args.public).read_bytes())
                    if args.public
                    else None
                )
                manifest = restore_backup(args.archive, args.target, public_key=pub, overwrite=args.overwrite)
                _emit({"ok": True, "target": args.target, "files_restored": len(manifest.files)})
                return 0

        if args.command == "sbom":
            doc = generate_sbom(args.root)
            rendered = json.dumps(doc, indent=2, sort_keys=True)
            if args.out:
                Path(args.out).write_text(rendered + "\n", encoding="utf-8")
                _emit({"ok": True, "out": args.out, "components": len(doc["components"])})
            else:
                print(rendered)
            return 0

        if args.command == "release":
            if args.release_command == "sign":
                priv = Ed25519PrivateKey.from_private_bytes(Path(args.key).read_bytes())
                sig = sign_artifact(args.artifact, priv, key_id=args.key_id)
                Path(args.out).write_text(json.dumps(sig, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                _emit({"ok": True, "signature_file": args.out, "sha256": sig["sha256"]})
                return 0
            if args.release_command == "verify":
                pub = Ed25519PublicKey.from_public_bytes(Path(args.public).read_bytes())
                sig_doc = json.loads(Path(args.sig).read_text(encoding="utf-8"))
                ok = verify_artifact_signature(args.artifact, sig_doc, pub)
                _emit({"ok": ok, "artifact": args.artifact})
                return 0 if ok else 1
            if args.release_command == "scan-deps":
                report = scan_dependencies(args.pyproject)
                _emit(report)
                return 0 if report["ok"] else 1

        if args.command == "benchmark":
            report = run_benchmark(iterations=args.iterations, max_p95_ms=args.max_p95_ms)
            _emit(report)
            return 0 if report["ok"] else 1

    except (StorageError, BackupError, FileNotFoundError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1
    return 2
