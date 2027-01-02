"""Release engineering: CycloneDX SBOM, artifact signing, reproducible manifests, dep scan."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import re
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


_DEP_NAME_RE = re.compile(r"^([a-zA-Z0-9._-]+)")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_pyproject_minimal(pyproject_path: Path) -> tuple[str, str, list[str]]:
    text = pyproject_path.read_text(encoding="utf-8")
    name = "agent-firewall-security"
    version = "0.0.0"
    deps: list[str] = []
    name_m = re.search(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
    ver_m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if name_m:
        name = name_m.group(1)
    if ver_m:
        version = ver_m.group(1)
    deps_block = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.MULTILINE | re.DOTALL)
    if deps_block:
        deps = re.findall(r'"([^"]+)"', deps_block.group(1))
    return name, version, deps


def generate_sbom(project_root: str | Path) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON Software Bill of Materials."""
    root = Path(project_root)
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        raise FileNotFoundError(f"pyproject.toml not found under {root}")
    name, version, deps = _parse_pyproject_minimal(pyproject)

    components: list[dict[str, Any]] = []
    for spec in sorted(deps):
        m = _DEP_NAME_RE.match(spec.strip())
        pkg_name = m.group(1) if m else spec.strip()
        installed_ver = "unknown"
        try:
            installed_ver = importlib.metadata.version(pkg_name)
        except importlib.metadata.PackageNotFoundError:
            pass
        components.append(
            {
                "type": "library",
                "name": pkg_name,
                "version": installed_ver,
                "purl": f"pkg:pypi/{pkg_name.lower()}@{installed_ver}",
                "properties": [{"name": "declared_spec", "value": spec}],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "component": {
                "type": "application",
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{name.lower()}@{version}",
            },
        },
        "components": components,
    }


def sign_artifact(
    artifact_path: str | Path,
    private_key: Ed25519PrivateKey,
    *,
    key_id: str = "release-key",
) -> dict[str, Any]:
    """Sign a release artifact file with Ed25519 over canonical metadata JSON."""
    path = Path(artifact_path)
    if not path.is_file():
        raise FileNotFoundError(f"artifact not found: {path}")
    payload = {
        "artifact": path.name,
        "sha256": _sha256_file(path),
        "size": path.stat().st_size,
        "key_id": str(key_id),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_hex = private_key.sign(canonical).hex()
    return {
        **payload,
        "algorithm": "Ed25519",
        "signature": sig_hex,
    }


def verify_artifact_signature(
    artifact_path: str | Path,
    signature_doc: Mapping[str, Any],
    public_key: Ed25519PublicKey,
) -> bool:
    """Verify a release artifact against its detached Ed25519 signature document."""
    path = Path(artifact_path)
    if not path.is_file():
        return False
    try:
        actual_sha = _sha256_file(path)
        actual_size = path.stat().st_size
        if signature_doc.get("sha256") != actual_sha:
            return False
        if int(signature_doc.get("size", -1)) != actual_size:
            return False
        payload = {
            "artifact": str(signature_doc["artifact"]),
            "sha256": actual_sha,
            "size": actual_size,
            "key_id": str(signature_doc["key_id"]),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        public_key.verify(bytes.fromhex(str(signature_doc["signature"])), canonical)
        return True
    except (KeyError, ValueError, TypeError, InvalidSignature):
        return False


def compute_reproducible_manifest(
    root: str | Path,
    paths: Sequence[str],
) -> dict[str, Any]:
    """Compute a deterministic sorted SHA-256 manifest for build verification."""
    base = Path(root).resolve()
    files: dict[str, str] = {}
    for entry in paths:
        target = base / entry
        if target.is_file():
            files[target.relative_to(base).as_posix()] = _sha256_file(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if child.is_file() and "__pycache__" not in child.parts:
                    files[child.relative_to(base).as_posix()] = _sha256_file(child)
    ordered = dict(sorted(files.items()))
    canonical = json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "files": ordered,
        "manifest_sha256": hashlib.sha256(canonical).hexdigest(),
    }


def verify_reproducible_manifest(
    root: str | Path,
    manifest: Mapping[str, Any],
) -> tuple[bool, list[str]]:
    """Verify every file on disk matches a previously recorded reproducible manifest."""
    base = Path(root).resolve()
    expected_files = manifest.get("files")
    if not isinstance(expected_files, Mapping):
        return False, ["invalid manifest structure"]
    ordered = dict(sorted((str(k), str(v)) for k, v in expected_files.items()))
    canonical = json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if hashlib.sha256(canonical).hexdigest() != str(manifest.get("manifest_digest", manifest.get("manifest_sha256", ""))):
        return False, ["manifest_sha256 mismatch"]
    mismatches: list[str] = []
    for rel, expected_sha in ordered.items():
        target = (base / rel).resolve()
        try:
            target.relative_to(base)
        except ValueError:
            mismatches.append(f"path escape: {rel}")
            continue
        if not target.is_file():
            mismatches.append(f"missing: {rel}")
        elif _sha256_file(target) != expected_sha:
            mismatches.append(f"changed: {rel}")
    return len(mismatches) == 0, mismatches


def scan_dependencies(pyproject_path: str | Path) -> dict[str, Any]:
    """Audit declared dependencies for unsafe specs and missing version bounds."""
    path = Path(pyproject_path)
    name, version, deps = _parse_pyproject_minimal(path)
    findings: list[dict[str, str]] = []
    audited: list[dict[str, Any]] = []
    for spec in sorted(deps):
        stripped = spec.strip()
        if any(token in stripped for token in ("http://", "https://", "git+", " @ ")):
            findings.append({"dependency": stripped, "severity": "high", "issue": "unpinned VCS/URL source"})
        if "*" in stripped:
            findings.append({"dependency": stripped, "severity": "medium", "issue": "wildcard version specifier"})
        if not any(op in stripped for op in (">=", "==", "~=", ">")):
            findings.append({"dependency": stripped, "severity": "medium", "issue": "missing lower version bound"})
        m = _DEP_NAME_RE.match(stripped)
        pkg = m.group(1) if m else stripped
        installed = None
        try:
            installed = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            findings.append({"dependency": pkg, "severity": "low", "issue": "not installed in current environment"})
        audited.append({"spec": stripped, "package": pkg, "installed": installed})
    high_or_med = sum(1 for f in findings if f["severity"] in ("high", "critical"))
    return {
        "ok": high_or_med == 0,
        "project": name,
        "version": version,
        "dependencies": audited,
        "findings": findings,
    }
