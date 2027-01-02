"""Deterministic, signed, tamper-evident backup and restore tooling."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


MANIFEST_NAME = "MANIFEST.json"
BACKUP_VERSION = "4.0"


class BackupError(RuntimeError):
    """Raised when backup creation, verification, or restoration fails."""


@dataclass(frozen=True)
class BackupManifest:
    """Manifest authenticating every file inside a backup archive."""

    version: str
    created_at: float
    files: dict[str, str]
    manifest_digest: str
    signature: Optional[str] = None
    key_id: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "version": self.version,
            "created_at": self.created_at,
            "files": dict(sorted(self.files.items())),
            "manifest_digest": self.manifest_digest,
        }
        if self.signature is not None:
            data["signature"] = self.signature
        if self.key_id is not None:
            data["key_id"] = self.key_id
        return data


def _canonical_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel_member(name: str) -> str:
    if not name or name.startswith("/") or name.startswith("\\") or "\\" in name:
        raise BackupError(f"unsafe archive member path: {name!r}")
    pure = PurePosixPath(name)
    if pure.is_absolute() or any(part in ("..", "") for part in pure.parts):
        raise BackupError(f"archive path traversal denied: {name!r}")
    return pure.as_posix()


def _collect_files(sources: Sequence[str | Path]) -> list[tuple[str, Path]]:
    collected: dict[str, Path] = {}
    for src in sources:
        path = Path(src)
        if not path.exists():
            raise BackupError(f"backup source does not exist: {path}")
        if path.is_file():
            collected[path.name] = path
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_symlink():
                    raise BackupError(f"refusing to archive symlink: {child}")
                if child.is_file():
                    rel = f"{path.name}/{child.relative_to(path).as_posix()}"
                    collected[rel] = child
        else:
            raise BackupError(f"unsupported backup source: {path}")
    if not collected:
        raise BackupError("no files found to back up")
    return sorted(collected.items())


def create_backup(
    sources: Sequence[str | Path],
    output_archive: str | Path,
    *,
    signing_key: Optional[Ed25519PrivateKey] = None,
    key_id: Optional[str] = None,
) -> BackupManifest:
    """Create a deterministic ``.tar.gz`` backup with SHA-256 manifest and optional Ed25519 signature."""
    entries = _collect_files(sources)
    file_hashes: dict[str, str] = {}
    file_payloads: list[tuple[str, bytes]] = []
    for rel_name, path in entries:
        safe_name = _safe_rel_member(rel_name)
        data = path.read_bytes()
        file_hashes[safe_name] = _sha256_bytes(data)
        file_payloads.append((safe_name, data))

    created_at = float(int(time.time()))
    unsigned = {
        "version": BACKUP_VERSION,
        "created_at": created_at,
        "files": dict(sorted(file_hashes.items())),
    }
    manifest_digest = _sha256_bytes(_canonical_bytes(unsigned))
    signature: Optional[str] = None
    if signing_key is not None:
        signature = signing_key.sign(_canonical_bytes({**unsigned, "manifest_digest": manifest_digest})).hex()

    manifest = BackupManifest(
        version=BACKUP_VERSION,
        created_at=created_at,
        files=dict(sorted(file_hashes.items())),
        manifest_digest=manifest_digest,
        signature=signature,
        key_id=key_id,
    )
    manifest_bytes = json.dumps(manifest.to_dict(), indent=2, sort_keys=True).encode("utf-8")

    out_path = Path(output_archive)
    if out_path.parent:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_path, mode="w:gz") as tf:
        for name, data in [(MANIFEST_NAME, manifest_bytes), *file_payloads]:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o600
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))
    return manifest


def verify_backup(
    archive_path: str | Path,
    *,
    public_key: Optional[Ed25519PublicKey] = None,
    require_signature: bool = False,
) -> BackupManifest:
    """Verify backup archive safety, SHA-256 digests, and optional Ed25519 signature."""
    target = Path(archive_path)
    if not target.is_file():
        raise BackupError(f"backup archive not found: {target}")

    members_data: dict[str, bytes] = {}
    try:
        with tarfile.open(target, mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or not member.isfile():
                    raise BackupError(f"unsafe non-regular member in archive: {member.name!r}")
                safe_name = _safe_rel_member(member.name)
                if safe_name in members_data:
                    raise BackupError(f"duplicate member in archive: {safe_name!r}")
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise BackupError(f"unreadable member in archive: {safe_name!r}")
                members_data[safe_name] = extracted.read()
    except BackupError:
        raise
    except (tarfile.TarError, OSError) as exc:
        raise BackupError(f"invalid backup archive: {exc}") from exc

    raw_manifest = members_data.pop(MANIFEST_NAME, None)
    if raw_manifest is None:
        raise BackupError("backup archive missing MANIFEST.json")
    try:
        parsed = json.loads(raw_manifest.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("corrupt MANIFEST.json") from exc
    if not isinstance(parsed, Mapping) or not isinstance(parsed.get("files"), Mapping):
        raise BackupError("invalid MANIFEST.json schema")

    files = {str(k): str(v) for k, v in parsed["files"].items()}
    unsigned = {
        "version": str(parsed.get("version", "")),
        "created_at": parsed.get("created_at"),
        "files": dict(sorted(files.items())),
    }
    expected_digest = _sha256_bytes(_canonical_bytes(unsigned))
    stored_digest = str(parsed.get("manifest_digest", ""))
    if expected_digest != stored_digest:
        raise BackupError("backup manifest digest mismatch")

    sig_hex = parsed.get("signature")
    if require_signature and not isinstance(sig_hex, str):
        raise BackupError("backup signature is required but missing")
    if public_key is not None:
        if not isinstance(sig_hex, str):
            raise BackupError("backup archive is unsigned")
        try:
            sig_bytes = bytes.fromhex(sig_hex)
            public_key.verify(sig_bytes, _canonical_bytes({**unsigned, "manifest_digest": stored_digest}))
        except (ValueError, InvalidSignature) as exc:
            raise BackupError("backup signature verification failed") from exc

    extra = sorted(set(members_data.keys()) - set(files.keys()))
    if extra:
        raise BackupError(f"unlisted files in backup archive: {extra}")
    missing = sorted(set(files.keys()) - set(members_data.keys()))
    if missing:
        raise BackupError(f"missing files in backup archive: {missing}")

    for name, expected_hash in sorted(files.items()):
        actual_hash = _sha256_bytes(members_data[name])
        if actual_hash != expected_hash:
            raise BackupError(f"backup file hash mismatch: {name}")

    return BackupManifest(
        version=unsigned["version"],
        created_at=float(unsigned["created_at"] or 0.0),
        files=unsigned["files"],
        manifest_digest=stored_digest,
        signature=sig_hex if isinstance(sig_hex, str) else None,
        key_id=str(parsed["key_id"]) if parsed.get("key_id") is not None else None,
    )


def restore_backup(
    archive_path: str | Path,
    target_dir: str | Path,
    *,
    public_key: Optional[Ed25519PublicKey] = None,
    require_signature: bool = False,
    overwrite: bool = False,
) -> BackupManifest:
    """Verify and safely extract a backup archive into ``target_dir``."""
    manifest = verify_backup(
        archive_path,
        public_key=public_key,
        require_signature=require_signature,
    )
    dest = Path(target_dir).resolve()
    if dest.exists() and any(dest.iterdir()) and not overwrite:
        raise BackupError(f"restore target directory is not empty: {dest}")
    dest.mkdir(parents=True, exist_ok=True)

    with tarfile.open(archive_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            safe_name = _safe_rel_member(member.name)
            if safe_name == MANIFEST_NAME:
                continue
            out_file = (dest / safe_name).resolve()
            try:
                out_file.relative_to(dest)
            except ValueError as exc:
                raise BackupError(f"restore escape denied: {safe_name!r}") from exc
            out_file.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                raise BackupError(f"unreadable member during restore: {safe_name!r}")
            out_file.write_bytes(src.read())
    return manifest
