"""Portable signed witness evidence. Snapshots contain no private keys or executable SQL."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from firewall.quorum import QuorumReceipt
from firewall.trust_history import History, digest, slot
from firewall.witness_protocol import PROTOCOL, WitnessError, decode, encode, fields


def ledger_identity(trust, name):
    return {"protocol": PROTOCOL, "name": name, "trust": trust.identity()}


def source_epoch(history: History, identity: dict) -> int:
    fields(identity, "name", "trust", "protocol")
    name = identity["name"]
    for e in reversed(history.epochs):
        if name in e.trust.keys and identity == ledger_identity(e.trust, name):
            return e.number
    legacy = history.legacy()
    if name in legacy.keys and identity == ledger_identity(legacy, name):
        return 0
    raise WitnessError("ledger_identity_mismatch")


def verify_row(history, name, row):
    kind, anchor, seq, raw_cp, raw_vote = row
    vote = QuorumReceipt.from_dict(decode(raw_vote))
    epoch = history.historical(vote)
    trust = history.epochs[epoch - 1].trust if epoch else history.legacy()
    cp = trust.checkpoint(decode(raw_cp))
    if (
        vote.witness_id != name
        or vote.position != (kind, anchor, seq)
        or vote.position != (cp.kind.value, cp.anchor_id, cp.sequence)
        or vote.statement != (cp.digest, cp.checkpoint_id)
    ):
        raise WitnessError("ledger_statement_mismatch")
    return vote


def snapshot(db: sqlite3.Connection) -> dict:
    (identity,) = db.execute("SELECT config FROM identity").fetchall()
    tables = ["history"]
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='archive'"
    ).fetchone():
        tables.append("archive")
    rows = []
    for table in tables:
        for kind, anchor, seq, cp, vote in db.execute(f"SELECT * FROM {table}"):
            rows.append(
                {
                    "checkpoint": decode(cp),
                    "receipt": decode(vote),
                    "position": [kind, anchor, seq],
                    "archive": table == "archive",
                }
            )
    return {"identity": decode(identity[0]), "rows": sorted(rows, key=encode)}


def verify_snapshot(history: History, data: dict) -> str:
    fields(data, "identity", "rows")
    epoch = source_epoch(history, data["identity"])
    name = data["identity"]["name"]
    if name not in history.tip.trust.keys or not isinstance(data["rows"], list):
        raise WitnessError("invalid_backup_witness")
    seen = set()
    for entry in data["rows"]:
        fields(entry, "checkpoint", "receipt", "position", "archive")
        if (
            type(entry["archive"]) is not bool
            or not isinstance(entry["position"], list)
            or len(entry["position"]) != 3
        ):
            raise WitnessError("invalid_backup_row")
        row = (
            *entry["position"],
            encode(entry["checkpoint"]),
            encode(entry["receipt"]),
        )
        vote = verify_row(history, name, row)
        if history.historical(vote) > epoch:
            raise WitnessError("future_backup_vote")
        if not entry["archive"]:
            if vote.position in seen:
                raise WitnessError("duplicate_backup_position")
            seen.add(vote.position)
    for entry in data["rows"]:
        if entry["archive"] and tuple(entry["position"]) not in seen:
            raise WitnessError("missing_backup_position")
    return name


def backup(history: History, database: Path, output: Path, signing_key: Path) -> str:
    db = sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        db.execute("BEGIN")
        data = snapshot(db)
        name = verify_snapshot(history, data)
    finally:
        db.close()
    key = Ed25519PrivateKey.from_private_bytes(signing_key.read_bytes())
    if (
        key.public_key().public_bytes_raw()
        != history.tip.trust.keys[name].public_bytes_raw()
    ):
        raise WitnessError("wrong_signing_key")
    body = {
        "domain": "agent-firewall/witness-backup/v1",
        "head": history.tip.head,
        "snapshot": data,
    }
    raw = encode({"body": body, "signature": key.sign(encode(body)).hex()})
    with output.open("xb") as stream:
        stream.write(raw)
    return digest(encode(data))


def open_backup(history: History, file: Path) -> dict:
    """Check the whole snapshot, including row membership, before approval."""
    envelope = decode(file.read_bytes())
    fields(envelope, "body", "signature")
    body = envelope["body"]
    fields(body, "domain", "head", "snapshot")
    if body["domain"] != "agent-firewall/witness-backup/v1":
        raise WitnessError("invalid_backup_domain")
    epoch = next((e for e in history.epochs if e.head == body["head"]), None)
    data = body["snapshot"]
    name = verify_snapshot(history, data)
    if not epoch or source_epoch(history, data["identity"]) > epoch.number:
        raise WitnessError("invalid_backup_epoch")
    previous = history.tip.recovery
    if history.tip.locked and previous and epoch.number < previous["number"]:
        raise WitnessError("backup_predates_recovery")
    key = epoch.trust.keys.get(name)
    if (
        not key
        or key.public_bytes_raw() != history.tip.trust.keys[name].public_bytes_raw()
    ):
        raise WitnessError("retired_backup_key")
    try:
        key.verify(bytes.fromhex(envelope["signature"]), encode(body))
    except (TypeError, ValueError, InvalidSignature) as exc:
        raise WitnessError("invalid_backup_signature") from exc
    return data


def recovery_checkpoint(history: History, files: list[Path]) -> dict:
    if not history.tip.locked:
        raise WitnessError("lockdown_required")
    backups, floors, seen = {}, {}, {}
    for file in files:
        data = open_backup(history, file)
        name = data["identity"]["name"]
        if name in backups:
            raise WitnessError("duplicate_backup_witness")
        backups[name] = digest(encode(data))
        for entry in data["rows"]:
            cp = entry["checkpoint"]
            key = slot(cp["kind"], cp["anchor_id"])
            seq = cp["sequence"]
            if seen.setdefault((key, seq), cp["checkpoint_id"]) != cp["checkpoint_id"]:
                raise WitnessError("conflicting_backups")
            if key not in floors or seq > floors[key]["sequence"]:
                floors[key] = {"sequence": seq, "checkpoint_id": cp["checkpoint_id"]}
    if set(backups) != set(history.tip.trust.keys):
        raise WitnessError("missing_recovery_backup")
    return {"backups": backups, "floors": floors}


def verify_recovery(history: History, data: dict) -> str:
    name = verify_snapshot(history, data)
    recovery = history.tip.recovery
    if (
        history.tip.locked
        or not recovery
        or recovery["backups"].get(name) != digest(encode(data))
    ):
        raise WitnessError("unapproved_backup")
    return name


def restore(history: History, file: Path, destination: Path) -> str:
    data = open_backup(history, file)
    name = verify_recovery(history, data)
    # Never replace a live database, even if the caller specifies it by mistake.
    with destination.open("xb"):
        pass
    db = sqlite3.connect(destination.resolve().as_uri() + "?mode=rw", uri=True)
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE identity (config BLOB NOT NULL)")
            db.execute("INSERT INTO identity VALUES (?)", (encode(data["identity"]),))
            db.execute("""CREATE TABLE history (kind TEXT NOT NULL,anchor TEXT NOT NULL,
                seq INTEGER NOT NULL,checkpoint BLOB NOT NULL,receipt BLOB NOT NULL,
                PRIMARY KEY(kind,anchor,seq))""")
            db.execute("CREATE TABLE archive AS SELECT * FROM history WHERE 0")
            for entry in data["rows"]:
                table = "archive" if entry["archive"] else "history"
                db.execute(
                    f"INSERT INTO {table} VALUES (?,?,?,?,?)",
                    (
                        *entry["position"],
                        encode(entry["checkpoint"]),
                        encode(entry["receipt"]),
                    ),
                )
            if snapshot(db) != data:
                raise WitnessError("recovery_verification_failed")
    finally:
        db.close()
    return name
