"""Offline administration for signed trust transitions and witness recovery."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from firewall.quorum import QuorumError, QuorumReceipt
from firewall.trust_history import ActiveTrust, DOMAIN, History, digest, inventory
from firewall.witness_protocol import Trust, WitnessError, decode, encode
from firewall.witness_recovery import (
    backup,
    open_backup,
    recovery_checkpoint,
    restore,
    verify_recovery,
)


def register(subparsers) -> None:
    root = subparsers.add_parser(
        "trust-epoch", help="Manage signed witness epochs and recovery."
    )
    commands = root.add_subparsers(dest="operation", required=True)
    for action, help_text in {
        "init": "Enroll a static public inventory under a new authority.",
        "rotate": "Retire one witness key and register a new public key.",
        "revoke": "Permanently remove a witness identity and key.",
        "policy": "Set the threshold of the next epoch.",
        "lockdown": "Stop managed signing and execution progression.",
        "recover": "Approve verified witness backups and end lockdown.",
        "history": "Verify all transitions and print the audit trail.",
        "verify-receipt": "Verify a historical receipt without counting it.",
        "backup": "Export a consistent witness ledger snapshot.",
        "verify-backup": "Verify a snapshot against a signed recovery checkpoint.",
        "restore": "Restore an approved snapshot to a new database.",
    }.items():
        cmd = commands.add_parser(action, help=help_text)
        cmd.add_argument("--config", type=Path, required=True)
        if action in ("init", "rotate", "revoke", "policy", "lockdown", "recover"):
            cmd.add_argument(
                "--key", type=Path, required=True, help="Offline authority signing key."
            )
            cmd.add_argument("--reason", required=True)
            if action != "init":
                cmd.add_argument(
                    "--expect",
                    required=True,
                    help="Current independently recorded head.",
                )
        if action == "init":
            cmd.add_argument("--inventory", type=Path, required=True)
        if action in ("rotate", "revoke"):
            cmd.add_argument("--witness", required=True)
        if action == "rotate":
            cmd.add_argument("--public", type=Path, required=True)
        if action == "policy":
            cmd.add_argument("--threshold", type=int, required=True)
        if action == "recover":
            cmd.add_argument("--backup", action="append", type=Path, required=True)
        if action in ("verify-receipt", "verify-backup", "restore"):
            cmd.add_argument("--input", type=Path, required=True)
        if action in ("backup", "restore"):
            cmd.add_argument("--database", type=Path, required=True)
        if action == "backup":
            cmd.add_argument("--signing-key", type=Path, required=True)
            cmd.add_argument("--output", type=Path, required=True)
        if action == "verify-backup":
            cmd.add_argument(
                "--before-approval",
                action="store_true",
                help="Check witness evidence and display its digest without requiring admin approval.",
            )
        if action in (
            "verify-backup",
            "restore",
            "history",
            "verify-receipt",
            "backup",
        ):
            cmd.add_argument("--expect", required=action == "restore")


def _write_new(path: Path, value: dict) -> None:
    with path.open("xb") as stream:
        stream.write(encode(value))
        stream.flush()
        os.fsync(stream.fileno())


def _append(args) -> History:
    path = args.config.absolute()
    key = Ed25519PrivateKey.from_private_bytes(args.key.read_bytes())
    authority = key.public_key().public_bytes_raw().hex()
    action = args.operation
    records = []
    if action == "init":
        if path.exists():
            raise WitnessError("trust_already_initialized")
        initial = Trust.load(args.inventory)
        if initial.control is not None:
            raise WitnessError("static_inventory_required")
        change = inventory(initial)
        parent = ""
    else:
        previous = ActiveTrust.open(path)
        history = previous.history
        if authority != history.authority:
            raise WitnessError("wrong_trust_authority")
        parent = history.tip.head
        if args.expect != parent:
            raise WitnessError("trust_head_mismatch")
        records = [decode(record) for record in history.records]
        if action == "rotate":
            change = {"witness": args.witness, "key": args.public.read_bytes().hex()}
        elif action == "revoke":
            change = {"witness": args.witness}
        elif action == "policy":
            change = {"threshold": args.threshold}
        elif action == "recover":
            change = recovery_checkpoint(history, args.backup)
        else:
            change = {}
    event = {
        "domain": DOMAIN,
        "number": len(records) + 1,
        "parent": parent,
        "reason": args.reason,
        "time_ns": time.time_ns(),
        "action": action,
        "change": change,
    }
    head = digest(encode(event))
    records.append({"event": event, "signature": key.sign(encode(event)).hex()})
    data = {"records": records}
    checked = History.verify(data, authority, head)
    archive = path.with_name(f"epochs-{head}.json")
    pin = {"history": archive.name, "head": head, "authority": authority}
    # Two issuers must not silently fork a deployment from the same expected tip.
    lock = path.with_name(path.name + ".lock")
    with lock.open("xb"):
        pass
    try:
        if action == "init":
            if path.exists():
                raise WitnessError("trust_already_initialized")
        elif path.read_bytes() != previous.pin:
            raise WitnessError("trust_head_mismatch")
        _write_new(archive, data)
        stage = path.with_name(f".{uuid.uuid4().hex}.pin")
        _write_new(stage, pin)
        os.replace(stage, path)
    finally:
        lock.unlink()
    return checked


def execute(args) -> dict:
    op = args.operation
    if op in ("init", "rotate", "revoke", "policy", "lockdown", "recover"):
        history = _append(args)
    else:
        history = ActiveTrust.open(args.config).history
        if args.expect is not None and args.expect != history.tip.head:
            raise WitnessError("trust_head_mismatch")
    tip = history.tip
    result = {
        "epoch": tip.number,
        "head": tip.head,
        "locked": tip.locked,
        "threshold": tip.trust.policy.threshold,
        "witnesses": list(tip.trust.policy.witness_ids),
        "revoked": sorted(tip.revoked),
    }
    if op == "history":
        result["events"] = [decode(row)["event"] for row in history.records]
    elif op == "verify-receipt":
        vote = QuorumReceipt.from_dict(decode(args.input.read_bytes()))
        result.update(
            signing_epoch=history.historical(vote),
            witness=vote.witness_id,
            verified=True,
            receipt_id=vote.receipt_id,
        )
    elif op == "backup":
        result["digest"] = backup(history, args.database, args.output, args.signing_key)
    elif op == "verify-backup":
        data = open_backup(history, args.input)
        result["digest"] = digest(encode(data))
        result["rows"] = len(data["rows"])
        if args.before_approval:
            result["verified_witness"] = data["identity"]["name"]
            result["approval_checked"] = False
        else:
            result["verified_witness"] = verify_recovery(history, data)
            result["approval_checked"] = True
    elif op == "restore":
        result["restored_witness"] = restore(history, args.input, args.database)
    return result


def run(args: argparse.Namespace) -> int:
    try:
        print(json.dumps(execute(args), sort_keys=True))
        return 0
    except (
        WitnessError,
        QuorumError,
        sqlite3.Error,
        OSError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ) as exc:
        reason = (
            str(exc)
            if isinstance(exc, WitnessError)
            else getattr(exc, "reason", type(exc).__name__)
        )
        print(json.dumps({"error": reason}), file=sys.stderr)
        return 2
