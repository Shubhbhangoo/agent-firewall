"""Operator commands for remote witnesses. Outputs one JSON object per line."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from firewall.quorum import QuorumError
from firewall.witness_protocol import Trust, WitnessError, decode, fields


def register(subparsers) -> None:
    witness = subparsers.add_parser(
        "witness", help="Operate a remote checkpoint witness."
    )
    quorum = subparsers.add_parser("quorum", help="Inspect remote quorum evidence.")
    local = witness.add_subparsers(dest="operation", required=True)
    group = quorum.add_subparsers(dest="operation", required=True)
    keys = local.add_parser(
        "keygen", help="Generate a signing key on this witness host."
    )
    keys.add_argument("--private", type=Path, required=True)
    keys.add_argument("--public", type=Path, required=True)
    for parser, name, help_text in (
        (local, "init", "Create a new witness database exactly once."),
        (local, "serve", "Serve an initialized witness over mutual TLS."),
        (local, "status", "Query one witness from a client."),
        (local, "inspect", "Read a signed witness receipt."),
        (group, "health", "Check connectivity to all witnesses."),
        (group, "verify", "Check a signed checkpoint against current remote heads."),
    ):
        cmd = parser.add_parser(name, help=help_text)
        cmd.add_argument("--config", type=Path, required=True)
        if name in ("status", "inspect"):
            cmd.add_argument("--witness", required=True)
        if name == "inspect":
            cmd.add_argument("--kind", required=True)
            cmd.add_argument("--anchor", required=True)
            cmd.add_argument("--sequence", type=int)
        if name == "verify":
            cmd.add_argument("--checkpoint", type=Path, required=True)


def _serve(args: argparse.Namespace) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from firewall.witness_server import WitnessLedger, WitnessServer

    config = decode(args.config.read_bytes())
    fields(
        config,
        "trust",
        "witness",
        "signing_key",
        "database",
        "bind",
        "port",
        "cert",
        "key",
        "client_ca",
    )
    base = args.config.parent
    trust = Trust.load(base / config["trust"])
    name = config["witness"]
    key = Ed25519PrivateKey.from_private_bytes(
        (base / config["signing_key"]).read_bytes()
    )
    if (
        not isinstance(config["bind"], str)
        or not config["bind"]
        or type(config["port"]) is not int
        or not 0 <= config["port"] <= 65535
    ):
        raise WitnessError("invalid_bind_address")
    ledger = WitnessLedger(
        base / config["database"], name, key, trust, initialize=args.operation == "init"
    )
    try:
        if args.operation == "init":
            return {"initialized": name}
        with WitnessServer(
            (config["bind"], config["port"]),
            ledger,
            cert=base / config["cert"],
            key=base / config["key"],
            client_ca=base / config["client_ca"],
        ) as server:
            print(
                json.dumps({"ready": name, "port": server.server_address[1]}),
                flush=True,
            )
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            return {"stopped": name}
    finally:
        ledger.close()


def _generate(args: argparse.Namespace) -> dict:
    import os
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from firewall.witness_protocol import fingerprint

    if args.public.exists() or args.public.resolve() == args.private.resolve():
        raise WitnessError("key_path_conflict")
    key = Ed25519PrivateKey.generate()
    fd = os.open(
        args.private,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
        0o600,
    )
    with os.fdopen(fd, "wb") as out:
        out.write(key.private_bytes_raw())
    with args.public.open("xb") as out:
        out.write(key.public_key().public_bytes_raw())
    return {"fingerprint": fingerprint(key.public_key())}


def run(args: argparse.Namespace) -> int:
    from firewall.witness_client import WitnessPool

    try:
        code = 0
        if args.operation == "keygen":
            result = _generate(args)
        elif args.operation in ("init", "serve"):
            result = _serve(args)
        else:
            pool = WitnessPool.load(args.config)
            if args.operation == "status":
                result = pool.status(args.witness)
            elif args.operation == "inspect":
                result = pool.inspect(
                    args.witness, args.kind, args.anchor, args.sequence
                ).to_dict()
            elif args.operation == "health":
                result = pool.health()
                code = 1 if result["errors"] else 0
            else:
                cp = pool.trust.checkpoint(decode(args.checkpoint.read_bytes()))
                report = pool.verify(cp)
                result = report.to_dict()
                code = 0 if report.decision.satisfied else 1
        print(json.dumps(result, sort_keys=True))
        return code
    except (
        WitnessError,
        QuorumError,
        OSError,
        sqlite3.Error,
        TypeError,
        ValueError,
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
