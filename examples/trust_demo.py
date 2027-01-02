"""Local v3.8 lifecycle drill. Run with python -m examples.trust_demo."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from examples.witness_demo import Demo
from firewall.cli import build_parser
from firewall.cli_trust import execute
from firewall.sdk import FirewallSDK
from firewall.witness_protocol import WitnessError


class ManagedDemo(Demo):
    """One host for demonstration only. Production administrators sign offline."""

    def _write(self, name, data):
        if name == "client.json":
            data["trust"] = "managed.json"
        super()._write(name, data)

    def initialize(self):
        super().initialize()
        self.config = self.root / "managed.json"
        self.admin = self.root / "admin.sign"
        self.admin.write_bytes(Ed25519PrivateKey.generate().private_bytes_raw())
        self.parser = build_parser()
        self.change("init", "--inventory", self.root / "trust.json")
        for name in self.names:
            self.configure(name, trust="managed.json")

    def configure(self, name, **values):
        file = self.root / f"{name}.json"
        self._write(file.name, {**json.loads(file.read_bytes()), **values})

    def command(self, operation, *args):
        return execute(
            self.parser.parse_args(
                [
                    "trust-epoch",
                    operation,
                    "--config",
                    str(self.config),
                    *map(str, args),
                ]
            )
        )

    def change(self, operation, *args):
        options = [] if operation == "init" else ["--expect", self.head]
        result = self.command(
            operation,
            "--key",
            self.admin,
            "--reason",
            f"Local drill {operation}",
            *options,
            *args,
        )
        self.head = result["head"]
        print(f"Epoch {result['epoch']}   {operation}   {self.head[:12]}")
        return result

    def rotate(self):
        key = Ed25519PrivateKey.generate()
        (self.root / "east-new.sign").write_bytes(key.private_bytes_raw())
        public = self.root / "east-new.pub"
        public.write_bytes(key.public_key().public_bytes_raw())
        self.change("rotate", "--witness", "east", "--public", public)
        self.configure("east", signing_key="east-new.sign")

    def restart(self):
        self.close()
        self.endpoints.clear()
        for name in self.command("history")["witnesses"]:
            self.start(name)

    def sdk(self):
        return FirewallSDK(
            quorum_trust=self.pool().trust,
            quorum_store_path=self.root / "sdk.db",
            anchor_witness=self.issuer,
            witness_keys={"issuer": self.issuer._private_key.public_key()},
        )

    def backups(self):
        files = []
        for name in self.command("history")["witnesses"]:
            file = self.root / f"{name}.backup.json"
            server = json.loads((self.root / f"{name}.json").read_bytes())
            self.command(
                "backup",
                "--database",
                self.root / server["database"],
                "--output",
                file,
                "--signing-key",
                self.root / server["signing_key"],
            )
            files.extend(["--backup", file])
        return files


def drill(root: Path):
    demo = ManagedDemo(root)
    try:
        demo.initialize()
        demo.restart()
        cp = demo.checkpoint("order-42", sequence=3)
        with demo.sdk() as sdk:
            pool = demo.pool()
            original = pool.collect(sdk, cp)
            assert original.decision.satisfied and original.decision.votes == 3
            old = pool.inspect("east", "lineage_head", "order-42")
            demo.rotate()
            try:
                pool.collect(sdk, cp)
            except WitnessError as exc:
                assert str(exc) == "trust_epoch_changed"
            else:
                raise AssertionError("the stale collector was accepted")
        demo.restart()
        with demo.sdk() as sdk:
            pool = demo.pool()
            assert pool.trust.control.history.historical(old) == 1
            assert pool.inspect("east", "lineage_head", "order-42") == old
            assert sdk.quorum_confirmed(cp.kind, cp.anchor_id) is None
            current = pool.collect(sdk, cp)
            assert (
                current.decision.satisfied
                and current.decision.policy_id != old.policy_id
            )
            print("Original signature verified for audit. Fresh quorum confirmed.")
            demo.change("lockdown")
            assert sdk._trust_refusal() == "trust_epoch_changed"
        demo.close()
        demo.change("revoke", "--witness", "north")
        demo.change("recover", *demo.backups())
        demo.command(
            "restore",
            "--expect",
            demo.head,
            "--input",
            root / "east.backup.json",
            "--database",
            root / "east-restored.db",
        )
        demo.configure("east", database="east-restored.db")
        demo.restart()
        with demo.sdk() as sdk:
            pool = demo.pool()
            assert pool.trust.control.history.tip.revoked == {"north"}
            try:
                pool.collect(sdk, demo.checkpoint("order-42", sequence=2))
            except WitnessError as exc:
                assert str(exc) == "anchor_rewind"
            else:
                raise AssertionError("a stale checkpoint was accepted")
            final = pool.collect(sdk, demo.checkpoint("order-42", sequence=4))
            assert final.decision.satisfied and final.decision.votes == 2
            print("Recovered 2-of-2. Rewind refused. Revoked witness excluded.")
    finally:
        demo.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        drill(Path(tmp))
