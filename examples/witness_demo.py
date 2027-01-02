"""Run a disposable three-process witness network with python -m examples.witness_demo.

All credentials and processes share one OS account. This is a transport and
recovery demonstration only. Use separately administered hosts for deployment.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from firewall.anchor import AnchorCheckpoint, AnchorKind, InProcessWitness
from firewall.cli_witness import run
from firewall.cli import build_parser
from firewall.sdk import FirewallSDK
from firewall.witness_client import WitnessPool


def _credentials(root: Path, names: tuple[str, ...]) -> None:
    """Ephemeral test CA with distinct client and server certificates."""
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local witness demo")])

    def builder(subject, key):
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
        )

    ca = (
        builder(issuer, ca_key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False
        )
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (root / "ca.pem").write_bytes(ca.public_bytes(pem))
    for name in (*names, "client"):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        usage = (
            ExtendedKeyUsageOID.CLIENT_AUTH
            if name == "client"
            else ExtendedKeyUsageOID.SERVER_AUTH
        )
        cert = (
            builder(subject, key)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                False,
            )
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.ExtendedKeyUsage([usage]), False)
            .sign(ca_key, hashes.SHA256())
        )
        (root / f"{name}.pem").write_bytes(cert.public_bytes(pem))
        (root / f"{name}.key").write_bytes(
            key.private_bytes(
                pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )


class Demo:
    names = ("east", "west", "north")

    def __init__(self, root: Path):
        self.root = root
        self.processes = {}
        self.endpoints = {}
        self.issuer = InProcessWitness(
            key_id="issuer", private_key=Ed25519PrivateKey.generate()
        )
        self.client = root / "client.json"

    def _write(self, name, data):
        (self.root / name).write_text(json.dumps(data, indent=2), encoding="utf8")

    def initialize(self):
        _credentials(self.root, self.names)
        (self.root / "issuer.pub").write_bytes(
            self.issuer._private_key.public_key().public_bytes_raw()
        )
        self._write(
            "trust.json",
            {
                "issuer_id": "issuer",
                "issuer_key": "issuer.pub",
                "threshold": 2,
                "witnesses": {n: f"{n}.pub" for n in self.names},
            },
        )
        parser = build_parser()
        for name in self.names:
            self._write(
                f"{name}.json",
                {
                    "trust": "trust.json",
                    "witness": name,
                    "signing_key": f"{name}.sign",
                    "database": f"{name}.db",
                    "bind": "127.0.0.1",
                    "port": 0,
                    "client_ca": "ca.pem",
                    "key": f"{name}.key",
                    "cert": f"{name}.pem",
                },
            )
            args = [
                "witness",
                "keygen",
                "--private",
                str(self.root / f"{name}.sign"),
                "--public",
                str(self.root / f"{name}.pub"),
            ]
            if run(parser.parse_args(args)):
                raise RuntimeError("key generation failed")
        for name in self.names:
            args = ["witness", "init", "--config", str(self.root / f"{name}.json")]
            if run(parser.parse_args(args)):
                raise RuntimeError("witness initialization failed")

    def start(self, name: str):
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "firewall.cli",
                "witness",
                "serve",
                "--config",
                str(self.root / f"{name}.json"),
            ],
            stdout=subprocess.PIPE,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.processes[name] = process
        with ThreadPoolExecutor(max_workers=1) as reader:
            try:
                line = reader.submit(process.stdout.readline).result(timeout=30)
                if not line:
                    raise RuntimeError(f"{name} did not start")
                ready = json.loads(line)
                if ready["ready"] != name:
                    raise RuntimeError("wrong witness")
            except BaseException:
                self.stop(name)
                raise
        self.endpoints[name] = {
            "ip": "127.0.0.1",
            "port": ready["port"],
            "server_name": name,
        }

    def stop(self, name: str):
        process = self.processes.pop(name)
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdout.close()

    def pool(self):
        self._write(
            "client.json",
            {
                "trust": "trust.json",
                "ca": "ca.pem",
                "cert": "client.pem",
                "key": "client.key",
                "timeout": 3,
                "endpoints": self.endpoints,
            },
        )
        return WitnessPool.load(self.client)

    def checkpoint(self, anchor="demo", sequence=0, digest=None):
        return self.issuer.sign(
            AnchorCheckpoint(
                kind=AnchorKind.LINEAGE_HEAD,
                anchor_id=anchor,
                sequence=sequence,
                digest=digest or f"{sequence:064x}",
                issued_at=1.0,
            )
        )

    def sdk(self):
        pool = self.pool()
        return FirewallSDK(
            anchor_witness=self.issuer,
            witness_keys={"issuer": pool.trust.issuer_key},
            quorum_policy=pool.trust.policy,
            quorum_witness_keys=pool.trust.keys,
            require_witness_quorum=True,
        )

    def close(self):
        for name in list(self.processes):
            self.stop(name)


def main():
    with tempfile.TemporaryDirectory() as temp:
        demo = Demo(Path(temp))
        try:
            demo.initialize()
            for name in demo.names:
                demo.start(name)
            pool = demo.pool()
            sdk = demo.sdk()
            try:
                for seq, stop in enumerate((None, "east", "west")):
                    if stop:
                        demo.stop(stop)
                    report = pool.collect(sdk, demo.checkpoint(sequence=seq))
                    decision = report.decision
                    print(
                        f"Round {seq}   {decision.votes}/3 votes   "
                        f"{decision.reason or 'confirmed'}"
                    )
                    if decision.satisfied != (seq < 2):
                        raise RuntimeError("unexpected quorum decision")
                demo.start("east")
                head = demo.pool().inspect("east", "lineage_head", "demo")
                print(f"Restarted east   recovered sequence {head.sequence}")
            finally:
                sdk.close()
        finally:
            demo.close()


if __name__ == "__main__":
    main()
