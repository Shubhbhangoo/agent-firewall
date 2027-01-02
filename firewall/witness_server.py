"""Standalone witness. Only this side of the protocol needs the vote signing key."""

from __future__ import annotations

import socket
import socketserver
import sqlite3
import ssl
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from firewall.anchor import anchor_kind_of
from firewall.quorum import InProcessQuorumWitness, QuorumError, QuorumReceipt
from firewall.witness_protocol import (
    PROTOCOL,
    Trust,
    WitnessError,
    decode,
    encode,
    fields,
    fingerprint,
    receive,
    send,
    statement,
)


class WitnessLedger:
    """One local signer with a durable, append-only history per anchor."""

    def __init__(
        self,
        path: Path,
        name: str,
        key: Ed25519PrivateKey,
        trust: Trust,
        *,
        initialize: bool = False,
    ):
        if name not in trust.keys or fingerprint(key.public_key()) != fingerprint(
            trust.keys[name]
        ):
            raise WitnessError("wrong_signing_key")
        self.name = name
        self.trust = trust
        self.signer = InProcessQuorumWitness(witness_id=name, private_key=key)
        self._lock = threading.RLock()
        self._identity = encode(
            {"protocol": PROTOCOL, "name": name, "trust": trust.identity()}
        )
        path = Path(path).resolve()
        if initialize:
            # Exclusive creation prevents accidental reinitialization.
            with path.open("xb"):
                pass
        self._db = sqlite3.connect(
            path.as_uri() + "?mode=rw", uri=True, timeout=3, check_same_thread=False
        )
        try:
            self._db.execute("PRAGMA synchronous=FULL")
            if initialize:
                with self._db:
                    self._db.execute("BEGIN IMMEDIATE")
                    self._db.execute("CREATE TABLE identity (config BLOB NOT NULL)")
                    self._db.execute(
                        "INSERT INTO identity VALUES (?)", (self._identity,)
                    )
                    self._db.execute("""CREATE TABLE history (
                        kind TEXT NOT NULL, anchor TEXT NOT NULL, seq INTEGER NOT NULL,
                        checkpoint BLOB NOT NULL, receipt BLOB NOT NULL,
                        PRIMARY KEY(kind, anchor, seq))""")
            if self._db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise WitnessError("corrupt_ledger")
            self._check_identity()
            for row in self._db.execute("SELECT * FROM history"):
                self._verify_row(row)
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _check_identity(self) -> None:
        if self._db.execute("SELECT config FROM identity").fetchall() != [
            (self._identity,)
        ]:
            raise WitnessError("ledger_identity_mismatch")

    def _verify_row(self, row: tuple) -> QuorumReceipt:
        kind, anchor, seq, raw_cp, raw_vote = row
        cp = self.trust.checkpoint(decode(raw_cp))
        vote = QuorumReceipt.from_dict(decode(raw_vote))
        self.trust.verify(self.name, vote)
        if (
            vote.position != (kind, anchor, seq)
            or vote.position != (cp.kind.value, cp.anchor_id, cp.sequence)
            or vote.statement != (cp.digest, cp.checkpoint_id)
        ):
            raise WitnessError("ledger_statement_mismatch")
        return vote

    def _latest(
        self, kind: str, anchor: str, sequence: int | None = None
    ) -> QuorumReceipt | None:
        query = "SELECT * FROM history WHERE kind=? AND anchor=?"
        args: tuple = (kind, anchor)
        if sequence is not None:
            query += " AND seq=?"
            args += (sequence,)
        row = self._db.execute(query + " ORDER BY seq DESC LIMIT 1", args).fetchone()
        return self._verify_row(row) if row else None

    def _publish(self, raw: dict) -> dict:
        cp = self.trust.checkpoint(raw)
        if len(encode(raw)) > 16384:
            raise WitnessError("checkpoint_too_large")
        request = statement(cp, self.trust.policy.policy_id)
        # Serialize the comparison and the durable write across processes too.
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._check_identity()
            last = self._latest(cp.kind.value, cp.anchor_id)
            if last and last.sequence >= cp.sequence:
                # Return signed evidence of disagreement. Never sign the proposed fork.
                return {"receipt": last.to_dict()}
            vote = self.signer.sign(request)
            self.trust.verify(self.name, vote)
            self._db.execute(
                "INSERT INTO history VALUES (?, ?, ?, ?, ?)",
                (*vote.position, encode(raw), encode(vote.to_dict())),
            )
        # The context manager committed before this reply became observable.
        return {"receipt": vote.to_dict()}

    def handle(self, msg: dict) -> dict:
        fields(msg, "protocol", "witness", "trust", "operation", "body")
        if (
            msg["protocol"] != PROTOCOL
            or msg["witness"] != self.name
            or msg["trust"] != self.trust.identity()
        ):
            raise WitnessError("configuration_mismatch")
        body = msg["body"]
        if msg["operation"] == "publish":
            return self._publish(body)
        with self._lock:
            self._check_identity()
            if msg["operation"] == "status":
                fields(body)
                count = self._db.execute("SELECT count(*) FROM history").fetchone()[0]
                return {
                    "records": count,
                    "key": fingerprint(self.trust.keys[self.name]),
                }
            if msg["operation"] == "inspect":
                fields(body, "kind", "anchor", "sequence")
                kind, anchor, seq = body["kind"], body["anchor"], body["sequence"]
                if (
                    not isinstance(kind, str)
                    or anchor_kind_of(kind) is None
                    or not isinstance(anchor, str)
                    or not anchor.strip()
                    or (
                        seq is not None
                        and (type(seq) is not int or not 0 <= seq < 2**63)
                    )
                ):
                    raise WitnessError("invalid_position")
                found = self._latest(kind, anchor, seq)
                if not found:
                    raise WitnessError("position_unknown")
                return {"receipt": found.to_dict()}
        raise WitnessError("unknown_operation")


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        deadline = time.monotonic() + 10
        self.request.settimeout(5)
        try:
            with server.context.wrap_socket(self.request, server_side=True) as channel:
                try:
                    data = server.ledger.handle(receive(channel, deadline))
                    reply = {"result": data}
                except WitnessError as exc:
                    reply = {"error": str(exc)}
                except (sqlite3.Error, QuorumError):
                    reply = {"error": "ledger_unavailable"}
                except (TypeError, ValueError, OverflowError, RecursionError):
                    reply = {"error": "invalid_request"}
                send(channel, reply, deadline)
        except (OSError, WitnessError):
            # Failed handshakes and disconnected clients have no response channel.
            return


class WitnessServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """Bounded, one request per mutually authenticated TLS connection."""

    request_queue_size = 32

    def __init__(
        self,
        address: tuple[str, int],
        ledger: WitnessLedger,
        *,
        cert: Path,
        key: Path,
        client_ca: Path,
    ):
        self.ledger = ledger
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.load_verify_locations(cafile=str(client_ca))
        self.context.load_cert_chain(cert, key, password=b"")
        self._slots = threading.BoundedSemaphore(32)
        super().__init__(address, _Handler)

    def process_request(self, request: socket.socket, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(
        self, request: socket.socket, client_address: Any
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()
