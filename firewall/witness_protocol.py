"""Shared public trust configuration and bounded wire format for remote witnesses."""

from __future__ import annotations

import hashlib
import json
import math
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Mapping

if TYPE_CHECKING:
    from firewall.trust_history import ActiveTrust

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from firewall.anchor import AnchorCheckpoint, AnchorError, verify_checkpoint_signature
from firewall.quorum import WitnessPolicy, QuorumReceipt, verify_receipt_signature

PROTOCOL = "agent-firewall/witness/v1"
MAX_FRAME = 65536
MAX_WITNESSES = 32


class WitnessError(Exception):
    """A stable reason suitable for reporting without leaking request bodies."""


def _object(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise WitnessError("duplicate_field")
    return result


def _reject_constant(value: str) -> None:
    raise WitnessError("invalid_number")


def decode(raw: bytes) -> dict:
    try:
        obj = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise WitnessError("invalid_json") from exc
    if not isinstance(obj, dict):
        raise WitnessError("invalid_object")
    return obj


def encode(obj: dict) -> bytes:
    return json.dumps(
        obj, allow_nan=False, separators=(",", ":"), sort_keys=True
    ).encode()


def fields(obj: dict, *names: str) -> None:
    if not isinstance(obj, dict) or set(obj) != set(names):
        raise WitnessError("unexpected_fields")


def remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def send(sock: socket.socket, obj: dict, deadline: float) -> None:
    payload = encode(obj)
    if len(payload) > MAX_FRAME:
        raise WitnessError("oversized_frame")
    sock.settimeout(remaining(deadline))
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def receive(sock: socket.socket, deadline: float) -> dict:
    def read(count: int) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            sock.settimeout(remaining(deadline))
            part = sock.recv(count - len(buf))
            if not part:
                raise WitnessError("truncated_frame")
            buf.extend(part)
        return bytes(buf)

    (size,) = struct.unpack("!I", read(4))
    if not 0 < size <= MAX_FRAME:
        raise WitnessError("invalid_frame_size")
    return decode(read(size))


def fingerprint(key: Ed25519PublicKey) -> str:
    return hashlib.sha256(key.public_bytes_raw()).hexdigest()


@dataclass(frozen=True)
class Trust:
    """One policy, one pinned checkpoint issuer and one public key per voter."""

    policy: WitnessPolicy
    issuer_id: str
    issuer_key: Ed25519PublicKey
    keys: Mapping[str, Ed25519PublicKey]
    control: ActiveTrust | None = None

    def __post_init__(self) -> None:
        keys = dict(self.keys)
        if (
            not isinstance(self.issuer_id, str)
            or not self.issuer_id.strip()
            or not 2 <= self.policy.threshold <= len(keys) <= MAX_WITNESSES
            or WitnessPolicy.derive(
                self.policy.threshold, list(keys), epoch_id=self.policy.epoch_id
            ).policy_id
            != self.policy.policy_id
            or tuple(sorted(keys)) != self.policy.witness_ids
        ):
            raise WitnessError("invalid_witness_policy")
        if (
            len({fingerprint(k) for k in [self.issuer_key, *keys.values()]})
            != len(keys) + 1
        ):
            raise WitnessError("shared_signing_key")
        object.__setattr__(self, "keys", MappingProxyType(keys))

    @classmethod
    def load(cls, path: Path) -> Trust:
        data = decode(path.read_bytes())
        if "history" in data:
            from firewall.trust_history import ActiveTrust

            return ActiveTrust.open(path).trust()
        fields(data, "threshold", "issuer_id", "issuer_key", "witnesses")

        def public(name: str) -> Ed25519PublicKey:
            return Ed25519PublicKey.from_public_bytes((path.parent / name).read_bytes())

        if not isinstance(data["witnesses"], dict):
            raise WitnessError("invalid_witnesses")
        keys = {name: public(file) for name, file in data["witnesses"].items()}
        return cls(
            WitnessPolicy.derive(data["threshold"], list(keys)),
            data["issuer_id"],
            public(data["issuer_key"]),
            keys,
        )

    def identity(self) -> dict:
        return {
            "policy_id": self.policy.policy_id,
            "issuer_id": self.issuer_id,
            "issuer": fingerprint(self.issuer_key),
            "keys": {w: fingerprint(k) for w, k in self.keys.items()},
        }

    def check_active(self) -> None:
        if self.control is not None:
            self.control.check(self)
        elif self.policy.epoch_id:
            raise WitnessError("trust_epoch_unpinned")

    def checkpoint(self, raw: dict) -> AnchorCheckpoint:
        try:
            cp = AnchorCheckpoint.from_dict(raw)
            if (
                raw != cp.to_dict()
                or cp.sequence >= 2**63
                or not math.isfinite(cp.issued_at)
                or cp.witness_key_id != self.issuer_id
                or cp.checkpoint_id != cp.rederived_id()
                or not verify_checkpoint_signature(cp, self.issuer_key)
            ):
                raise WitnessError("invalid_checkpoint")
        except (AnchorError, ValueError, OverflowError, TypeError) as exc:
            raise WitnessError("invalid_checkpoint") from exc
        if self.control is not None:
            self.control.check_position(
                cp.kind.value, cp.anchor_id, cp.sequence, cp.checkpoint_id
            )
        return cp

    def verify(self, name: str, vote: QuorumReceipt) -> None:
        if (
            name not in self.keys
            or vote.witness_id != name
            or vote.policy_id != self.policy.policy_id
            or not math.isfinite(vote.issued_at)
            or not vote.rederives()
            or not verify_receipt_signature(vote, self.keys[name])
        ):
            raise WitnessError("invalid_witness_receipt")


def statement(cp: AnchorCheckpoint, policy_id: str) -> QuorumReceipt:
    return QuorumReceipt(
        anchor_kind=cp.kind.value,
        anchor_id=cp.anchor_id,
        sequence=cp.sequence,
        digest=cp.digest,
        checkpoint_id=cp.checkpoint_id,
        policy_id=policy_id,
        witness_id="",
        issued_at=cp.issued_at,
    )
