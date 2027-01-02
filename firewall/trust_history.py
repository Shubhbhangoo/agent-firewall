"""Signed witness trust epochs. Runtime code needs only the pinned public key."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from firewall.quorum import QuorumError, QuorumReceipt, WitnessPolicy
from firewall.witness_protocol import Trust, WitnessError, decode, encode, fields

DOMAIN = "agent-firewall/trust-epoch/v1"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex32(value: Any) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise WitnessError("invalid_trust_identifier")
    return bytes.fromhex(value)


def public(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(hex32(value))


def inventory(trust: Trust) -> dict:
    return {
        "issuer_id": trust.issuer_id,
        "issuer": trust.issuer_key.public_bytes_raw().hex(),
        "threshold": trust.policy.threshold,
        "keys": {
            name: key.public_bytes_raw().hex() for name, key in trust.keys.items()
        },
    }


@dataclass(frozen=True)
class Epoch:
    number: int
    head: str
    trust: Trust
    locked: bool
    retired: frozenset[str]
    revoked: frozenset[str]
    recovery: dict | None


def transition(previous: Epoch | None, event: dict, authority: str) -> Epoch:
    """Replay one verified administrator action. No transition accepts a supplied state."""
    fields(event, "domain", "number", "parent", "action", "reason", "time_ns", "change")
    number = previous.number + 1 if previous else 1
    if (
        event["domain"] != DOMAIN
        or type(event["number"]) is not int
        or event["number"] != number
        or event["parent"] != (previous.head if previous else "")
        or not isinstance(event["reason"], str)
        or not event["reason"].strip()
        or len(event["reason"]) > 512
        or type(event["time_ns"]) is not int
        or event["time_ns"] <= 0
    ):
        raise WitnessError("invalid_trust_transition")
    head = digest(encode(event))
    action, change = event["action"], event["change"]
    if previous is None:
        if action != "init":
            raise WitnessError("missing_trust_genesis")
        fields(change, "issuer_id", "issuer", "threshold", "keys")
        if not isinstance(change["keys"], dict):
            raise WitnessError("invalid_trust_inventory")
        state = change
        locked, retired, revoked, recovery = False, set(), set(), None
    else:
        state = inventory(previous.trust)
        keys = state["keys"]
        locked = previous.locked
        retired, revoked = set(previous.retired), set(previous.revoked)
        recovery = previous.recovery
        if action in ("rotate", "revoke"):
            fields(change, *("witness", "key") if action == "rotate" else ("witness",))
            name = change["witness"]
            if not isinstance(name, str) or name not in keys:
                raise WitnessError("unknown_witness")
            retired.add(keys.pop(name))
            if action == "rotate":
                keys[name] = change["key"]
            else:
                revoked.add(name)
        elif action == "policy":
            fields(change, "threshold")
            if change["threshold"] == state["threshold"]:
                raise WitnessError("unchanged_threshold")
            state["threshold"] = change["threshold"]
        elif action == "lockdown" and not locked:
            fields(change)
            locked = True
        elif action == "recover" and locked:
            fields(change, "backups", "floors")
            backups = change["backups"]
            if not isinstance(backups, dict) or set(backups) != set(keys):
                raise WitnessError("missing_recovery_backup")
            for stamp in backups.values():
                hex32(stamp)
            floors = change["floors"]
            if not isinstance(floors, dict):
                raise WitnessError("invalid_recovery_checkpoint")
            for slot, item in floors.items():
                fields(item, "sequence", "checkpoint_id")
                hex32(slot)
                hex32(item["checkpoint_id"])
                if (
                    type(item["sequence"]) is not int
                    or not 0 <= item["sequence"] < 2**63
                ):
                    raise WitnessError("invalid_recovery_checkpoint")
            if recovery:
                for slot, old in recovery["floors"].items():
                    check_floor(old, floors.get(slot, {}))
            recovery = {"number": number, "backups": backups, "floors": floors}
            locked = False
        else:
            raise WitnessError("invalid_trust_transition")
    for key in state["keys"].values():
        hex32(key)
        if key in retired:
            raise WitnessError("retired_witness_key")
    if authority in (state["issuer"], *state["keys"].values()):
        raise WitnessError("shared_authority_key")
    policy = WitnessPolicy.derive(
        state["threshold"], list(state["keys"]), epoch_id=head
    )
    trust = Trust(
        policy,
        state["issuer_id"],
        public(state["issuer"]),
        {w: public(k) for w, k in state["keys"].items()},
    )
    return Epoch(
        number, head, trust, locked, frozenset(retired), frozenset(revoked), recovery
    )


def check_floor(floor: dict, value: dict) -> None:
    if value.get("sequence", -1) < floor["sequence"]:
        raise WitnessError("anchor_rewind")
    if (
        value["sequence"] == floor["sequence"]
        and value["checkpoint_id"] != floor["checkpoint_id"]
    ):
        raise WitnessError("anchor_quorum_split")


def slot(kind: str, anchor: str) -> str:
    return digest(encode({"kind": kind, "anchor": anchor}))


@dataclass(frozen=True)
class History:
    authority: str
    records: tuple[bytes, ...]
    epochs: tuple[Epoch, ...]

    @property
    def tip(self) -> Epoch:
        return self.epochs[-1]

    @classmethod
    def verify(cls, data: dict, authority: str, expected: str) -> History:
        fields(data, "records")
        key = public(authority)
        if not isinstance(data["records"], list) or not data["records"]:
            raise WitnessError("missing_trust_genesis")
        records, epochs = [], []
        for item in data["records"]:
            fields(item, "event", "signature")
            try:
                key.verify(bytes.fromhex(item["signature"]), encode(item["event"]))
            except (TypeError, ValueError, InvalidSignature) as exc:
                raise WitnessError("invalid_trust_signature") from exc
            epoch = transition(epochs[-1] if epochs else None, item["event"], authority)
            records.append(encode(item))
            epochs.append(epoch)
        if epochs[-1].head != expected:
            raise WitnessError("trust_head_mismatch")
        return cls(authority, tuple(records), tuple(epochs))

    def legacy(self) -> Trust:
        """Only the enrolled v3.7 inventory can verify pre-enrollment receipts."""
        initial = self.epochs[0].trust
        policy = WitnessPolicy.derive(initial.policy.threshold, list(initial.keys))
        return replace(initial, policy=policy)

    def historical(self, vote: QuorumReceipt) -> int:
        """Return the signing epoch. This operation never submits or counts a vote."""
        for epoch in reversed(self.epochs):
            if vote.policy_id == epoch.trust.policy.policy_id:
                if epoch.locked:
                    raise WitnessError("trust_lockdown")
                epoch.trust.verify(vote.witness_id, vote)
                return epoch.number
        self.legacy().verify(vote.witness_id, vote)
        return 0


@dataclass(frozen=True)
class ActiveTrust:
    """An immutable snapshot bound to an independently protected deployment pin."""

    config: Path
    pin: bytes
    history: History

    @classmethod
    def open(cls, config: Path) -> ActiveTrust:
        config = config.absolute()
        raw = config.read_bytes()
        pin = decode(raw)
        fields(pin, "authority", "head", "history")
        if not isinstance(pin["history"], str):
            raise WitnessError("invalid_trust_pin")
        data = decode((config.parent / pin["history"]).read_bytes())
        return cls(config, raw, History.verify(data, pin["authority"], pin["head"]))

    def trust(self) -> Trust:
        return replace(self.history.tip.trust, control=self)

    def check(self, trust: Trust) -> None:
        try:
            current = self.config.read_bytes()
        except OSError as exc:
            raise WitnessError("trust_pin_unavailable") from exc
        if current != self.pin or trust.identity() != self.history.tip.trust.identity():
            raise WitnessError("trust_epoch_changed")
        if self.history.tip.locked:
            raise WitnessError("trust_lockdown")

    def check_position(
        self, kind: str, anchor: str, sequence: int, checkpoint_id: str
    ) -> None:
        recovery = self.history.tip.recovery
        if recovery:
            floor = recovery["floors"].get(slot(kind, anchor))
            if floor:
                check_floor(
                    floor, {"sequence": sequence, "checkpoint_id": checkpoint_id}
                )
