"""Executable contract checks using isolated ephemeral keys and no live authority."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from firewall.invariants.model import holds, violated
from firewall.quorum import InProcessQuorumWitness, QuorumReceipt, QuorumError
from firewall.trust_history import DOMAIN, History, digest, check_floor
from firewall.witness_protocol import WitnessError, encode
from firewall.witness_recovery import ledger_identity, verify_recovery


def _fixture():
    keys = {
        name: Ed25519PrivateKey.generate()
        for name in ("a", "b", "c", "issuer", "admin", "next")
    }
    public = {name: k.public_key().public_bytes_raw().hex() for name, k in keys.items()}
    records = []

    def advance(action, change):
        event = {
            "domain": DOMAIN,
            "parent": digest(encode(records[-1]["event"])) if records else "",
            "number": len(records) + 1,
            "action": action,
            "change": change,
            "reason": "invariant exercise",
            "time_ns": 1,
        }
        record = {"event": event, "signature": keys["admin"].sign(encode(event)).hex()}
        next_history = History.verify(
            {"records": records + [record]}, public["admin"], digest(encode(event))
        )
        records.append(record)
        return next_history

    first = advance(
        "init",
        {
            "issuer_id": "issuer",
            "issuer": public["issuer"],
            "threshold": 2,
            "keys": {n: public[n] for n in ("a", "b", "c")},
        },
    )
    return advance, first, keys, public


def _rejects(fn, *args):
    try:
        fn(*args)
    except (WitnessError, QuorumError):
        return True
    return False


def transitions():
    name = "TRUST_TRANSITION_SOUNDNESS"
    try:
        advance, first, _, public = _fixture()
        rotated = advance("rotate", {"witness": "a", "key": public["next"]})
        revoked = advance("revoke", {"witness": "c"})
        if (
            first.tip.trust.policy.policy_id == rotated.tip.trust.policy.policy_id
            or "c" in revoked.tip.trust.keys
            or not _rejects(advance, "rotate", {"witness": "a", "key": public["a"]})
            or not _rejects(advance, "rotate", {"witness": "b", "key": public["c"]})
            or not _rejects(advance, "policy", {"threshold": 1})
        ):
            return violated(
                name, "rotation, revocation or threshold constraints failed"
            )
        return holds(
            name, "Rotation changed the policy ID and retired keys stayed excluded."
        )
    except Exception as exc:
        return violated(
            name, f"cannot exercise signed transitions ({type(exc).__name__})"
        )


def recovery():
    name = "RECOVERY_INTEGRITY"
    try:
        advance, first, _, _ = _fixture()
        snapshots = {
            w: {"identity": ledger_identity(first.tip.trust, w), "rows": []}
            for w in first.tip.trust.keys
        }
        change = {
            "backups": {w: digest(encode(data)) for w, data in snapshots.items()},
            "floors": {},
        }
        if not _rejects(advance, "recover", change):
            return violated(name, "recovery was accepted outside lockdown")
        locked = advance("lockdown", {})
        restored = advance("recover", change)
        verify_recovery(restored, snapshots["a"])
        if (
            not locked.tip.locked
            or restored.tip.locked
            or not _rejects(verify_recovery, restored, dict(snapshots["a"], rows=[{}]))
            or not _rejects(check_floor, {"sequence": 5}, {"sequence": 4})
        ):
            return violated(
                name, "recovery accepted changed evidence or an old position"
            )
        return holds(
            name, "Recovery required lockdown and refused altered evidence and rewind."
        )
    except Exception as exc:
        return violated(name, f"cannot exercise recovery ({type(exc).__name__})")


def historical():
    name = "HISTORICAL_TRUST_VERIFIABILITY"
    try:
        advance, first, keys, public = _fixture()
        old = first.tip.trust
        witness = InProcessQuorumWitness(witness_id="a", private_key=keys["a"])
        vote = witness.sign(
            QuorumReceipt(
                "lineage_head",
                "exercise",
                1,
                "digest",
                "checkpoint",
                old.policy.policy_id,
                "",
            )
        )
        rotated = advance("rotate", {"witness": "a", "key": public["next"]})
        if rotated.historical(vote) != 1 or not _rejects(
            rotated.tip.trust.verify, "a", vote
        ):
            return violated(
                name, "a retired vote became live or lost its historical verification"
            )
        return holds(name, "Historical votes verify under their original epoch only.")
    except Exception as exc:
        return violated(
            name, f"cannot exercise historical verification ({type(exc).__name__})"
        )
