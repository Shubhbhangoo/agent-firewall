"""Witness key independence and authenticated recovery of quorum rounds."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from firewall.anchor import AnchorKind
from firewall.invariants import runtime
from firewall.quorum import (
    QuorumCheckpointMismatchError,
    QuorumDecision,
    QuorumEquivocationError,
    QuorumKeyConflictError,
    QuorumPolicyError,
    QuorumStoreError,
    QuorumStaleReceiptError,
    WitnessPolicy,
    WitnessQuorumJournal,
)
from firewall.quorum_store import SQLiteQuorumStore
from firewall.sdk import FirewallSDK
from test_v3_5_witness_quorum import (
    ACTION,
    QUORUM_IDS,
    REQUEST,
    bound_round,
    collect,
    make_capability,
    make_checkpoint,
    make_quorum_sdk,
    make_receipt,
)


KIND = AnchorKind.LINEAGE_HEAD
A, B, C = QUORUM_IDS


def public_keys(witnesses):
    return {name: w._private_key.public_key() for name, w in witnesses.items()}


def test_sdk_rejects_two_names_for_the_same_key_material():
    key = Ed25519PrivateKey.generate().public_key()
    copy = Ed25519PublicKey.from_public_bytes(key.public_bytes_raw())
    with pytest.raises(QuorumKeyConflictError) as error:
        FirewallSDK(
            quorum_policy=WitnessPolicy.derive(2, (A, B)),
            quorum_witness_keys={A: key, B: copy},
            require_witness_quorum=True,
        )
    assert error.value.reason == "anchor_witness_key_conflict"


def test_registration_is_idempotent_and_rejects_replacement_atomically():
    journal, witnesses, policy, checkpoint = bound_round()
    keys = public_keys(witnesses)
    receipt = make_receipt(witnesses, A, checkpoint, policy)
    journal.submit_receipt(receipt)
    before = journal.witness_key_fingerprints()
    journal.register_witness_key(A, keys[A])
    with pytest.raises(QuorumKeyConflictError):
        journal.register_witness_key(A, Ed25519PrivateKey.generate().public_key())
    with pytest.raises(QuorumKeyConflictError):
        journal.register_witness_key("alias", keys[A])
    assert journal.witness_key_fingerprints() == before
    assert journal.verify_receipt(receipt)
    assert journal.status(KIND, checkpoint.anchor_id).votes == 1


def test_concurrent_registrations_have_one_owner():
    journal = WitnessQuorumJournal()
    key = Ed25519PrivateKey.generate()
    ready = Barrier(3)

    def register(name):
        ready.wait(timeout=10)
        try:
            journal.register_witness_key(name, key.public_key())
        except QuorumKeyConflictError:
            return None
        return name

    with ThreadPoolExecutor(max_workers=3) as pool:
        owners = tuple(filter(None, pool.map(register, QUORUM_IDS)))
    assert len(owners) == 1
    assert journal.witness_keys() == owners


def test_invariant_checks_distinct_keys_independently_of_registration():
    journal, witnesses, policy, checkpoint = bound_round()
    collect(journal, witnesses, policy, checkpoint, ids=(A, B))
    journal.confirm_quorum(KIND, checkpoint.anchor_id)
    # Simulate a regressed registry. All counted signatures still verify.
    journal._witness_keys[C] = journal._witness_keys[A]
    assert any(
        "share one signing key" in f for f in runtime._quorum_record_findings(journal)
    )


@pytest.fixture
def store(tmp_path):
    with SQLiteQuorumStore(tmp_path / "quorum.db") as db:
        yield db


def seed(store, *, ids=(A, B), confirm=True):
    journal, witnesses, policy, checkpoint = bound_round(backend=store)
    collect(journal, witnesses, policy, checkpoint, ids=ids)
    if confirm:
        assert journal.confirm_quorum(KIND, checkpoint.anchor_id).satisfied
    return witnesses, policy, checkpoint


def assert_unverifiable(journal, checkpoint):
    anchor = (KIND, checkpoint.anchor_id)
    assert journal.confirmed(*anchor) is None
    status = journal.status(*anchor)
    assert not status.satisfied and not status.confirmed
    assert status.reason == "anchor_quorum_unverifiable"
    decision = journal.confirm_quorum(*anchor)
    assert not decision.satisfied and decision.reason == status.reason


@pytest.mark.parametrize("change", ["missing", "replaced", "swapped", "none"])
def test_restart_requires_keys_for_signed_votes(store, change):
    witnesses, _, checkpoint = seed(store)
    keys = public_keys(witnesses)
    if change == "missing":
        del keys[A]
    elif change == "replaced":
        keys[A] = Ed25519PrivateKey.generate().public_key()
    elif change == "swapped":
        keys[A], keys[B] = keys[B], keys[A]
    else:
        keys.clear()
    restored = WitnessQuorumJournal(backend=store, witness_keys=keys)
    assert_unverifiable(restored, checkpoint)
    assert len(restored.votes(KIND, checkpoint.anchor_id)) < 2
    # Opening with bad configuration never destroys the original evidence.
    correct = public_keys(witnesses)
    del correct[C]  # a witness who never signed need not be online
    recovered = WitnessQuorumJournal(backend=store, witness_keys=correct)
    assert recovered.confirmed(KIND, checkpoint.anchor_id).satisfied


def test_valid_pending_vote_survives_restart(store):
    witnesses, policy, checkpoint = seed(store, ids=(A,), confirm=False)
    restored = WitnessQuorumJournal(
        backend=store, witness_keys=public_keys(witnesses), policy=policy
    )
    assert restored.confirmed(KIND, checkpoint.anchor_id) is None
    restored.submit_receipt(make_receipt(witnesses, B, checkpoint, policy))
    assert restored.confirm_quorum(KIND, checkpoint.anchor_id).satisfied


def test_used_policy_cannot_be_replaced_by_reopening_the_store(store):
    witnesses, policy, _ = seed(store)
    with pytest.raises(QuorumPolicyError):
        WitnessQuorumJournal(
            backend=store,
            witness_keys=public_keys(witnesses),
            policy=WitnessPolicy.derive(1, QUORUM_IDS),
        )
    assert store.active_policy_id() == policy.policy_id


@pytest.mark.parametrize("damage", ["receipt", "signature", "binding"])
def test_confirmation_needs_its_signed_evidence(store, damage):
    witnesses, _, checkpoint = seed(store)
    with store._require_connection() as db:
        if damage == "receipt":
            db.execute("DELETE FROM quorum_receipts WHERE witness_id = ?", (A,))
        elif damage == "signature":
            row = db.execute(
                "SELECT payload FROM quorum_receipts WHERE witness_id = ?", (A,)
            ).fetchone()
            data = json.loads(row[0])
            data["signature"] = "AAAA"
            db.execute(
                "UPDATE quorum_receipts SET payload = ? WHERE witness_id = ?",
                (json.dumps(data), A),
            )
        else:
            db.execute("DELETE FROM quorum_bindings")
    restored = WitnessQuorumJournal(backend=store, witness_keys=public_keys(witnesses))
    assert_unverifiable(restored, checkpoint)


@pytest.mark.parametrize(
    "changes",
    [
        {"witness_ids": (A, A)},
        {"witness_ids": (A, C)},
        {"threshold": 1},
        {"witness_ids": (A,)},
        {"digest": "f" * 64},
        {"checkpoint_id": "other"},
    ],
)
def test_self_consistent_decision_needs_matching_distinct_votes(store, changes):
    witnesses, policy, cp = seed(store, confirm=False)
    fields = dict(
        anchor_kind=KIND.value,
        anchor_id=cp.anchor_id,
        sequence=cp.sequence,
        digest=cp.digest,
        checkpoint_id=cp.checkpoint_id,
        policy_id=policy.policy_id,
        threshold=2,
        witness_ids=(A, B),
        satisfied=True,
        reason=None,
        at=0.0,
    )
    store.insert_decision(QuorumDecision.derive(**(fields | changes)))
    restored = WitnessQuorumJournal(backend=store, witness_keys=public_keys(witnesses))
    assert_unverifiable(restored, cp)


def test_two_checkpoints_cannot_share_votes_at_one_position():
    journal, witnesses, policy, cp = bound_round()
    collect(journal, witnesses, policy, cp, ids=(A,))
    with pytest.raises(QuorumCheckpointMismatchError):
        journal.bind_checkpoint(make_checkpoint(digest="f" * 64))
    assert journal.target(KIND, cp.anchor_id).checkpoint_id == cp.checkpoint_id


def test_pending_position_cannot_move_backwards(store):
    journal, witnesses, _, cp = bound_round(backend=store, sequence=3)
    with pytest.raises(QuorumStaleReceiptError):
        journal.bind_checkpoint(make_checkpoint(sequence=2))
    restored = WitnessQuorumJournal(backend=store, witness_keys=public_keys(witnesses))
    assert restored.target(KIND, cp.anchor_id).sequence == 3


@pytest.mark.parametrize("mismatch", [{"digest": "f" * 64}, {"policy_id": "other"}])
def test_signed_dissent_survives_restart_before_confirmation(tmp_path, mismatch):
    path = tmp_path / "split.db"
    with SQLiteQuorumStore(path) as db:
        journal, witnesses, policy, cp = bound_round(backend=db)
        collect(journal, witnesses, policy, cp, ids=(A, B))
        receipt = make_receipt(witnesses, C, cp, policy, **mismatch)
        for _ in range(2):
            with pytest.raises((QuorumCheckpointMismatchError, QuorumPolicyError)):
                journal.submit_receipt(receipt)
    with SQLiteQuorumStore(path) as db:
        keys = public_keys(witnesses)
        restored = WitnessQuorumJournal(backend=db, witness_keys=keys)
        assert restored.dissent(KIND, cp.anchor_id) == (receipt,)
        assert restored.status(KIND, cp.anchor_id).votes == 2
        assert (
            restored.confirm_quorum(KIND, cp.anchor_id).reason == "anchor_quorum_split"
        )
        del keys[C]
        assert_unverifiable(WitnessQuorumJournal(backend=db, witness_keys=keys), cp)


def test_existing_split_decision_cannot_be_cleared_by_restart(store):
    journal, witnesses, policy, cp = bound_round(backend=store)
    collect(journal, witnesses, policy, cp, ids=(A, B))
    with pytest.raises(QuorumCheckpointMismatchError):
        journal.submit_receipt(make_receipt(witnesses, C, cp, policy, digest="f" * 64))
    assert journal.confirm_quorum(KIND, cp.anchor_id).reason == "anchor_quorum_split"
    # v3.5 persisted the decision but had no dissent table.
    with store._require_connection() as db:
        db.execute("DELETE FROM quorum_dissent")
    restored = WitnessQuorumJournal(backend=store, witness_keys=public_keys(witnesses))
    assert restored.status(KIND, cp.anchor_id).reason == "anchor_quorum_split"
    assert restored.confirm_quorum(KIND, cp.anchor_id).reason == "anchor_quorum_split"


def test_dissent_write_failure_blocks_confirmation(store, monkeypatch):
    journal, witnesses, policy, cp = bound_round(backend=store)
    collect(journal, witnesses, policy, cp, ids=(A, B))

    def fail(receipt):
        raise OSError("write failed")

    monkeypatch.setattr(store, "insert_dissent", fail)
    with pytest.raises(QuorumStoreError):
        journal.submit_receipt(make_receipt(witnesses, C, cp, policy, digest="f" * 64))
    assert_unverifiable(journal, cp)


@pytest.mark.parametrize("name", [A, C])
def test_late_conflict_blocks_use_but_preserves_the_decision(store, name):
    journal, witnesses, policy, cp = bound_round(backend=store)
    collect(journal, witnesses, policy, cp, ids=(A, B))
    original = journal.confirm_quorum(KIND, cp.anchor_id)
    error = QuorumEquivocationError if name == A else QuorumCheckpointMismatchError
    with pytest.raises(error):
        journal.submit_receipt(
            make_receipt(witnesses, name, cp, policy, digest="e" * 64)
        )
    assert_unverifiable(journal, cp)
    assert store.load_decisions() == (original,)
    restored = WitnessQuorumJournal(backend=store, witness_keys=public_keys(witnesses))
    assert_unverifiable(restored, cp)
    assert store.load_decisions() == (original,)


def test_both_equivocation_signatures_are_verified_on_restart(store):
    journal, witnesses, policy, cp = bound_round(backend=store)
    collect(journal, witnesses, policy, cp, ids=(A,))
    with pytest.raises(QuorumEquivocationError):
        journal.submit_receipt(make_receipt(witnesses, A, cp, policy, digest="e" * 64))
    restored = WitnessQuorumJournal(backend=store, witness_keys=public_keys(witnesses))
    assert restored.votes(KIND, cp.anchor_id) == ()
    assert restored.poisoned() == ()
    with store._require_connection() as db:
        data = json.loads(
            db.execute("SELECT payload FROM quorum_equivocation").fetchone()[0]
        )
        data["second"]["signature"] = "AAAA"
        db.execute("UPDATE quorum_equivocation SET payload = ?", (json.dumps(data),))
    damaged = WitnessQuorumJournal(backend=store, witness_keys=public_keys(witnesses))
    assert_unverifiable(damaged, cp)


def test_unverifiable_anchor_does_not_disable_unrelated_anchors(store):
    journal, witnesses, policy, bad = bound_round(backend=store)
    good = make_checkpoint(anchor_id="independent")
    journal.bind_checkpoint(good)
    for checkpoint, voters in [(bad, (A, B)), (good, (B, C))]:
        collect(journal, witnesses, policy, checkpoint, ids=voters)
        assert journal.confirm_quorum(KIND, checkpoint.anchor_id).satisfied
    keys = public_keys(witnesses)
    del keys[A]
    restored = WitnessQuorumJournal(backend=store, witness_keys=keys)
    assert_unverifiable(restored, bad)
    assert restored.confirmed(KIND, good.anchor_id).satisfied


def test_unverified_restart_blocks_sdk_progression(store):
    sdk, witnesses, policy = make_quorum_sdk()
    try:
        capability = make_capability(sdk)
        issued = sdk.authorize_execution(capability, ACTION, dict(REQUEST))
        lineage = sdk.lineage_for_lease(issued.lease.lease_id)
        cp = sdk.anchor_confirm(sdk.anchor_publish(KIND, lineage.lineage_id))
        journal = WitnessQuorumJournal(
            backend=store, witness_keys=public_keys(witnesses), policy=policy
        )
        journal.bind_checkpoint(cp)
        collect(journal, witnesses, policy, cp, ids=(A, B))
        assert journal.confirm_quorum(KIND, cp.anchor_id).satisfied
        sdk.quorum = WitnessQuorumJournal(backend=store)
        refused = sdk.reserve_execution(
            issued.lease, capability, ACTION, dict(REQUEST), execution_id="v36"
        )
        assert not refused.allowed
        assert refused.reason == "anchor_quorum_unverifiable"
        assert runtime.check_witness_quorum_soundness(sdk).status.value == "violated"
    finally:
        sdk.close()
