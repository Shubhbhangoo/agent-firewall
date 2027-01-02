"""Signed administration, migration, recovery and a real three-process drill."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from examples.trust_demo import ManagedDemo, drill
from firewall.cli import main
from firewall.quorum import QuorumError, QuorumPolicyError, QuorumReceipt
from firewall.sdk import FirewallSDK
from firewall.witness_protocol import PROTOCOL, Trust, WitnessError, decode, encode
from firewall.witness_server import WitnessLedger


@pytest.fixture
def demo(tmp_path):
    d = ManagedDemo(tmp_path)
    d.initialize()
    return d


def ledger(d, name, legacy=False):
    config = decode((d.root / f"{name}.json").read_bytes())
    key = Ed25519PrivateKey.from_private_bytes(
        (d.root / config["signing_key"]).read_bytes()
    )
    trust = Trust.load(d.root / "trust.json" if legacy else d.config)
    return WitnessLedger(d.root / config["database"], name, key, trust)


def publish(d, name="east", legacy=False, **kwargs):
    with closing(ledger(d, name, legacy)) as local:
        reply = local.handle(
            {
                "protocol": PROTOCOL,
                "operation": "publish",
                "witness": name,
                "trust": local.trust.identity(),
                "body": d.checkpoint(**kwargs).to_dict(),
            }
        )
        return QuorumReceipt.from_dict(reply["receipt"])


def test_live_rotation_lockdown_restore(tmp_path):
    drill(tmp_path)


def test_confirmations_survive_restart_only_inside_their_epoch(demo):
    path = demo.root / "rounds.db"
    trust = Trust.load(demo.config)
    cp = demo.checkpoint()
    with FirewallSDK(quorum_trust=trust, quorum_store_path=path) as sdk:
        sdk.quorum_bind_checkpoint(cp)
        for name in ("east", "west"):
            sdk.quorum_submit_receipt(publish(demo, name))
        assert sdk.quorum_confirm(cp.kind, cp.anchor_id).satisfied
    with FirewallSDK(quorum_trust=trust, quorum_store_path=path) as reopened:
        assert reopened.quorum_confirmed(cp.kind, cp.anchor_id).satisfied
    with FirewallSDK() as static:
        with pytest.raises(QuorumPolicyError):
            static.quorum_register_policy(trust.policy.to_dict())
    demo.rotate()
    with FirewallSDK(
        quorum_trust=Trust.load(demo.config), quorum_store_path=path
    ) as rotated:
        assert rotated.quorum_confirmed(cp.kind, cp.anchor_id) is None


def test_modified_live_ledger_cannot_replace_approved_backup(demo):
    publish(demo, sequence=1)
    demo.change("lockdown")
    demo.change("recover", *demo.backups())
    with closing(sqlite3.connect(demo.root / "east.db")) as db, db:
        db.execute("DELETE FROM history")
    with pytest.raises(WitnessError, match="unapproved_backup"):
        ledger(demo, "east")


def test_retired_witness_cannot_supply_recovery_backup(demo):
    backups = demo.backups()
    demo.rotate()
    demo.change("lockdown")
    with pytest.raises(WitnessError, match="retired_backup_key"):
        demo.change("recover", *backups)


def test_lockdown_stops_lease_progress_even_with_a_confirmed_quorum(demo):
    trust = Trust.load(demo.config)
    with FirewallSDK(
        quorum_trust=trust,
        anchor_witness=demo.issuer,
        witness_keys={"issuer": trust.issuer_key},
    ) as sdk:
        sdk.generate_key("v38")
        cap = sdk.issue(
            agent="agent-a", capability="payments.send", constraints={"amount_max": 100}
        )
        issued = sdk.authorize_execution(cap, "payments.send", {"amount": 5})
        assert issued.allowed
        lineage = sdk.lineage_for_lease(issued.lease.lease_id)
        cp = sdk.anchor_confirm(sdk.anchor_publish("lineage_head", lineage.lineage_id))
        sdk.quorum_bind_checkpoint(cp)
        for name in ("east", "west"):
            with closing(ledger(demo, name)) as signer:
                response = signer.handle(
                    {
                        "protocol": PROTOCOL,
                        "trust": trust.identity(),
                        "operation": "publish",
                        "witness": name,
                        "body": cp.to_dict(),
                    }
                )
                sdk.quorum_submit_receipt(response["receipt"])
        assert sdk.quorum_confirm(cp.kind, cp.anchor_id).satisfied
        demo.change("lockdown")
        outcome = sdk.reserve_execution(
            issued.lease, cap, "payments.send", {"amount": 5}, execution_id="blocked"
        )
        assert not outcome.allowed and outcome.reason == "trust_epoch_changed"


@pytest.mark.parametrize("edit", ["truncate", "reason", "order", "signature"])
def test_replay_validates_every_record_and_the_pin(demo, edit):
    demo.rotate()
    archive = demo.root / decode(demo.config.read_bytes())["history"]
    data = decode(archive.read_bytes())
    records = data["records"]
    if edit == "truncate":
        records.pop()
    elif edit == "reason":
        records[0]["event"]["reason"] = "edited"
    elif edit == "order":
        records.reverse()
    else:
        records[1]["signature"] = "00" * 64
    archive.write_bytes(encode(data))
    with pytest.raises(WitnessError):
        Trust.load(demo.config)


def test_invalid_changes_leave_pin_untouched(demo):
    before = demo.config.read_bytes()
    with pytest.raises(WitnessError, match="already_initialized"):
        demo.change("init", "--inventory", demo.root / "trust.json")
    with pytest.raises(WitnessError, match="wrong_trust_authority"):
        demo.change("lockdown", "--key", demo.root / "east.sign")
    with pytest.raises(WitnessError, match="trust_head_mismatch"):
        demo.change("lockdown", "--expect", "0" * 64)
    with pytest.raises((WitnessError, QuorumError)):
        demo.change("policy", "--threshold", 1)
    with pytest.raises(WitnessError, match="shared_signing_key"):
        demo.change("rotate", "--witness", "east", "--public", demo.root / "west.pub")
    assert demo.config.read_bytes() == before


def test_stale_administrator_cli_fails_without_logging_secrets(demo, capsys):
    capsys.readouterr()
    assert (
        main(
            [
                "trust-epoch",
                "lockdown",
                "--config",
                str(demo.config),
                "--key",
                str(demo.admin),
                "--reason",
                "sensitive reason",
                "--expect",
                "old",
            ]
        )
        == 2
    )
    captured = capsys.readouterr()
    assert not captured.out
    assert decode(captured.err.encode()) == {"error": "trust_head_mismatch"}


def test_retired_keys_and_revoked_names_remain_excluded(demo):
    vote = publish(demo, "north")
    demo.rotate()
    demo.change("revoke", "--witness", "north")
    for name in ("north", "east"):
        with pytest.raises(WitnessError, match="retired_witness_key"):
            demo.change(
                "rotate", "--witness", "west", "--public", demo.root / f"{name}.pub"
            )
    with pytest.raises(WitnessError, match="unknown_witness"):
        demo.change("rotate", "--witness", "north", "--public", demo.root / "north.pub")
    with pytest.raises(WitnessError, match="wrong_signing_key"):
        ledger(demo, "north")
    file = demo.root / "vote.json"
    file.write_bytes(encode(vote.to_dict()))
    assert demo.command("verify-receipt", "--input", file)["signing_epoch"] == 1


def test_policy_round_trip_never_reuses_votes_or_counts_replay_as_dissent(demo):
    legacy = publish(demo, legacy=True)
    original = publish(demo)
    demo.change("policy", "--threshold", 3)
    demo.change("policy", "--threshold", 2)
    current = Trust.load(demo.config)
    assert current.control.history.historical(legacy) == 0
    assert current.control.history.historical(original) == 1
    with FirewallSDK(quorum_trust=current) as sdk:
        cp = demo.checkpoint()
        sdk.quorum_bind_checkpoint(cp)
        for old in (legacy, original):
            with pytest.raises(QuorumPolicyError):
                sdk.quorum_submit_receipt(old)
        for name in ("east", "west"):
            sdk.quorum_submit_receipt(publish(demo, name))
        assert sdk.quorum_confirm(cp.kind, cp.anchor_id).satisfied
    with pytest.raises(WitnessError, match="trust_epoch_unpinned"):
        replace(current, control=None).check_active()


def test_live_lock_and_pin_loss_fail_closed(demo):
    current = Trust.load(demo.config)
    with (
        FirewallSDK(quorum_trust=current) as sdk,
        closing(ledger(demo, "east")) as signer,
    ):
        demo.change("lockdown")
        assert sdk._trust_refusal() == "trust_epoch_changed"
        with pytest.raises(WitnessError, match="trust_epoch_changed"):
            sdk.quorum_bind_checkpoint(demo.checkpoint())
        with pytest.raises(WitnessError, match="trust_epoch_changed"):
            signer.handle({})
        demo.change("policy", "--threshold", 3)
        with pytest.raises(WitnessError, match="trust_lockdown"):
            ledger(demo, "east")
        with pytest.raises(WitnessError, match="trust_lockdown"):
            FirewallSDK(quorum_trust=Trust.load(demo.config))
        demo.config.unlink()
        assert sdk._trust_refusal() == "trust_pin_unavailable"


def test_signed_snapshot_detects_removed_rows_before_approval(demo):
    publish(demo, sequence=4)
    backups = demo.backups()
    demo.change("lockdown")
    file = backups[1]
    report = demo.command("verify-backup", "--before-approval", "--input", file)
    assert report["verified_witness"] == "east"
    assert report["rows"] == 1 and not report["approval_checked"]
    body = decode(file.read_bytes())
    body["body"]["snapshot"]["rows"].pop()
    file.write_bytes(encode(body))
    with pytest.raises(WitnessError, match="invalid_backup_signature"):
        demo.change("recover", *backups)
    assert demo.command("history")["locked"]


def test_recovery_requires_lock_and_one_snapshot_per_active_witness(demo):
    backups = demo.backups()
    with pytest.raises(WitnessError, match="lockdown_required"):
        demo.change("recover", *backups)
    demo.change("lockdown")
    with pytest.raises(WitnessError, match="missing_recovery_backup"):
        demo.change("recover", *backups[:-2])
    with pytest.raises(WitnessError, match="duplicate_backup_witness"):
        demo.change("recover", *backups, *backups[:2])
    with pytest.raises(WitnessError, match="wrong_signing_key"):
        demo.command(
            "backup",
            "--database",
            demo.root / "east.db",
            "--output",
            demo.root / "bad",
            "--signing-key",
            demo.root / "west.sign",
        )
    with pytest.raises(WitnessError, match="unapproved_backup"):
        demo.command("verify-backup", "--input", backups[1])
    demo.change("recover", *backups)
    assert (
        demo.command("verify-backup", "--input", backups[1])["verified_witness"]
        == "east"
    )
    with pytest.raises(FileExistsError):
        demo.command(
            "restore",
            "--input",
            backups[1],
            "--expect",
            demo.head,
            "--database",
            demo.root / "east.db",
        )


def test_recovery_refuses_conflicting_statements(demo):
    publish(demo, "west", sequence=2, digest="a" * 64)
    publish(demo, "east", sequence=2, digest="b" * 64)
    demo.change("lockdown")
    with pytest.raises(WitnessError, match="conflicting_backups"):
        demo.change("recover", *demo.backups())


def test_recovery_floor_applies_to_lagging_witness_and_next_recovery(demo):
    older = demo.backups()
    publish(demo, "west", sequence=5)
    demo.change("lockdown")
    fresh = demo.root / "fresh.json"
    demo.command(
        "backup",
        "--database",
        demo.root / "west.db",
        "--output",
        fresh,
        "--signing-key",
        demo.root / "west.sign",
    )
    demo.change(
        "recover", *[fresh if p == demo.root / "west.backup.json" else p for p in older]
    )
    with pytest.raises(WitnessError, match="unapproved_backup"):
        demo.command("verify-backup", "--input", demo.root / "west.backup.json")
    with pytest.raises(WitnessError, match="anchor_rewind"):
        publish(demo, sequence=4)
    with pytest.raises(WitnessError, match="anchor_quorum_split"):
        publish(demo, sequence=5, digest="c" * 64)
    demo.change("lockdown")
    with pytest.raises(WitnessError, match="backup_predates_recovery"):
        demo.change("recover", *older)
