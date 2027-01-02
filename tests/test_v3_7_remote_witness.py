"""Real socket, process, persistence and SDK checks for the v3.7 witness protocol."""

from __future__ import annotations

import ast
import json
import socket
import sqlite3
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from examples.witness_demo import Demo
from firewall.anchor import AnchorCheckpoint, AnchorKind, InProcessWitness
from firewall.cli import main
from firewall.invariants import static
from firewall.quorum import (
    QuorumReceipt,
    WitnessPolicy,
    QuorumStoreError,
    QuorumCheckpointMismatchError,
)
from firewall.sdk import FirewallSDK
from firewall.witness_client import Endpoint, WitnessPool
from firewall.witness_protocol import (
    MAX_FRAME,
    PROTOCOL,
    Trust,
    WitnessError,
    decode,
    encode,
    receive,
)
from firewall.witness_server import WitnessLedger

KIND = "lineage_head"


def test_sdk_releases_both_sqlite_handles_on_close(tmp_path):
    sdk = FirewallSDK(
        anchor_store_path=tmp_path / "anchor.db",
        quorum_store_path=tmp_path / "quorum.db",
    )
    stores = (sdk.anchor_store, sdk.quorum_store)
    sdk.close()
    sdk.close()
    assert sdk.anchor_store is None and sdk.quorum_store is None
    for store in stores:
        assert store._connection is None


def test_sdk_attempts_both_store_closes_even_if_one_fails(tmp_path, monkeypatch):
    sdk = FirewallSDK(
        anchor_store_path=tmp_path / "anchor.db",
        quorum_store_path=tmp_path / "quorum.db",
    )
    anchor = sdk.anchor_store
    close = sdk.quorum_store.close

    def failing_close():
        close()
        raise OSError("quorum close failed")

    monkeypatch.setattr(sdk.quorum_store, "close", failing_close)
    with pytest.raises(OSError, match="quorum close failed"):
        sdk.close()
    assert anchor._connection is None


@pytest.fixture
def local(tmp_path):
    keys = {n: Ed25519PrivateKey.generate() for n in Demo.names}
    issuer = Ed25519PrivateKey.generate()
    trust = Trust(
        WitnessPolicy.derive(2, Demo.names),
        "issuer",
        issuer.public_key(),
        {name: key.public_key() for name, key in keys.items()},
    )
    return (
        tmp_path / "local.db",
        keys,
        trust,
        InProcessWitness(key_id="issuer", private_key=issuer),
    )


def request(trust, issuer, seq=0, digest="a" * 64, anchor="run"):
    cp = issuer.sign(
        AnchorCheckpoint(
            kind=AnchorKind.LINEAGE_HEAD,
            anchor_id=anchor,
            sequence=seq,
            digest=digest,
            issued_at=1.0,
        )
    )
    return {
        "protocol": PROTOCOL,
        "operation": "publish",
        "trust": trust.identity(),
        "witness": "east",
        "body": cp.to_dict(),
    }


def test_ledger_requires_explicit_creation_and_refuses_reinitialization(local):
    path, keys, trust, _ = local
    with pytest.raises(sqlite3.OperationalError):
        WitnessLedger(path, "east", keys["east"], trust)
    assert not path.exists()
    WitnessLedger(path, "east", keys["east"], trust, initialize=True).close()
    with pytest.raises(FileExistsError):
        WitnessLedger(path, "east", keys["east"], trust, initialize=True)
    with pytest.raises(WitnessError, match="ledger_identity_mismatch"):
        WitnessLedger(path, "west", keys["west"], trust)
    with pytest.raises(WitnessError, match="wrong_signing_key"):
        WitnessLedger(path, "east", keys["west"], trust)
    changed = replace(trust, policy=WitnessPolicy.derive(3, Demo.names))
    with pytest.raises(WitnessError, match="ledger_identity_mismatch"):
        WitnessLedger(path, "east", keys["east"], changed)


def test_trust_configuration_rejects_shared_issuer_and_voter_keys(local):
    _, _, trust, _ = local
    with pytest.raises(WitnessError, match="shared_signing_key"):
        replace(trust, issuer_key=trust.keys["east"])
    with pytest.raises(WitnessError, match="shared_signing_key"):
        replace(trust, keys={**trust.keys, "north": trust.keys["west"]})
    with pytest.raises(WitnessError, match="invalid_witness_policy"):
        replace(trust, policy=WitnessPolicy.derive(1, Demo.names))


def test_conflicting_concurrent_requests_get_the_same_signed_response(local):
    path, keys, trust, issuer = local
    ledgers = [
        WitnessLedger(path, "east", keys["east"], trust, initialize=i == 0)
        for i in range(2)
    ]
    barrier = Barrier(2)

    def race(i):
        msg = request(trust, issuer, digest=str(i) * 64)
        barrier.wait(timeout=5)
        return ledgers[i].handle(msg)

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first, second = executor.map(race, range(2))
        assert first == second
        trust.verify("east", QuorumReceipt.from_dict(first["receipt"]))
        assert (
            ledgers[0].handle(request(trust, issuer, seq=7))["receipt"]["sequence"] == 7
        )
        assert (
            ledgers[1].handle(request(trust, issuer, seq=1))["receipt"]["sequence"] == 7
        )
        assert (
            ledgers[1].handle(request(trust, issuer, anchor="another"))["receipt"][
                "sequence"
            ]
            == 0
        )
    finally:
        for ledger in ledgers:
            ledger.close()


@pytest.mark.parametrize(
    "change",
    ["signature", "digest", "issuer", "extra", "oversize", "policy", "recipient"],
)
def test_invalid_publications_never_add_a_row(local, change):
    path, keys, trust, issuer = local
    ledger = WitnessLedger(path, "east", keys["east"], trust, initialize=True)
    msg = request(trust, issuer)
    if change == "signature":
        msg["body"]["signature"] = "invalid"
    elif change == "digest":
        msg["body"]["digest"] = "f" * 64
    elif change == "issuer":
        other = InProcessWitness(
            key_id="issuer", private_key=Ed25519PrivateKey.generate()
        )
        msg = request(trust, other)
    elif change == "extra":
        msg["body"]["extra"] = True
    elif change == "oversize":
        msg = request(trust, issuer, seq=2**63)
    elif change == "policy":
        msg["trust"]["policy_id"] = "other"
    else:
        msg["witness"] = "west"
    try:
        with pytest.raises(WitnessError):
            ledger.handle(msg)
        assert (
            ledger.handle(
                {**request(trust, issuer), "operation": "status", "body": {}}
            )["records"]
            == 0
        )
    finally:
        ledger.close()


@pytest.mark.parametrize("damage", ["vote", "position", "checkpoint"])
def test_corrupted_ledger_cannot_start(local, damage):
    path, keys, trust, issuer = local
    ledger = WitnessLedger(path, "east", keys["east"], trust, initialize=True)
    ledger.handle(request(trust, issuer))
    ledger.close()
    db = sqlite3.connect(path)
    try:
        if damage == "position":
            db.execute("UPDATE history SET seq=4")
        elif damage == "checkpoint":
            db.execute("UPDATE history SET checkpoint=?", (b"{}",))
        else:
            row = decode(db.execute("SELECT receipt FROM history").fetchone()[0])
            row["signature"] = "AAAA"
            db.execute("UPDATE history SET receipt=?", (encode(row),))
        db.commit()
    finally:
        db.close()
    with pytest.raises(WitnessError):
        WitnessLedger(path, "east", keys["east"], trust)


@pytest.mark.parametrize(
    "raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b"null", b"[]", b"\xff", b"{}{}"]
)
def test_decoder_refuses_ambiguous_wire_objects(raw):
    with pytest.raises(WitnessError):
        decode(raw)


@pytest.mark.parametrize("size", [0, MAX_FRAME + 1, 2**32 - 1])
def test_frame_limit_checked_before_reading_payload(size):
    left, right = socket.socketpair()
    with left, right:
        left.sendall(size.to_bytes(4, "big"))
        with pytest.raises(WitnessError, match="invalid_frame_size"):
            receive(right, time.monotonic() + 1)


def test_structural_invariant_detects_a_signer_in_the_collector(monkeypatch):
    original = static.source.parse_module

    def parse(path):
        if path.name == "witness_client.py":
            return ast.parse(
                path.read_text(encoding="utf8")
                + "\nfrom firewall.quorum import InProcessQuorumWitness as local\n"
            )
        return original(path)

    monkeypatch.setattr(static.source, "parse_module", parse)
    result = static.check_witness_independence_soundness()
    assert result.status.value == "violated"
    assert any("InProcessQuorumWitness" in f for f in result.findings)


@pytest.fixture(scope="module")
def network(tmp_path_factory):
    demo = Demo(tmp_path_factory.mktemp("witnesses"))
    try:
        demo.initialize()
        for name in demo.names:
            demo.start(name)
        yield demo
    finally:
        demo.close()


@pytest.fixture
def sdk(network):
    sdk = network.sdk()
    try:
        yield sdk
    finally:
        sdk.close()


def pool_with(network, endpoints, timeout=2):
    root = network.root
    return WitnessPool(
        network.pool().trust,
        endpoints,
        ca=root / "ca.pem",
        cert=root / "client.pem",
        key=root / "client.key",
        timeout=timeout,
    )


def test_sdk_execution_is_backed_by_three_processes(network, sdk):
    pool = network.pool()
    sdk.generate_key("v37")
    cap = sdk.issue(
        agent="agent-a", capability="payments.send", constraints={"amount_max": 100}
    )
    issued = sdk.authorize_execution(cap, "payments.send", {"amount": 5})
    assert issued.allowed, issued.reason
    lineage = sdk.lineage_for_lease(issued.lease.lease_id)
    cp = sdk.anchor_confirm(
        sdk.anchor_publish(AnchorKind.LINEAGE_HEAD, lineage.lineage_id)
    )
    report = pool.collect(sdk, cp)
    assert report.decision.satisfied and report.decision.votes == 3
    assert not report.errors
    allowed = sdk.reserve_execution(
        issued.lease,
        cap,
        "payments.send",
        {"amount": 5},
        execution_id="three-processes",
    )
    assert allowed.allowed, allowed.reason


def test_verification_is_read_only_and_retry_is_idempotent(network, sdk):
    pool = network.pool()
    cp = network.checkpoint("read-only")
    before = pool.health()
    assert before["reachable_threshold"] and before["errors"] == {}
    assert not pool.verify(cp).decision.satisfied
    assert pool.health() == before
    first = pool.collect(sdk, cp)
    second = pool.collect(sdk, cp)
    assert first == second and first.decision.satisfied
    assert pool.verify(cp).decision.satisfied
    assert len(sdk.quorum_receipts()) == 3
    for name in Demo.names:
        assert pool.status(name)["records"] == before["witnesses"][name]["records"] + 1


def test_late_conflict_blocks_two_agreeing_votes(network, sdk, monkeypatch):
    pool = network.pool()
    original = network.checkpoint("fork")
    fork = network.checkpoint("fork", digest="f" * 64)
    # Only north has already observed a different signed checkpoint.
    pool._request("north", "publish", fork.to_dict(), time.monotonic() + 3)
    request_fn = pool._request

    def delayed(name, *args):
        if name == "north":
            time.sleep(0.15)
        return request_fn(name, *args)

    monkeypatch.setattr(pool, "_request", delayed)
    report = pool.collect(sdk, original)
    assert report.decision.reason == "anchor_quorum_split"
    assert report.decision.votes == 2
    assert report.errors == {"north": "anchor_checkpoint_mismatch"}
    assert sdk.quorum_dissent(KIND, "fork")[0].checkpoint_id == fork.checkpoint_id
    assert sdk.quorum_confirmed(KIND, "fork") is None


def test_authenticated_higher_head_refuses_a_rewind(network, sdk):
    pool = network.pool()
    cp = network.checkpoint("rewind", sequence=5)
    pool._request("west", "publish", cp.to_dict(), time.monotonic() + 3)
    result = pool.collect(sdk, network.checkpoint("rewind", sequence=4))
    assert result.decision.reason == "anchor_rewind"
    assert result.errors["west"] == "anchor_rewind"
    assert sdk.quorum_confirmed(KIND, "rewind") is None
    assert pool.inspect("west", KIND, "rewind").sequence == 5


def test_invalid_certificate_name_and_missing_client_certificate(network):
    pool = network.pool()
    east = pool.endpoints["east"]
    bad = pool_with(
        network, {**pool.endpoints, "east": replace(east, server_name="wrong.example")}
    )
    with pytest.raises(WitnessError, match="witness_tls_failure"):
        bad.status("east")
    context = ssl.create_default_context(cafile=str(network.root / "ca.pem"))
    with socket.create_connection((east.ip, east.port), timeout=3) as raw:
        with pytest.raises((OSError, WitnessError)):
            with context.wrap_socket(raw, server_hostname=east.server_name) as channel:
                channel.sendall(b"\x00\x00\x00\x02{}")
                receive(channel, time.monotonic() + 2)
    assert pool.status("east")["records"] >= 0


def test_stalled_witnesses_share_one_deadline(network, sdk):
    pool = network.pool()
    with socket.socket() as a, socket.socket() as b:
        endpoints = dict(pool.endpoints)
        for name, sock in zip(("east", "west"), (a, b)):
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            endpoints[name] = Endpoint("127.0.0.1", sock.getsockname()[1], name)
        limited = pool_with(network, endpoints, timeout=0.5)
        start = time.monotonic()
        result = limited.collect(sdk, network.checkpoint("slow"))
        assert time.monotonic() - start < 2.5
        assert result.errors["east"] == result.errors["west"] == "witness_timeout"
        assert result.decision.reason == "anchor_quorum_insufficient"


def test_process_loss_and_restart_preserve_history(network, sdk):
    pool = network.pool()
    cp = network.checkpoint("restart")
    pool.collect(sdk, cp)
    original = pool.inspect("east", KIND, "restart")
    pool.collect(sdk, network.checkpoint("restart", sequence=2))
    network.stop("east")
    try:
        surviving = pool.collect(sdk, network.checkpoint("two"))
        assert surviving.decision.satisfied and surviving.decision.votes == 2
        assert surviving.errors == {"east": "witness_unavailable"}
        network.stop("west")
        try:
            lost = pool.collect(sdk, network.checkpoint("one"))
            assert not lost.decision.satisfied and lost.decision.votes == 1
            assert not pool.health()["reachable_threshold"]
        finally:
            network.start("west")
    finally:
        network.start("east")
    pool = network.pool()
    assert pool.inspect("east", KIND, "restart", 0) == original
    assert pool.inspect("east", KIND, "restart").sequence == 2
    assert pool.collect(sdk, network.checkpoint("one")).decision.satisfied


def test_cli_health_inspect_and_verify(network, sdk, capsys):
    cp = network.checkpoint("cli")
    pool = network.pool()
    path = network.root / "cp.json"
    path.write_bytes(encode(cp.to_dict()))
    config = ["--config", str(network.client)]
    capsys.readouterr()
    assert main(["quorum", "health", *config]) == 0
    assert json.loads(capsys.readouterr().out)["reachable_threshold"]
    verify = ["quorum", "verify", *config, "--checkpoint", str(path)]
    assert main(verify) == 1
    capsys.readouterr()
    pool.collect(sdk, cp)
    assert main(verify) == 0
    assert json.loads(capsys.readouterr().out)["decision"]["satisfied"]
    assert (
        main(
            [
                "witness",
                "inspect",
                *config,
                "--witness",
                "east",
                "--kind",
                KIND,
                "--anchor",
                "cli",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["checkpoint_id"] == cp.checkpoint_id


def test_higher_head_disables_an_old_confirmation_across_restart(network, tmp_path):
    pool = network.pool()

    def reopen():
        return FirewallSDK(
            quorum_policy=pool.trust.policy,
            quorum_witness_keys=pool.trust.keys,
            require_witness_quorum=True,
            quorum_store_path=tmp_path / "quorum.db",
        )

    cp = network.checkpoint("durable-rewind")
    newer = network.checkpoint("durable-rewind", sequence=9)
    first = reopen()
    try:
        assert pool.collect(first, cp).decision.satisfied
        pool._request("north", "publish", newer.to_dict(), time.monotonic() + 3)
        assert pool.collect(first, cp).decision.reason == "anchor_rewind"
        assert first.quorum_confirmed(KIND, cp.anchor_id) is None
    finally:
        first.close()
    second = reopen()
    try:
        assert second.quorum_status(KIND, cp.anchor_id).reason == "anchor_rewind"
        assert second.quorum_confirmed(KIND, cp.anchor_id) is None
        assert second.quorum_confirm(KIND, cp.anchor_id).reason == "anchor_rewind"
        assert second.quorum_journal.remote_heads(KIND, cp.anchor_id)[0].sequence == 9
        assert pool.collect(second, newer).decision.satisfied
    finally:
        second.close()


def test_commit_failure_does_not_publish_confirmation(network, tmp_path, monkeypatch):
    pool = network.pool()
    sdk = FirewallSDK(
        quorum_policy=pool.trust.policy,
        quorum_witness_keys=pool.trust.keys,
        require_witness_quorum=True,
        quorum_store_path=tmp_path / "cannot-commit.db",
    )

    def fail(_):
        raise OSError("write failed")

    try:
        cp = network.checkpoint("failed-write")
        monkeypatch.setattr(sdk.quorum_store, "insert_decision", fail)
        with pytest.raises(QuorumStoreError):
            pool.collect(sdk, cp)
        assert sdk.quorum_confirmed(KIND, cp.anchor_id) is None
        assert not sdk.quorum_status(KIND, cp.anchor_id).satisfied
    finally:
        sdk.close()


def test_superseded_round_cannot_decide_another_checkpoint(network, sdk):
    old = network.checkpoint("superseded")
    sdk.quorum_bind_checkpoint(old)
    sdk.quorum_bind_checkpoint(network.checkpoint("superseded", sequence=1))
    with pytest.raises(QuorumCheckpointMismatchError):
        sdk.quorum_confirm(
            KIND, old.anchor_id, expected_checkpoint_id=old.checkpoint_id
        )
    assert sdk.quorum_decisions() == ()


def test_mismatched_sdk_configuration_never_contacts_peers(network, monkeypatch):
    pool = network.pool()
    monkeypatch.setattr(pool, "_round", lambda op: pytest.fail("network accessed"))
    for enabled, reason in [
        (True, "sdk_trust_mismatch"),
        (False, "quorum_gate_disabled"),
    ]:
        sdk = FirewallSDK(require_witness_quorum=enabled)
        try:
            with pytest.raises(WitnessError, match=reason):
                pool.collect(sdk, network.checkpoint("config"))
        finally:
            sdk.close()


def test_invalid_network_signatures_cannot_reach_the_journal(network, sdk, monkeypatch):
    pool = network.pool()
    send = pool._request

    def damaged(name, *args):
        response = send(name, *args)
        if name != "east":
            response["receipt"]["signature"] = "AAAA"
        return response

    monkeypatch.setattr(pool, "_request", damaged)
    report = pool.collect(sdk, network.checkpoint("invalid-remote"))
    assert report.errors == {
        "west": "invalid_witness_receipt",
        "north": "invalid_witness_receipt",
    }
    assert report.decision.reason == "anchor_quorum_insufficient"
    assert len(sdk.quorum_receipts()) == 1
