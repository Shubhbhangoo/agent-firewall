"""v4.0 security engineering: property-based, fault-injection, crash recovery,
multi-process concurrency, and latency regression gate tests."""

from __future__ import annotations

import io
import multiprocessing
import tarfile
import threading
import time
import urllib.error
import urllib.request

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from firewall.cli_ops import run_benchmark
from firewall.effect import EffectJournal
from firewall.effect_store import SQLiteEffectJournal
from firewall.execution_lease import ExecutionLeaseStore, ExecutionState
from firewall.execution_store import SQLiteExecutionLeaseStore
from firewall.gateway import (
    EnforcementGateway,
    GatewayConfig,
    GatewayRequest,
    IsolationProfile,
    SecurityEventStream,
    TenantConfig,
    build_gateway_server,
)
from firewall.ops import (
    BackupError,
    MigrationRunner,
    StorageError,
    create_backup,
    restore_backup,
    verify_backup,
)
from firewall.replay_store import SQLiteReplayStore
from firewall.sdk import FirewallSDK


# ======================================================================
# Module-level workers for Windows-compatible multiprocessing (`spawn`)
# ======================================================================


def _mp_replay_worker(db_path: str, nonce: str, result_queue: multiprocessing.Queue) -> None:
    store = SQLiteReplayStore(db_path)
    try:
        result_queue.put(bool(store.consume(f"agent-mp:fp-mp:{nonce}", time.time() + 60.0)))
    finally:
        store.close()


def _mp_effect_attempt_worker(
    db_path: str,
    key_db_path: str,
    master_key: bytes,
    lease_id: str,
    cap_token: str,
    result_queue: multiprocessing.Queue,
) -> None:
    lease_backend = SQLiteExecutionLeaseStore(db_path)
    effect_backend = SQLiteEffectJournal(db_path)
    sdk = FirewallSDK(
        key_store_path=key_db_path,
        master_key=master_key,
        execution_lease_store=ExecutionLeaseStore(backend=lease_backend),
        effect_journal=EffectJournal(backend=effect_backend),
    )
    try:
        cap = sdk.decode(cap_token)
        record = sdk.execution_leases.get(lease_id)
        if record is None:
            result_queue.put((False, "missing_lease"))
            return
        outcome = sdk.attempt_effect(
            record,
            cap,
            "payments.send",
            {"amount": 5},
            effect={"to": "acct-1", "amount": 5},
            effect_type="transfer",
            idempotency_key="mp-idem",
        )
        result_queue.put((bool(outcome.allowed), outcome.reason))
    finally:
        sdk.close()
        lease_backend.close()
        effect_backend.close()


# ======================================================================
# 1. Property-based tests (deterministic Hypothesis settings)
# ======================================================================


_HYP = settings(max_examples=25, deadline=None, derandomize=True, database=None)


@given(
    base_bytes=st.integers(min_value=128, max_value=65536),
    override_bytes=st.integers(min_value=128, max_value=65536),
    base_sec=st.floats(min_value=1.0, max_value=60.0, allow_nan=False, allow_infinity=False),
    override_sec=st.floats(min_value=1.0, max_value=60.0, allow_nan=False, allow_infinity=False),
    base_nonce=st.booleans(),
    override_nonce=st.booleans(),
)
@_HYP
def test_property_isolation_profile_strictness_monotonic(
    base_bytes, override_bytes, base_sec, override_sec, base_nonce, override_nonce
):
    base = IsolationProfile(
        name="base",
        max_argument_bytes=base_bytes,
        max_execution_seconds=base_sec,
        require_nonce=base_nonce,
    )
    override = IsolationProfile(
        name="override",
        max_argument_bytes=override_bytes,
        max_execution_seconds=override_sec,
        require_nonce=override_nonce,
    )
    expected = (
        override_bytes <= base_bytes
        and override_sec <= base_sec
        and (not base_nonce or override_nonce)
    )
    assert override.is_at_least_as_strict_as(base) is expected


@given(secret_val=st.text(min_size=1, max_size=40))
@_HYP
def test_property_event_stream_always_redacts_secret_keys(secret_val):
    stream = SecurityEventStream(buffer_size=10)
    ev = stream.emit(
        "test.ev",
        tenant_id="t",
        agent_id="a",
        transport="sdk",
        action="act",
        allowed=False,
        reason="denied",
        details={
            "capability_token": secret_val,
            "nested": {"authorization": secret_val, "private_key": secret_val},
        },
    )
    assert ev.details["capability_token"] == "[redacted]"
    assert ev.details["nested"]["authorization"] == "[redacted]"
    assert ev.details["nested"]["private_key"] == "[redacted]"


@given(payload=st.binary(min_size=1, max_size=256))
@_HYP
def test_property_backup_detects_any_payload_mutation(tmp_path_factory, payload):
    tmp = tmp_path_factory.mktemp("bakprop")
    src = tmp / "data.bin"
    src.write_bytes(payload)
    archive = tmp / "bak.tar.gz"
    manifest = create_backup([src], archive)
    assert verify_backup(archive).manifest_digest == manifest.manifest_digest

    # Rewrite archive with a single flipped byte in data.bin payload.
    mutated = bytearray(payload)
    mutated[0] ^= 0xFF
    corrupt = tmp / "corrupt.tar.gz"
    with tarfile.open(archive, "r:gz") as rtf, tarfile.open(corrupt, "w:gz") as wtf:
        for member in rtf.getmembers():
            data = bytes(mutated) if member.name == "data.bin" else rtf.extractfile(member).read()
            info = tarfile.TarInfo(member.name)
            info.size = len(data)
            wtf.addfile(info, io.BytesIO(data))
    with pytest.raises(BackupError, match="hash mismatch"):
        verify_backup(corrupt)


# ======================================================================
# 2. Fault injection (fail-closed behavior under injected failures)
# ======================================================================


def test_fault_injection_paths_fail_closed(tmp_path):
    # Unwritable audit path (directory passed as file) must not break denial or crash.
    stream = SecurityEventStream(buffer_size=10, audit_log_path=tmp_path)
    ev = stream.emit(
        "gateway.denied",
        tenant_id="t",
        agent_id="a",
        transport="sdk",
        action="x",
        allowed=False,
        reason="denied",
    )
    assert ev.allowed is False
    assert stream.audit_errors == 1

    # Raising quorum verifier fails closed before handler executes.
    with EnforcementGateway() as gw:
        sdk = gw.tenants.get("default").sdk
        cap = sdk.issue(agent="a", capability="act")
        tok = sdk.encode(cap)
        called = False

        def _boom_quorum(_b, _r):
            raise RuntimeError("quorum network down")

        def _handler(_args):
            nonlocal called
            called = True
            return {"ok": True}

        gw.set_quorum_verifier(_boom_quorum)
        out = gw.execute(
            GatewayRequest("sdk", "default", "a", "act", {}, tok, nonce="q-err", require_quorum=True),
            handler=_handler,
        )
        assert out.allowed is False
        assert "witness_quorum_error" in out.reason
        assert called is False

        # Oversized body to gateway HTTP server returns 413.
        server = build_gateway_server(gw, host="127.0.0.1", port=0, quiet=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/authorize"
            req = urllib.request.Request(
                url,
                data=b"x" * (300 * 1024),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(req, timeout=5)
            assert exc.value.code == 413
        finally:
            server.shutdown()
            server.server_close()

    # Corrupted migration checksum fails closed.
    runner = MigrationRunner.for_sqlite(tmp_path / "m.db")
    try:
        runner.apply()
        runner.connection.execute("UPDATE afw_schema_migrations SET checksum = 'tampered' WHERE version = 2")
        runner.connection.commit()
        with pytest.raises(StorageError, match="migration_checksum_mismatch"):
            runner.apply()
    finally:
        runner.close()


# ======================================================================
# 3. Crash recovery testing
# ======================================================================


def test_crash_recovery_sqlite_and_backup_restore(tmp_path):
    db_path = tmp_path / "crash.db"
    lease_backend = SQLiteExecutionLeaseStore(str(db_path))
    effect_backend = SQLiteEffectJournal(str(db_path))
    first = FirewallSDK(
        execution_lease_store=ExecutionLeaseStore(backend=lease_backend),
        effect_journal=EffectJournal(backend=effect_backend),
    )
    first.generate_key("k-crash")
    cap = first.issue(agent="rec-agent", capability="payments.send", constraints={"amount_max": 50})
    issued = first.authorize_execution(cap, "payments.send", {"amount": 5})
    reserved = first.reserve_execution(issued.lease, cap, "payments.send", {"amount": 5}, execution_id="exec-crash")
    started = first.start_execution(reserved.lease, cap, "payments.send", {"amount": 5})
    assert started.allowed
    lease_id = started.lease.lease_id
    first.close()
    lease_backend.close()
    effect_backend.close()

    # Back up, delete live DB, restore, and reopen.
    archive = tmp_path / "crash-backup.tar.gz"
    create_backup([db_path], archive)
    db_path.unlink()
    restore_dir = tmp_path / "recovered"
    restore_backup(archive, restore_dir)
    recovered_db = restore_dir / "crash.db"
    assert recovered_db.is_file()

    rec_lease_backend = SQLiteExecutionLeaseStore(str(recovered_db))
    rec_effect_backend = SQLiteEffectJournal(str(recovered_db))
    second = FirewallSDK(
        execution_lease_store=ExecutionLeaseStore(backend=rec_lease_backend),
        effect_journal=EffectJournal(backend=rec_effect_backend),
    )
    try:
        rec = second.execution_leases.get(lease_id)
        assert rec is not None
        assert rec.state is ExecutionState.STARTED
        assert rec.execution_id == "exec-crash"
    finally:
        second.close()
        rec_lease_backend.close()
        rec_effect_backend.close()


# ======================================================================
# 4. Multi-process concurrency testing (real OS processes)
# ======================================================================


def test_multiprocess_replay_nonce_consumed_exactly_once(tmp_path):
    db_path = str(tmp_path / "mp_replay.db")
    q: multiprocessing.Queue = multiprocessing.Queue()
    procs = [
        multiprocessing.Process(target=_mp_replay_worker, args=(db_path, "shared-nonce", q))
        for _ in range(4)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=15)
        assert p.exitcode == 0
    results = [q.get(timeout=5) for _ in range(4)]
    assert results.count(True) == 1
    assert results.count(False) == 3


def test_multiprocess_effect_attempt_exactly_once(tmp_path):
    import os

    db_path = str(tmp_path / "mp_effect.db")
    key_db_path = str(tmp_path / "mp_keys.db")
    master_key = os.urandom(32)
    lease_backend = SQLiteExecutionLeaseStore(db_path)
    effect_backend = SQLiteEffectJournal(db_path)
    sdk = FirewallSDK(
        key_store_path=key_db_path,
        master_key=master_key,
        execution_lease_store=ExecutionLeaseStore(backend=lease_backend),
        effect_journal=EffectJournal(backend=effect_backend),
    )
    sdk.generate_key("k-mp")
    cap = sdk.issue(agent="agent-mp", capability="payments.send", constraints={"amount_max": 50})
    issued = sdk.authorize_execution(cap, "payments.send", {"amount": 5})
    reserved = sdk.reserve_execution(issued.lease, cap, "payments.send", {"amount": 5}, execution_id="mp-exec")
    started = sdk.start_execution(reserved.lease, cap, "payments.send", {"amount": 5})
    prepared = sdk.prepare_effect(
        started.lease,
        cap,
        "payments.send",
        {"amount": 5},
        effect={"to": "acct-1", "amount": 5},
        effect_type="transfer",
        idempotency_key="mp-idem",
    )
    assert prepared.allowed
    lease_id = started.lease.lease_id
    cap_token = sdk.encode(cap)
    sdk.close()
    lease_backend.close()
    effect_backend.close()

    q: multiprocessing.Queue = multiprocessing.Queue()
    procs = [
        multiprocessing.Process(
            target=_mp_effect_attempt_worker,
            args=(db_path, key_db_path, master_key, lease_id, cap_token, q),
        )
        for _ in range(3)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=20)
        assert p.exitcode == 0
    outcomes = [q.get(timeout=5) for _ in range(3)]
    winners = [o for o in outcomes if o[0] is True]
    losers = [o for o in outcomes if o[0] is False]
    assert len(winners) == 1
    assert len(losers) == 2


# ======================================================================
# 5. Performance regression gate
# ======================================================================


def test_local_authorization_latency_under_10ms_p95():
    report = run_benchmark(iterations=150, max_p95_ms=10.0)
    assert report["ok"] is True, report
    assert report["sdk_authorize_ms"]["p95"] <= 10.0
    assert report["gateway_evaluate_ms"]["p95"] <= 10.0
