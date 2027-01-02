"""Remote witness client and bounded fan-out into the existing SDK quorum gate."""

from __future__ import annotations

import ipaddress
import math
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Callable, Mapping, TypeVar

from firewall.anchor import AnchorCheckpoint
from firewall.quorum import (
    QuorumCheckpointMismatchError,
    QuorumDecision,
    QuorumEquivocationError,
    QuorumError,
    QuorumReceipt,
)
from firewall.witness_protocol import (
    PROTOCOL,
    Trust,
    WitnessError,
    decode,
    fields,
    fingerprint,
    receive,
    remaining,
    send,
)

if TYPE_CHECKING:
    from firewall.sdk import FirewallSDK

_Reply = TypeVar("_Reply")


@dataclass(frozen=True)
class Endpoint:
    """Dial an explicit IP within the round deadline and validate the TLS name."""

    ip: str
    port: int
    server_name: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.ip, str)
            or not isinstance(self.server_name, str)
            or not self.server_name.strip()
            or type(self.port) is not int
            or not 1 <= self.port <= 65535
        ):
            raise WitnessError("invalid_endpoint")
        ipaddress.IPv4Address(self.ip)


@dataclass(frozen=True)
class Collection:
    decision: QuorumDecision
    errors: Mapping[str, str]

    def to_dict(self) -> dict:
        return {"decision": self.decision.to_dict(), "errors": dict(self.errors)}


class WitnessPool:
    """Client credentials authenticate the transport. Only public signing keys are needed."""

    def __init__(
        self,
        trust: Trust,
        endpoints: Mapping[str, Endpoint],
        *,
        ca: Path,
        cert: Path,
        key: Path,
        timeout: float = 5,
    ):
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or not 0 < timeout <= 60
        ):
            raise WitnessError("invalid_timeout")
        self.trust = trust
        self.timeout = timeout
        self.endpoints = MappingProxyType(dict(endpoints))
        if set(self.endpoints) != set(trust.keys) or len(
            {(e.ip, e.port) for e in self.endpoints.values()}
        ) != len(trust.keys):
            raise WitnessError("invalid_endpoints")
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self._tls.verify_mode = ssl.CERT_REQUIRED
        self._tls.check_hostname = True
        self._tls.load_verify_locations(cafile=str(ca))
        self._tls.load_cert_chain(cert, key, password=b"")

    @classmethod
    def load(cls, path: Path) -> WitnessPool:
        config = decode(path.read_bytes())
        fields(config, "trust", "endpoints", "ca", "cert", "key", "timeout")
        base = path.parent
        if not isinstance(config["endpoints"], dict):
            raise WitnessError("invalid_endpoints")
        endpoints = {
            name: Endpoint(**item) for name, item in config["endpoints"].items()
        }
        return cls(
            Trust.load(base / config["trust"]),
            endpoints,
            ca=base / config["ca"],
            cert=base / config["cert"],
            key=base / config["key"],
            timeout=config["timeout"],
        )

    def _request(self, name: str, op: str, body: dict, deadline: float) -> dict:
        if name not in self.endpoints:
            raise WitnessError("unknown_witness")
        ep = self.endpoints[name]
        message = {
            "protocol": PROTOCOL,
            "witness": name,
            "trust": self.trust.identity(),
            "operation": op,
            "body": body,
        }
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(remaining(deadline))
                sock.connect((ep.ip, ep.port))
                sock.settimeout(remaining(deadline))
                with self._tls.wrap_socket(
                    sock, server_hostname=ep.server_name
                ) as channel:
                    send(channel, message, deadline)
                    reply = receive(channel, deadline)
        except TimeoutError as exc:
            raise WitnessError("witness_timeout") from exc
        except ssl.SSLError as exc:
            raise WitnessError("witness_tls_failure") from exc
        except OSError as exc:
            raise WitnessError("witness_unavailable") from exc
        if "error" in reply:
            # Never copy arbitrary server text into an operator log.
            if reply["error"] in (
                "configuration_mismatch",
                "position_unknown",
                "invalid_checkpoint",
                "ledger_unavailable",
                "trust_epoch_changed",
                "trust_pin_unavailable",
                "trust_lockdown",
                "anchor_rewind",
                "anchor_quorum_split",
            ):
                raise WitnessError(reply["error"])
            raise WitnessError("witness_refused")
        fields(reply, "result")
        if not isinstance(reply["result"], dict):
            raise WitnessError("invalid_reply")
        return reply["result"]

    def _receipt(
        self, name: str, data: dict, *, historical: bool = False
    ) -> QuorumReceipt:
        fields(data, "receipt")
        try:
            vote = QuorumReceipt.from_dict(data["receipt"])
            if historical and self.trust.control:
                if vote.witness_id != name:
                    raise WitnessError("invalid_witness_receipt")
                self.trust.control.history.historical(vote)
            else:
                self.trust.verify(name, vote)
        except (QuorumError, TypeError, ValueError, OverflowError) as exc:
            raise WitnessError("invalid_witness_receipt") from exc
        return vote

    def _status(self, name: str, deadline: float) -> dict:
        result = self._request(name, "status", {}, deadline)
        fields(result, "records", "key")
        if (
            result["key"] != fingerprint(self.trust.keys[name])
            or type(result["records"]) is not int
            or result["records"] < 0
        ):
            raise WitnessError("invalid_status")
        return result

    def status(self, name: str) -> dict:
        return self._status(name, time.monotonic() + self.timeout)

    def inspect(
        self, name: str, kind: str, anchor: str, sequence: int | None = None
    ) -> QuorumReceipt:
        body = {"kind": kind, "anchor": anchor, "sequence": sequence}
        vote = self._receipt(
            name,
            self._request(name, "inspect", body, time.monotonic() + self.timeout),
            historical=True,
        )
        if (
            (vote.anchor_kind, vote.anchor_id) != (kind, anchor)
            or sequence is not None
            and vote.sequence != sequence
        ):
            raise WitnessError("wrong_position")
        return vote

    def _round(
        self, operation: Callable[[str, float], _Reply]
    ) -> tuple[dict[str, _Reply], dict[str, str]]:
        replies: dict[str, _Reply] = {}
        errors: dict[str, str] = {}
        deadline = time.monotonic() + self.timeout
        with ThreadPoolExecutor(max_workers=len(self.endpoints)) as workers:
            futures = {
                w: workers.submit(operation, w, deadline) for w in self.endpoints
            }
            for name, future in futures.items():
                try:
                    replies[name] = future.result()
                except WitnessError as exc:
                    errors[name] = str(exc)
        return replies, errors

    def health(self) -> dict:
        replies, errors = self._round(self._status)
        return {
            "witnesses": replies,
            "errors": errors,
            "threshold": self.trust.policy.threshold,
            "reachable_threshold": len(replies) >= self.trust.policy.threshold,
        }

    def collect(self, sdk: FirewallSDK, checkpoint: AnchorCheckpoint) -> Collection:
        """Submit all authenticated responses, including dissent, before deciding."""
        return self._collect(sdk, checkpoint, publish=True)

    def verify(self, checkpoint: AnchorCheckpoint) -> Collection:
        """Query existing heads into an isolated journal without publishing anything."""
        from firewall.sdk import FirewallSDK

        sdk = FirewallSDK(quorum_trust=self.trust)
        try:
            return self._collect(sdk, checkpoint, publish=False)
        finally:
            sdk.close()

    def _collect(
        self, sdk: FirewallSDK, checkpoint: AnchorCheckpoint, *, publish: bool
    ) -> Collection:
        self.trust.check_active()
        if not sdk.require_witness_quorum:
            raise WitnessError("quorum_gate_disabled")
        policy = sdk.quorum_active_policy()
        if (
            policy is None
            or policy.policy_id != self.trust.policy.policy_id
            or sdk.quorum_journal.witness_key_fingerprints()
            != self.trust.identity()["keys"]
        ):
            raise WitnessError("sdk_trust_mismatch")
        cp = self.trust.checkpoint(checkpoint.to_dict())
        binding = sdk.quorum_bind_checkpoint(cp)
        if (
            binding.policy_id != policy.policy_id
            or sdk.quorum_journal.target(cp.kind, cp.anchor_id) != binding
        ):
            raise WitnessError("wrong_position")

        def query(name: str, deadline: float) -> QuorumReceipt:
            op = "publish" if publish else "inspect"
            body = (
                cp.to_dict()
                if publish
                else {"kind": cp.kind.value, "anchor": cp.anchor_id, "sequence": None}
            )
            vote = self._receipt(name, self._request(name, op, body, deadline))
            if (vote.anchor_kind, vote.anchor_id) != (cp.kind.value, cp.anchor_id):
                raise WitnessError("wrong_position")
            if vote.sequence < cp.sequence:
                raise WitnessError("witness_behind")
            return vote

        votes, errors = self._round(query)
        self.trust.check_active()
        for reason in (
            "trust_lockdown",
            "trust_epoch_changed",
            "trust_pin_unavailable",
            "anchor_rewind",
            "anchor_quorum_split",
        ):
            if reason in errors.values():
                raise WitnessError(reason)
        if sdk.quorum_journal.target(cp.kind, cp.anchor_id) != binding:
            raise WitnessError("round_superseded")
        for name, vote in votes.items():
            if vote.sequence > cp.sequence:
                sdk.quorum_observe_remote_head(vote)
                errors[name] = "anchor_rewind"
                continue
            try:
                sdk.quorum_submit_receipt(vote)
            except (QuorumCheckpointMismatchError, QuorumEquivocationError) as exc:
                errors[name] = exc.reason
        decision = sdk.quorum_confirm(
            cp.kind, cp.anchor_id, expected_checkpoint_id=cp.checkpoint_id
        )
        if not binding.matches(decision):
            raise WitnessError("round_superseded")
        return Collection(decision, MappingProxyType(errors))
