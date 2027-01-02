"""The thirty-three named security invariants, and the suite that runs them.

Each invariant is a claim about every execution of the platform, stated
here in one sentence and checked by exactly one function. The registry
exists so the claims live in one place instead of being implied by the
set of functions that happen to exist: an invariant with no check is a
missing entry rather than a silently absent property, and a check with no
invariant has nowhere to be called from.

Nothing in this module can grant authority. :func:`check_all` reads
source text and live state and returns an
:class:`~firewall.invariants.model.InvariantReport`; it constructs no
``AuthorizationResult`` and mutates no control-plane container. The
AUTHORIZATION_UNIQUENESS and CONTROL_PLANE_INTEGRITY invariants it ships
would flag it if it did.

Two properties of the suite matter as much as the individual checks.

**Unverifiable is not passing.** :attr:`InvariantReport.holds` is false
whenever any invariant is ``UNVERIFIABLE``, and :func:`assert_all`
raises on it. Seventeen of the thirty need state to examine --
delegation edges, an attenuation, a revocation, a policy transformation,
a simulation, an authority envelope either side of a lineage edge, a
recorded Aegis history, recorded executions, a recorded execution lineage,
a recorded side-effect verification, a recorded external attestation, a
sampled clock, a confirmed external anchor, a confirmed witness quorum,
and the two state covenants -- and a fresh SDK has none, so
a green report requires an SDK that has actually been used. An SDK that has
issued a lease but completed nothing satisfies the lineage invariant only
partly, which is the point: it reports ``HOLDS`` for the chains it can see
and says nothing about a completion that never happened.

**Every check is called the same way.** Each runner takes the SDK and
the policy history whether or not it needs them, so no invariant can be
skipped because the caller did not know to pass it something.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Optional, Sequence

from firewall.invariants import gateway as gateway_invariants, runtime, static, trust_epochs
from firewall.invariants.model import (
    InvariantReport,
    InvariantResult,
    InvariantStatus,
    InvariantViolation,
)
from firewall.sdk import FirewallSDK

#: Signature every invariant runner conforms to.
Runner = Callable[
    [Optional[FirewallSDK], Optional[Sequence[Any]]],
    InvariantResult,
]


@dataclass(frozen=True)
class Invariant:
    """One named invariant: the claim, why it matters, and its check.

    ``statement`` is written as a property that must hold, not as a
    description of the check. The distinction matters when a check is
    later strengthened: the statement is the thing being promised, and a
    check that no longer establishes it is a gap to be reported rather
    than a redefinition of the promise.

    ``needs_state`` records whether the invariant is about live state
    rather than about source text or a pure algebra. It is documentation
    for the caller who gets an ``UNVERIFIABLE`` and needs to know
    whether the fix is to wire something up or to exercise the system.
    """

    name: str
    statement: str
    runner: Runner
    needs_state: bool = False

    def check(
        self,
        sdk: Optional[FirewallSDK] = None,
        policy_history: Optional[Sequence[Any]] = None,
    ) -> InvariantResult:
        """Run the check, converting a crash into ``UNVERIFIABLE``.

        A checker that raises has established nothing, and the honest
        report of "established nothing" is ``UNVERIFIABLE``. Letting the
        exception escape would abort the remaining invariants, which is
        the one outcome worse than an incomplete report: a caller would
        see no findings at all and could not tell that from a clean run.
        """

        try:
            return self.runner(sdk, policy_history)
        except Exception as error:  # noqa: BLE001
            from firewall.invariants.model import unverifiable

            return unverifiable(
                self.name,
                f"the check itself raised {type(error).__name__}: "
                f"{error}",
            )


def _static(
    check: Callable[[], InvariantResult],
) -> Runner:
    """Adapt a no-argument static check to the uniform runner signature."""

    def runner(
        sdk: Optional[FirewallSDK],
        policy_history: Optional[Sequence[Any]],
    ) -> InvariantResult:
        return check()

    return runner


def _live(
    name: str,
    check: Callable[[FirewallSDK], InvariantResult],
) -> Runner:
    """Adapt a check that requires a live SDK.

    Without an SDK the property is unverifiable rather than satisfied:
    the individual checks already refuse a duck-typed stand-in, and
    refusing ``None`` here is the same rule one level up. ``name`` is
    passed explicitly so the result carries the invariant's name rather
    than the check function's.
    """

    def runner(
        sdk: Optional[FirewallSDK],
        policy_history: Optional[Sequence[Any]],
    ) -> InvariantResult:
        if sdk is None:
            from firewall.invariants.model import unverifiable

            return unverifiable(
                name,
                "no FirewallSDK was supplied, so live state could not "
                "be inspected",
            )

        return check(sdk)

    return runner


def _policy(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    return runtime.check_policy_non_widening(
        sdk,
        policy_history=policy_history,
    )


def _aegis_transitions(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """AEGIS_STATE_TRANSITIONS, which is half algebra and half live state.

    Not adapted with :func:`_live`, which would short-circuit to
    ``UNVERIFIABLE`` before the algebra ran. The state machine's own rules
    -- terminal states are final, only an evidenced edge may widen, the
    evidence predicate accepts nothing but a canonical allow -- are
    properties of the code and are worth reporting on with or without a
    deployment to audit. The check itself decides what it could not
    establish and says which half is missing.
    """

    return runtime.check_aegis_state_transitions(sdk)


def _execution_continuity(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """EXECUTION_AUTHORITY_CONTINUITY, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_epoch_coverage`: the source census and the state-machine
    algebra are worth reporting with or without a running system, and the
    live half needs an SDK that has actually executed something.
    """

    return runtime.check_execution_authority_continuity(sdk)


def _effect_commit_integrity(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """SIDE_EFFECT_COMMIT_INTEGRITY, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_execution_continuity`: the source census and the state-machine
    algebra are worth reporting with or without a running system, and the
    record half needs an SDK that has actually recorded a side effect.
    """

    return runtime.check_side_effect_commit_integrity(sdk)


def _effect_verification_soundness(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """EFFECT_VERIFICATION_SOUNDNESS, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_effect_commit_integrity`: the source censuses are worth
    reporting with or without a running system, and the record half needs
    an SDK that has actually verified a side-effect claim.
    """

    return runtime.check_effect_verification_soundness(sdk)


def _external_state_attestation(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """EXTERNAL_STATE_ATTESTATION_SOUNDNESS, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_effect_verification_soundness`: the source censuses -- over who
    may drive the attestation journal, who may register an external issuer
    key, who may start an attestation claim, and the load-bearing negative
    that no ALLOW-path function references attestation state at all -- are
    worth reporting with or without a running system, and the record half
    needs an SDK that has actually recorded an attestation.
    """

    return runtime.check_external_state_attestation_soundness(sdk)


def _temporal_integrity(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """TEMPORAL_SECURITY_INTEGRITY, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_effect_verification_soundness`: the source census over which
    code may compare a security deadline, and the behavioural probes on a
    scratch SDK, are worth reporting with or without a running system, and
    the record half needs an SDK that has actually sampled a clock.
    """

    return runtime.check_temporal_security_integrity(sdk)


def _execution_lineage(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """EXECUTION_LINEAGE_SOUNDNESS, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_effect_verification_soundness`: the source census -- over who may
    drive the lineage journal and over the rule that no ALLOW-path function
    references it -- is worth reporting with or without a running system, and
    the record half needs an SDK that has actually opened a lineage.
    """

    return runtime.check_execution_lineage_soundness(sdk)


def _witness_quorum(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """WITNESS_QUORUM_SOUNDNESS, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_external_anchor`: the source census -- over who may drive the
    quorum journal and over the rule that no ALLOW-path function references
    it -- is worth reporting with or without a running system, and the
    record half needs an SDK that has actually run and confirmed a quorum
    round.
    """

    return runtime.check_witness_quorum_soundness(sdk)


def _external_anchor(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """EXTERNAL_ANCHOR_SOUNDNESS, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_execution_lineage`: the source census -- over who may drive the
    anchor journal and over the rule that no ALLOW-path function references
    it -- is worth reporting with or without a running system, and the record
    half needs an SDK that has actually published and confirmed a checkpoint.
    """

    return runtime.check_external_anchor_soundness(sdk)


def _state_coherence(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """SECURITY_STATE_COHERENCE, half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_epoch_coverage`: the census half is a property of the
    source and is worth reporting with or without a running system,
    and it is the half that fails when someone adds an in-domain
    write without committing it. Short-circuiting on a missing SDK
    would hide exactly the regression the invariant exists to
    catch.
    """

    return runtime.check_security_state_coherence(sdk)


def _epoch_coverage(
    sdk: Optional[FirewallSDK],
    policy_history: Optional[Sequence[Any]],
) -> InvariantResult:
    """AUTHORITY_EPOCH_COVERAGE, also half source and half live state.

    Not adapted with :func:`_live` for the same reason as
    :func:`_aegis_transitions`: the census half is a property of the
    source and is worth reporting with or without a running system, and
    it is the half that fails when someone adds a widening write without
    bracketing it. Short-circuiting on a missing SDK would hide exactly
    the regression the invariant exists to catch.
    """

    return runtime.check_authority_epoch_coverage(sdk)


#: The thirty invariants, in the order they are reported.
#:
#: Ordered structural-first: the three source-level invariants describe
#: the shape of the code and hold or fail regardless of what the SDK has
#: been asked to do, so a caller reading a failing report sees the
#: architectural findings before the state-dependent ones.
INVARIANTS: tuple[Invariant, ...] = (
    Invariant(
        name="AUTHORIZATION_UNIQUENESS",
        statement=(
            "An authorization verdict is constructed only inside the "
            "authorization boundary, and only in a declared function "
            "there. No subsystem -- risk, intel, twin, telemetry, UI, "
            "adapter -- can produce one, and an allow originates in "
            "exactly one place."
        ),
        runner=_static(static.check_authorization_uniqueness),
    ),
    Invariant(
        name="MODEL_NON_AUTHORITY",
        statement=(
            "Only the terminal gate may allow. Every other gate can "
            "deny or abstain, so adding a gate -- a model verdict, a "
            "risk score, a behavioural signal -- can only narrow "
            "authority, never widen it."
        ),
        runner=_static(static.check_model_non_authority),
    ),
    Invariant(
        name="CONTROL_PLANE_INTEGRITY",
        statement=(
            "Mutable control-plane state is reachable only through the "
            "SDK's own API. No subsystem holds the live capability, "
            "identity, task or posture container."
        ),
        runner=_static(static.check_control_plane_integrity),
    ),
    Invariant(
        name="PROVENANCE_INTEGRITY",
        statement=(
            "There is one provenance vocabulary, and combining claims "
            "never strengthens one: inferred is not observed, simulated "
            "is not observed, and an unrecognized label degrades to "
            "unknown."
        ),
        runner=_static(runtime.check_provenance_integrity),
    ),
    Invariant(
        name="UNKNOWN_NON_AUTHORIZATION",
        statement=(
            "Nothing the adaptive layer failed to establish is treated "
            "as benign: an unrecognized trigger, an unsized blast "
            "radius, a missing snapshot and a bottom envelope all "
            "resolve away from the permissive end, and no analysis "
            "object answers a truth test."
        ),
        runner=_static(runtime.check_unknown_non_authorization),
    ),
    Invariant(
        name="EVIDENCE_INTEGRITY",
        statement=(
            "Recorded evidence cannot be altered without verification "
            "failing and the alteration being named."
        ),
        runner=_static(runtime.check_evidence_integrity),
    ),
    Invariant(
        name="FAIL_CLOSED",
        statement=(
            "Hostile, malformed and unauthorized requests are denied "
            "with a verdict, and so is a legitimate request the boundary "
            "cannot evaluate because one of its own dependencies is "
            "unreadable. The authorization path never raises in place of "
            "deciding, on either verdict."
        ),
        runner=_static(runtime.check_fail_closed),
    ),
    Invariant(
        name="ENVELOPE_SOUNDNESS",
        statement=(
            "Whatever the authority envelope states is outside a grant, "
            "the canonical boundary denies. Sampled over a probe grid, "
            "and one-directional: an envelope that excludes nothing "
            "predicts nothing."
        ),
        runner=_static(runtime.check_envelope_soundness),
    ),
    Invariant(
        name="SIMULATION_ISOLATION",
        statement=(
            "A simulation leaves production control-plane state "
            "byte-identical and declares its decisions simulated."
        ),
        runner=_live(
            "SIMULATION_ISOLATION",
            runtime.check_simulation_isolation,
        ),
        needs_state=True,
    ),
    Invariant(
        name="DELEGATION_MONOTONICITY",
        statement=(
            "Every signed delegation edge agrees with the registered "
            "one and narrows: a delegated capability is never broader "
            "than the parent whose fingerprint it carries."
        ),
        runner=_live(
            "DELEGATION_MONOTONICITY",
            runtime.check_delegation_monotonicity,
        ),
        needs_state=True,
    ),
    Invariant(
        name="CAPABILITY_MONOTONICITY",
        statement=(
            "Every registered lineage edge narrows, including "
            "attenuation, which carries no signed parent and so is "
            "invisible to DELEGATION_MONOTONICITY."
        ),
        runner=_live(
            "CAPABILITY_MONOTONICITY",
            runtime.check_capability_monotonicity,
        ),
        needs_state=True,
    ),
    Invariant(
        name="ENVELOPE_MONOTONICITY",
        statement=(
            "Every lineage edge's child projects an authority envelope "
            "contained in its parent's, so no derivation widens the "
            "bound a caller reads to decide what a grant may still do."
        ),
        runner=_live(
            "ENVELOPE_MONOTONICITY",
            runtime.check_envelope_monotonicity,
        ),
        needs_state=True,
    ),
    Invariant(
        name="REVOCATION_MONOTONICITY",
        statement=(
            "Revocation propagates to every descendant and is never "
            "undone: a revoked capability's children are effectively "
            "revoked too."
        ),
        runner=_live(
            "REVOCATION_MONOTONICITY",
            runtime.check_revocation_monotonicity,
        ),
        needs_state=True,
    ),
    Invariant(
        name="POLICY_NON_WIDENING",
        statement=(
            "Every applied policy transformation narrowed authority or "
            "left it unchanged."
        ),
        runner=_policy,
        needs_state=True,
    ),
    Invariant(
        name="AEGIS_STATE_TRANSITIONS",
        statement=(
            "No Aegis state transition returns authority a previous one "
            "removed, except across an evidenced edge carrying a "
            "canonical FirewallSDK.authorize() allow for that same "
            "capability. Revocation and expiry are final, and every "
            "recorded history is legal."
        ),
        runner=_aegis_transitions,
        needs_state=True,
    ),
    Invariant(
        name="REVALIDATION_CONSISTENCY",
        statement=(
            "Continuous revalidation never reports an authority the "
            "canonical boundary denies. Sampled over security-state "
            "changes, and one-directional: the engine may report a "
            "denial where the boundary allows, because it subtracts on "
            "unreadable state, but never the reverse."
        ),
        runner=_static(runtime.check_revalidation_consistency),
    ),
    Invariant(
        name="EXECUTION_AUTHORITY_CONTINUITY",
        statement=(
            "An execution cannot progress AUTHORIZED -> LEASE_ISSUED -> "
            "RESERVED -> STARTED -> COMPLETED unless the authority basis "
            "remains valid, no execution path drives the lease store "
            "outside the declared enforcement methods, and no recorded "
            "execution claims a clean completion its authority flags do "
            "not support."
        ),
        runner=_execution_continuity,
        needs_state=True,
    ),
    Invariant(
        name="SIDE_EFFECT_COMMIT_INTEGRITY",
        statement=(
            "A side effect is never represented as successfully "
            "completed unless the firewall can establish what execution "
            "authority existed, what side-effect attempt occurred, and "
            "what completion evidence was observed: no journal path "
            "drives an external effect outside the declared protocol, a "
            "confirmed outcome is irreversible, UNKNOWN is never "
            "recorded as SUCCESS, and no receipt claims another "
            "execution's evidence or restores an authority that was "
            "withdrawn."
        ),
        runner=_effect_commit_integrity,
        needs_state=True,
    ),
    Invariant(
        name="EFFECT_VERIFICATION_SOUNDNESS",
        statement=(
            "Verification is a distinct, independently journaled stage "
            "between OBSERVED and COMPLETED: every recorded claim is "
            "bound to the exact effect, attempt and evidence snapshot it "
            "speaks about, re-derives to its own id, and never confirms "
            "provider-labelled evidence through the structural method; "
            "no execution path drives the verification journal outside "
            "the declared protocol methods; verification can neither "
            "grant authority nor resurrect a revoked or expired "
            "execution; and no COMPLETED execution over an adopted side "
            "effect lacks a current VERIFIED claim with no recorded "
            "contradiction against the same evidence."
        ),
        runner=_effect_verification_soundness,
        needs_state=True,
    ),
    Invariant(
        name="EXTERNAL_STATE_ATTESTATION_SOUNDNESS",
        statement=(
            "Attestation is a distinct, externally sourced stage between "
            "VERIFIED and COMPLETED: every recorded attestation claim is "
            "bound to the exact effect, attempt and external correlation "
            "it speaks about and re-derives to its own id; only a "
            "signature-verified envelope from a currently trusted, "
            "non-revoked external issuer key over a supported algorithm "
            "may be recorded ATTESTED, and never one that is expired, "
            "stale, not yet valid, replayed, or about another execution's "
            "effect; no code path registers an external issuer key or "
            "starts an attestation claim outside the declared methods, and "
            "no ALLOW-path function references attestation state at all; "
            "attestation can neither grant authority nor resurrect a "
            "revoked or expired execution; and no COMPLETED execution over "
            "an effect that required attestation lacks a current ATTESTED "
            "claim with no recorded contradiction."
        ),
        runner=_external_state_attestation,
        needs_state=True,
    ),
    Invariant(
        name="TEMPORAL_SECURITY_INTEGRITY",
        statement=(
            "A security decision is valid only within a provable "
            "temporal context: every security deadline is compared inside "
            "a context the temporal layer established from an audited "
            "clock, no function that decides an authorization outcome "
            "reads a platform clock, every recorded window is well formed "
            "and every locally stamped security timestamp is ordered, no "
            "lease claims a deadline beyond the duration it was granted "
            "and no completion or attestation outlives the window it "
            "relied on, every clock-reading store is bound to the guard, "
            "and a wall clock that moved backwards or a monotonic clock "
            "that regressed is refused by name rather than believed -- so "
            "no rule here can create, extend or resurrect authority, and "
            "an unprovable context denies instead of passing."
        ),
        runner=_temporal_integrity,
        needs_state=True,
    ),
    Invariant(
        name="EXECUTION_LINEAGE_SOUNDNESS",
        statement=(
            "An execution can only progress when its complete lineage -- "
            "AUTHORIZED -> EXECUTED -> OBSERVED -> VERIFIED -> ATTESTED -> "
            "COMPLETED -- remains intact, unique, correctly bound and "
            "tamper-evident: every recorded commitment re-derives to its own "
            "id, chains to the commitment before it from a fixed genesis "
            "anchor, sits at a contiguous sequence and the ordinal its stage "
            "requires, and accumulates a subject binding that may gain a "
            "field it newly learned and may never change or drop one; one "
            "lineage exists per lease and per execution identity, with "
            "exactly one commitment per stage and at most one seal; only the "
            "declared protocol methods drive the lineage journal and no "
            "ALLOW-path function references it at all; and no execution is "
            "recorded COMPLETED without a chain that holds all six stages, "
            "with nothing refused, agreeing with the lease and the journals "
            "it describes."
        ),
        runner=_execution_lineage,
        needs_state=True,
    ),
    Invariant(
        name="EXTERNAL_ANCHOR_SOUNDNESS",
        statement=(
            "A trust root the firewall holds is not a root of trust: every "
            "anchor this package reads on a progression path is bound to a "
            "checkpoint signed by a registered witness key the firewall does "
            "not hold, every recorded checkpoint and receipt re-derives to "
            "its own id and verifies against that key, the confirmed set is "
            "monotone and a subset of the published one, only the declared "
            "protocol methods drive the anchor journal and no ALLOW-path "
            "function references it at all, and no execution is recorded "
            "COMPLETED while its anchor disagrees with the last confirmed "
            "checkpoint -- so no anchor verdict can create, extend or "
            "resurrect authority, and an unprovable anchor denies instead of "
            "passing."
        ),
        runner=_external_anchor,
        needs_state=True,
    ),
    Invariant(
        name="WITNESS_QUORUM_SOUNDNESS",
        statement=(
            "No single external witness is a root of trust when the policy "
            "requires multiple signers. The configured threshold of distinct "
            "trusted witnesses must authenticate the same anchor kind, id, "
            "sequence, digest, checkpoint and policy with distinct keys. "
            "Every policy, binding and receipt re-derives to its own id. "
            "Receipts verify under registered keys, including after restart. "
            "Duplicate and equivocating witnesses add no votes. Both signed "
            "statements of an equivocation remain available as evidence. "
            "Decisions are monotone and unverifiable evidence blocks use. "
            "Only declared methods drive the journal. No ALLOW-path function "
            "references it. When quorum is required, a completed execution "
            "must have a confirmed quorum behind its anchor."
        ),
        runner=_witness_quorum,
        needs_state=True,
    ),
    Invariant(
        name="WITNESS_INDEPENDENCE_SOUNDNESS",
        statement=(
            "The remote collector uses public keys to verify witness votes "
            "and submits them to the SDK. Only the server signs votes. "
            "Both TLS peers require certificates. Deployment ownership and "
            "machine isolation remain operator responsibilities."
        ),
        runner=_static(static.check_witness_independence_soundness),
        needs_state=False,
    ),
    Invariant(
        name="TRUST_TRANSITION_SOUNDNESS",
        statement="Signed trust epochs exclude retired keys and distinguish rotated policies.",
        runner=_static(trust_epochs.transitions),
        needs_state=False,
    ),
    Invariant(
        name="RECOVERY_INTEGRITY",
        statement="Only approved snapshots can recover a locked trust domain without rewinding checkpoints.",
        runner=_static(trust_epochs.recovery),
        needs_state=False,
    ),
    Invariant(
        name="HISTORICAL_TRUST_VERIFIABILITY",
        statement="Historical signatures verify under the original trust epoch and cannot vote in the current one.",
        runner=_static(trust_epochs.historical),
        needs_state=False,
    ),
    Invariant(
        name="TRANSPORT_ENFORCEMENT_EQUIVALENCE",
        statement="HTTP, MCP, OpenAI, Anthropic, and SDK transports route through EnforcementGateway and produce identical authorization verdicts.",
        runner=_static(gateway_invariants.check_transport_enforcement_equivalence),
        needs_state=False,
    ),
    Invariant(
        name="TENANT_ISOLATION_SOUNDNESS",
        statement="Tenants hold distinct SDK instances, keys, agent allowlists, revocation registries, and event streams with no cross-tenant leakage.",
        runner=_static(gateway_invariants.check_tenant_isolation_soundness),
        needs_state=False,
    ),
    Invariant(
        name="EXECUTION_GATEWAY_INTEGRITY",
        statement="EnforcementGateway enforces execution continuity leases, side-effect receipt verification, witness quorum checks, and isolation profile limits before and after handler execution.",
        runner=_static(gateway_invariants.check_execution_gateway_integrity),
        needs_state=False,
    ),
    Invariant(
        name="AUTHORITY_EPOCH_COVERAGE",
        statement=(
            "Every write that can widen authority opens an authority "
            "epoch interval, and every store an SDK wires is bound to "
            "the epoch its boundary samples, so a widening cannot land "
            "between two of an authorization's reads without the "
            "boundary observing it and denying."
        ),
        runner=_epoch_coverage,
        needs_state=True,
    ),
    Invariant(
        name="SECURITY_STATE_COHERENCE",
        statement=(
            "An authorization decision never relies on a security "
            "state the firewall cannot prove is coherent: every "
            "write to the canonical in-domain stores (revocation, "
            "issuer trust, delegation lineage, delegation-depth "
            "ceiling) opens a hash-chained commitment of the whole "
            "state, no other call does, the chain verifies and is "
            "anchored, and the live canonical digest equals the "
            "chain head before an allow is emitted."
        ),
        runner=_state_coherence,
        needs_state=True,
    ),
)


def invariant(name: str) -> Invariant:
    """Look up one invariant by name.

    Raises ``KeyError`` rather than returning ``None``: a caller asking
    for an invariant that does not exist has a typo or a stale name, and
    silently checking nothing is the failure mode this package exists to
    prevent.
    """

    for entry in INVARIANTS:
        if entry.name == name:
            return entry

    raise KeyError(
        f"unknown invariant {name!r}; known: "
        f"{[entry.name for entry in INVARIANTS]}"
    )


def check_all(
    sdk: Optional[FirewallSDK] = None,
    *,
    policy_history: Optional[Sequence[Any]] = None,
) -> InvariantReport:
    """Run all thirty-three invariants and return the report.

    Never raises for a failing invariant -- a violation is data, and a
    caller inspecting a report is the normal case. Use
    :func:`assert_all` to turn failures into an exception.

    ``sdk`` is optional so structural checks and self-contained probes
    can be run against a source checkout with no
    running system, but the state-dependent invariants will then
    report ``UNVERIFIABLE`` and :attr:`InvariantReport.holds` will be
    false. That is the intended behaviour: a report cannot claim the
    system is sound while most of it was never examined.
    """

    return InvariantReport(
        results=tuple(
            entry.check(sdk, policy_history) for entry in INVARIANTS
        ),
        checked_at=time.time(),
    )


def assert_all(
    sdk: Optional[FirewallSDK] = None,
    *,
    policy_history: Optional[Sequence[Any]] = None,
) -> InvariantReport:
    """Run all thirty-three invariants; raise unless every one ``HOLDS``.

    Raises :class:`~firewall.invariants.model.InvariantViolation` on a
    violation *or* an unverifiable result. Accepting unverifiables here
    would make the assertion satisfiable by breaking the checker, which
    is a strictly easier attack than satisfying the invariants.
    """

    report = check_all(sdk, policy_history=policy_history)

    if report.holds:
        return report

    raise InvariantViolation(report.summary(), report)


def unverifiable_names(report: InvariantReport) -> tuple[str, ...]:
    """Names of invariants the report could not establish.

    Convenience for a caller that wants to say "wire these up" rather
    than print the whole report.
    """

    return tuple(
        item.name
        for item in report.results
        if item.status is InvariantStatus.UNVERIFIABLE
    )
