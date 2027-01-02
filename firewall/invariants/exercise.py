"""A canonically exercised estate, so all thirty-three invariants can be run.

Seventeen of the thirty-three invariants are claims about live state: a
signed delegation edge, an attenuation, a propagated revocation, an
applied policy transformation, a simulation that ran, an authority
envelope projected either side of a lineage edge, a recorded Aegis
history, recorded executions, a recorded execution lineage, a recorded
side-effect verification, a recorded external attestation, a published and
confirmed external anchor, and a sampled
clock. A fresh
:class:`FirewallSDK` has none of them, so
``python -m firewall.invariants`` reports those state-dependent claims
``UNVERIFIABLE`` and ``--strict`` fails on every run -- which makes the
strict gate useless in CI, because a gate that always fails is turned
off.

This module supplies the missing state. :func:`canonical_estate` builds
an SDK that has issued, delegated, attenuated and revoked, plus a policy
history containing one real narrowing, entirely through the SDK's public
API. Nothing here reaches into a control-plane container, and nothing
here can grant authority: the estate is built by asking the firewall to
do things, and the invariant checks then read what happened.

**What a green exercised run means, and what it does not.** It means the
thirty-three invariants hold over *this* estate: the algebra of narrowing, the
propagation of revocation, the isolation of simulation, the verified
side-effect chain and the structural claims about the source tree all
survive being exercised. It does not certify a deployment. A production estate has capabilities, policies and
lineages this module never constructs, and an invariant that holds here
can be violated there -- which is why
:func:`firewall.invariants.check_all` still accepts a caller's own SDK
and policy history, and why an operator gating a real system should pass
that instead.

The estate is deliberately small and deliberately awkward in the places
that matter. The revoked capability is in the *middle* of a chain, so
REVOCATION_MONOTONICITY has a descendant to propagate to rather than
being satisfied by a revoked leaf. The attenuation hangs off the root and
carries no signed parent fingerprint, so it is invisible to
DELEGATION_MONOTONICITY and visible to CAPABILITY_MONOTONICITY -- one
edge would otherwise leave the second invariant with nothing to examine.
Every constraint set repeats its parent's keys, because a child that
drops a key is widening and ``delegate`` refuses it.

A second delegation hangs off the root and is never revoked. It exists
for ENVELOPE_MONOTONICITY: a revoked capability projects the *bottom*
envelope, bottom is contained in everything, and every other edge here
has a revoked endpoint -- so without this branch the containment claim
would be satisfied by an estate in which nothing was left to contain.

The Aegis half runs on that same branch, and runs the long way round on
purpose: register, narrow, lift, then ask the boundary. Only the last
step can return the grant to ``ACTIVE``, because ``REVALIDATING ->
ACTIVE`` is the one edge in the state machine that raises residual
authority and the only one that demands a canonical
``FirewallSDK.authorize()`` allow as evidence. Traversing it here is what
gives AEGIS_STATE_TRANSITIONS a real history to audit instead of an
algebra with nothing recorded under it. It is skipped -- not forced --
when the caller supplies an SDK with Aegis switched off, which is both
the default configuration and a legitimate one;
:attr:`Estate.aegis_exercised` says which happened.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from firewall.anchor import AnchorError, AnchorKind, InProcessWitness
from firewall.capability2 import Capability2
from firewall.quorum import (
    InProcessQuorumWitness,
    QuorumError,
    QuorumReceipt,
    WitnessPolicy,
)
from firewall.sdk import FirewallSDK

#: Key id used for the canonical estate's signing key.
EXERCISE_KEY_ID = "invariant-exercise-key"

#: Key id the estate registers as its anchor witness.
#:
#: The witness itself is :class:`~firewall.anchor.InProcessWitness`, which
#: is not a witness in any security sense -- it is held by the same process
#: it is supposed to be independent of, and its own docstring says so. The
#: estate uses it because EXTERNAL_ANCHOR_SOUNDNESS needs *something* that
#: signs before it has any state to inspect, and because an estate that
#: wrote witness files would leave scratch on disk for every caller that
#: built one. What the estate establishes is that the anchor protocol is
#: wired, that checkpoints re-derive, and that the confirmed set is what the
#: journal says it is. Witness *independence* is a fact about an operator's
#: infrastructure, and no estate can manufacture it.
EXERCISE_WITNESS_KEY_ID = "invariant-exercise-witness"

#: The witness identities the estate's quorum policy names.
#:
#: Three of them, and a unanimous 3-of-3 threshold, because the estate is
#: demonstrating the strictest form of the property rather than the
#: cheapest one. They are :class:`~firewall.quorum.InProcessQuorumWitness`
#: instances -- held by the process they are supposed to be independent of,
#: and not independent in any security sense, exactly as the anchor witness
#: above is not. The estate establishes that the quorum protocol is wired,
#: that N distinct identities can authenticate one anchor state, and that a
#: confirmation was earned. Whether those identities are genuinely separate
#: machines under separate control is a fact about an operator's
#: infrastructure, and no estate can manufacture it.
EXERCISE_QUORUM_WITNESS_IDS = (
    "invariant-exercise-quorum-1",
    "invariant-exercise-quorum-2",
    "invariant-exercise-quorum-3",
)

#: Stated on every report produced from a canonical estate. A caller that
#: prints the report without this line is overclaiming.
CANONICAL_ESTATE_CAVEAT = (
    "these results describe a canonically exercised estate built by "
    "firewall.invariants.exercise, not a production deployment"
)


class ExerciseError(RuntimeError):
    """The canonical estate could not be built.

    Raised rather than returning a half-built estate: an invariant suite
    run against an estate that is missing the state it is about would
    report ``UNVERIFIABLE`` and look like a wiring problem, when the real
    finding is that the SDK refused a step the firewall is supposed to
    allow.
    """


@dataclass(frozen=True)
class Estate:
    """An exercised SDK and the policy history that goes with it.

    Both halves are needed for a full run: the state-dependent
    invariants read the SDK, and POLICY_NON_WIDENING reads the history.
    Bundling them means a caller cannot supply one and silently leave
    the other unverifiable.
    """

    sdk: FirewallSDK
    policy_history: tuple[tuple[Capability2, Capability2], ...]
    #: Agents whose authority the estate deliberately destroyed, so a
    #: caller can assert the revocation actually propagated.
    revoked_agents: tuple[str, ...] = ()
    #: Whether the Aegis lifecycle was exercised. ``False`` means the
    #: supplied SDK had Aegis switched off, so AEGIS_STATE_TRANSITIONS
    #: will report ``UNVERIFIABLE`` -- a true statement about that SDK
    #: rather than a defect in this module.
    aegis_exercised: bool = False
    #: Whether the execution lifecycle was exercised. Always ``True`` on
    #: an estate this module built; EXECUTION_AUTHORITY_CONTINUITY needs
    #: at least one clean completion and one authority-interrupted
    #: execution to audit.
    execution_exercised: bool = True
    #: Whether the anchor protocol was exercised. ``False`` means the
    #: supplied SDK carries no usable witness, so
    #: EXTERNAL_ANCHOR_SOUNDNESS will report ``UNVERIFIABLE`` -- a true
    #: statement about that SDK rather than a defect in this module.
    anchor_exercised: bool = False
    #: Whether a witness quorum was reached. ``False`` means the supplied
    #: SDK carries no quorum policy or no usable witnesses, so
    #: WITNESS_QUORUM_SOUNDNESS will report ``UNVERIFIABLE`` -- a true
    #: statement about that SDK rather than a defect in this module.
    quorum_exercised: bool = False

    def close(self) -> None:
        """Release the SDK's resources.

        Safe to call more than once, and never raises: a throwaway estate
        failing to close must not mask the finding the caller came for.
        """

        try:
            self.sdk.close()
        except Exception:  # noqa: BLE001 - teardown of a throwaway
            pass

    def __enter__(self) -> "Estate":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def narrowing_policy_history() -> tuple[tuple[Capability2, Capability2], ...]:
    """One real narrowing transformation, as POLICY_NON_WIDENING needs.

    The narrowing is in two independent dimensions -- the action list
    loses a member and the delegation ceiling drops -- so a checker that
    only compared one of them would still see a narrowing here and could
    not pass by ignoring the other.
    """

    return (
        (
            Capability2(
                capability="payments.send",
                constraints={
                    "action": ["send", "refund"],
                    "lineage": {"delegation_depth": {"lte": 3}},
                },
            ),
            Capability2(
                capability="payments.send",
                constraints={
                    "action": ["send"],
                    "lineage": {"delegation_depth": {"lte": 1}},
                },
            ),
        ),
    )


def canonical_estate(
    sdk: Optional[FirewallSDK] = None,
) -> Estate:
    """Build the canonical exercised estate.

    Pass an ``sdk`` to exercise an SDK the caller already configured;
    otherwise a fresh in-memory one is created with Aegis switched on,
    because AEGIS_STATE_TRANSITIONS has nothing to audit without it.
    Either way the estate is built only through ``issue``, ``delegate``,
    ``attenuate``, ``revoke``, ``authorize`` and the Aegis controller's
    own API.

    Raises :class:`ExerciseError` if the firewall refuses a step or if
    revocation did not reach the grandchild -- the second is not an
    exercise failure but a REVOCATION_MONOTONICITY violation caught one
    layer early, and reporting it as a broken exerciser would be exactly
    backwards.
    """

    owned = sdk is None

    if owned:
        # The estate supplies its own witness so the anchor journal has
        # something that signs. It is deliberately in-process -- see
        # EXERCISE_WITNESS_KEY_ID -- because an estate that wrote witness
        # files would leave scratch on disk for every caller that built one.
        witness_key = Ed25519PrivateKey.generate()

        # Three quorum witnesses, so WITNESS_QUORUM_SOUNDNESS has a real
        # threshold to inspect rather than a rubber stamp. The private
        # halves stay here and are handed to the exercise, which plays the
        # part of the witnesses: the SDK is given only what it would be
        # given in a deployment, which is the public keys and the policy.
        quorum_keys = {
            witness_id: Ed25519PrivateKey.generate()
            for witness_id in EXERCISE_QUORUM_WITNESS_IDS
        }
        instance = FirewallSDK(
            aegis_enabled=True,
            anchor_witness=InProcessWitness(
                key_id=EXERCISE_WITNESS_KEY_ID,
                private_key=witness_key,
            ),
            witness_keys={
                EXERCISE_WITNESS_KEY_ID: witness_key.public_key(),
            },
            quorum_policy=WitnessPolicy.derive(
                len(EXERCISE_QUORUM_WITNESS_IDS),
                EXERCISE_QUORUM_WITNESS_IDS,
            ),
            quorum_witness_keys={
                witness_id: private_key.public_key()
                for witness_id, private_key in quorum_keys.items()
            },
        )
        quorum_witnesses = tuple(
            InProcessQuorumWitness(
                witness_id=witness_id,
                private_key=private_key,
            )
            for witness_id, private_key in sorted(quorum_keys.items())
        )
    else:
        instance = sdk
        quorum_witnesses = ()

    aegis_exercised = False
    anchor_exercised = False
    quorum_exercised = False

    try:
        private_key = instance.generate_key(EXERCISE_KEY_ID).private_key

        root = instance.issue(
            agent="agent-root",
            capability="payments.send",
            constraints={
                "amount_max": 100,
                "allowed_actions": ["payments.send"],
            },
        )

        child = instance.delegate(
            root,
            private_key,
            delegatee="agent-child",
            constraints={
                "amount_max": 50,
                "allowed_actions": ["payments.send"],
            },
        ).child

        # No signed parent fingerprint: this edge exists for
        # CAPABILITY_MONOTONICITY, which is the only invariant that can
        # see it.
        instance.attenuate(
            root,
            private_key,
            constraints={
                "amount_max": 25,
                "allowed_actions": ["payments.send"],
            },
        )

        grandchild = instance.delegate(
            child,
            private_key,
            delegatee="agent-grandchild",
            constraints={
                "amount_max": 10,
                "allowed_actions": ["payments.send"],
            },
        ).child

        # Deliberately not revoked, and deliberately a delegation rather
        # than an attenuation: ENVELOPE_MONOTONICITY needs one edge whose
        # two endpoints both project a non-bottom envelope, and a revoked
        # endpoint projects bottom.
        peer = instance.delegate(
            root,
            private_key,
            delegatee="agent-peer",
            constraints={
                "amount_max": 40,
                "allowed_actions": ["payments.send"],
            },
        ).child

        # Mid-chain, so the revocation has somewhere to propagate.
        instance.revoke(child, reason="invariant exercise")

        if not instance.is_effectively_revoked(grandchild):
            raise ExerciseError(
                "revoking agent-child left agent-grandchild usable, so "
                "REVOCATION_MONOTONICITY does not hold; the estate is "
                "correct and the firewall is not"
            )

        aegis_exercised = _exercise_aegis(instance, peer)
        _exercise_executions(instance)
        _exercise_effects(instance)
        anchor_exercised = _exercise_anchors(instance)
        quorum_exercised = _exercise_quorum(instance, quorum_witnesses)
    except ExerciseError:
        if owned:
            _quiet_close(instance)
        raise
    except Exception as error:  # noqa: BLE001 - reported, not swallowed
        if owned:
            _quiet_close(instance)
        raise ExerciseError(
            f"the canonical estate could not be built: "
            f"{type(error).__name__}: {error}"
        ) from error

    return Estate(
        sdk=instance,
        policy_history=narrowing_policy_history(),
        revoked_agents=("agent-child", "agent-grandchild"),
        aegis_exercised=aegis_exercised,
        anchor_exercised=anchor_exercised,
        quorum_exercised=quorum_exercised,
    )


#: Restriction key the exercised narrowing is written under, and lifted
#: under. One key, so the lift is unambiguous.
AEGIS_EXERCISE_KEY = "aegis:invariant-exercise"


def _exercise_aegis(
    sdk: FirewallSDK,
    capability: Any,
) -> bool:
    """Walk one grant through ``ISSUED -> NARROWED -> REVALIDATING -> ACTIVE``.

    Returns ``False`` without touching anything when the SDK has Aegis
    switched off. Aegis is opt-in and off by default, so a caller passing
    their own SDK is not doing anything wrong by not having it; forcing a
    controller onto their SDK would change the configuration under test,
    and reaching past ``sdk.aegis`` to install one would be exactly the
    control-plane access CONTROL_PLANE_INTEGRITY forbids.

    Raises :class:`ExerciseError` if the boundary denies the final
    authorization or if the grant does not end in ``ACTIVE``. Both mean
    the estate did not traverse the evidenced edge, and returning an
    estate that merely looks exercised would leave
    AEGIS_STATE_TRANSITIONS auditing a history with no widening in it --
    the one thing its evidence rule exists to constrain.
    """

    controller = sdk.aegis

    if controller is None:
        return False

    fingerprint = sdk.fingerprint(capability)

    controller.register(
        fingerprint,
        agent_id=capability.agent_id,
        capability=capability.capability,
    )

    # A real narrowing, then a real lift. The narrowing is what puts the
    # grant below ACTIVE in the residual order; the lift only removes the
    # obstacle and cannot restore standing, which is why the authorize
    # below is not optional.
    controller.narrow(
        fingerprint,
        key=AEGIS_EXERCISE_KEY,
        reason="invariant exercise: narrowed to establish a real edge",
        constraints={"amount_max": 5},
        trigger="invariant_exercise",
    )
    controller.lift(
        fingerprint,
        AEGIS_EXERCISE_KEY,
        reason="invariant exercise: obstacle removed, standing not restored",
    )

    decision = sdk.authorize(
        capability,
        "payments.send",
        # Both constraint keys, because ``_check_constraints`` denies on a
        # key the request omits: ``amount_max`` reads ``amount``, and a
        # list constraint requires the request's value to be a member.
        {"amount": 10, "allowed_actions": "payments.send"},
    )

    if not decision.allowed:
        raise ExerciseError(
            f"the exercised grant could not be re-authorized after its "
            f"restriction was lifted ({decision.reason}), so the "
            f"REVALIDATING -> ACTIVE edge was never traversed"
        )

    grant = controller.grant(fingerprint)

    if grant is None or grant.state.value != "active":
        state = "missing" if grant is None else grant.state.value
        raise ExerciseError(
            f"the boundary allowed but the grant is {state} rather than "
            f"active, so a canonical allow did not restore standing"
        )

    return True


#: Request used to drive the exercised executions. Both constraint keys
#: are present so ``_check_constraints`` admits the request.
EXECUTION_EXERCISE_ACTION = "exec.audit"
EXECUTION_EXERCISE_REQUEST = {"amount": 1, "allowed_actions": "exec.audit"}


def _exercise_executions(
    sdk: FirewallSDK,
) -> None:
    """Record a clean completion and an authority-interrupted execution.

    EXECUTION_AUTHORITY_CONTINUITY audits the records an SDK actually
    produced, so a fresh SDK leaves it ``UNVERIFIABLE``. This walks three
    fresh capabilities through the public execution API:

    * one lease is reserved, started and completed -- the calibration
      every negative execution test also needs: the valid path works;
    * one lease is reserved and started, then its capability is revoked
      and the completion is refused -- the record must stop in an
      explicit terminal failure (``REVOKED``) and say the action ran
      (``executed=True``), never claim a clean ``COMPLETED``;
    * one lease is issued and then aborted before it starts -- a
      terminal state reached with nothing executed.

    Raises :class:`ExerciseError` if any step the firewall is supposed
    to allow is refused, or if the revoked execution is recorded as a
    clean completion -- the second is not an exercise failure but an
    EXECUTION_AUTHORITY_CONTINUITY violation caught one layer early.
    """

    def expect(outcome: Any, what: str) -> None:
        if not outcome.allowed:
            raise ExerciseError(
                f"{what} was refused ({outcome.reason}); the exercised "
                "execution lifecycle could not be built"
            )

    request = dict(EXECUTION_EXERCISE_REQUEST)
    action = EXECUTION_EXERCISE_ACTION

    clean = sdk.issue(
        agent="agent-exec-clean",
        capability=action,
        constraints={"amount_max": 10, "allowed_actions": [action]},
    )
    issued = sdk.authorize_execution(
        clean,
        action,
        request,
    )
    expect(issued, "authorizing the clean execution")
    reserved = sdk.reserve_execution(
        issued.lease,
        clean,
        action,
        request,
        execution_id="invariant-exec-clean",
    )
    expect(reserved, "reserving the clean execution")
    started = sdk.start_execution(
        reserved.lease,
        clean,
        action,
        request,
    )
    expect(started, "starting the clean execution")
    completed = sdk.complete_execution(
        started.lease,
        clean,
        action,
        request,
    )
    expect(completed, "completing the clean execution")

    victim = sdk.issue(
        agent="agent-exec-victim",
        capability=action,
        constraints={"amount_max": 10, "allowed_actions": [action]},
    )
    issued = sdk.authorize_execution(
        victim,
        action,
        request,
    )
    expect(issued, "authorizing the revoked execution")
    reserved = sdk.reserve_execution(
        issued.lease,
        victim,
        action,
        request,
        execution_id="invariant-exec-revoked",
    )
    expect(reserved, "reserving the revoked execution")
    started = sdk.start_execution(
        reserved.lease,
        victim,
        action,
        request,
    )
    expect(started, "starting the revoked execution")

    sdk.revoke(victim, reason="invariant exercise")

    refused = sdk.complete_execution(
        started.lease,
        victim,
        action,
        request,
    )

    if refused.allowed:
        raise ExerciseError(
            "an execution completed after its capability was revoked; "
            "EXECUTION_AUTHORITY_CONTINUITY does not hold"
        )

    record = sdk.execution_leases.get(issued.lease.lease_id)
    if record is None or record.state.value != "revoked":
        state = "missing" if record is None else record.state.value
        raise ExerciseError(
            "the revoked execution stopped in " + state + " rather than "
            "revoked, so the explicit failure state was not reached"
        )

    aborted = sdk.issue(
        agent="agent-exec-abort",
        capability=action,
        constraints={"amount_max": 10, "allowed_actions": [action]},
    )
    issued = sdk.authorize_execution(
        aborted,
        action,
        request,
    )
    expect(issued, "authorizing the aborted execution")
    outcome = sdk.abort_execution(
        issued.lease,
        reason="invariant exercise: never ran",
    )
    expect(outcome, "aborting the unreserved execution")


def _exercise_anchors(sdk: FirewallSDK) -> bool:
    """Publish and confirm one checkpoint per lineage the estate opened.

    Returns ``False`` when the SDK carries no usable witness. That is a
    legitimate configuration -- the default one -- and it leaves
    EXTERNAL_ANCHOR_SOUNDNESS reporting ``UNVERIFIABLE`` rather than
    ``HOLDS``, which is the honest answer for an SDK with no external root
    of trust. Manufacturing a pass here would be the estate lying on the
    SDK's behalf, and the invariant exists precisely to notice that.

    The estate's own SDK runs with ``require_external_anchor`` *off*, and
    that is deliberate rather than an omission: with the gate on, a fresh
    chain has no confirmed checkpoint, so the first progression refuses and
    the execution estate could never be built at all. The gate itself --
    refuse before confirm, agree after, refuse again when the anchor moves
    -- is exercised end to end by the v3.4 tests, which is where a
    progression path belongs. What the estate establishes is the other
    half: that the protocol is wired, that checkpoints re-derive and
    verify, and that the confirmed checkpoint agrees with the live anchor.
    """

    try:
        lineages = sdk.lineage_records()
    except Exception:  # noqa: BLE001 - an unreadable journal
        return False

    if not lineages:
        return False

    confirmed = 0

    for lineage in lineages:
        try:
            checkpoint = sdk.anchor_publish(
                AnchorKind.LINEAGE_HEAD,
                lineage.lineage_id,
            )
            sdk.anchor_confirm(checkpoint)
        except AnchorError:
            # No usable witness on this SDK. Not an exercise failure: it is
            # a true statement about the configuration.
            return False

        if sdk.anchor_compare(
            AnchorKind.LINEAGE_HEAD,
            lineage.lineage_id,
        ) is not None:
            raise ExerciseError(
                "a confirmed anchor checkpoint does not agree with the live "
                "lineage head, so EXTERNAL_ANCHOR_SOUNDNESS cannot hold; the "
                "estate is correct and the firewall is not"
            )

        confirmed += 1

    return confirmed > 0


def _exercise_quorum(
    sdk: FirewallSDK,
    witnesses: tuple[Any, ...],
) -> bool:
    """Bind each confirmed checkpoint and take a quorum over it.

    Returns ``False`` when the SDK carries no quorum policy, no usable
    witnesses, or no confirmed checkpoint to bind. Each of those is a
    legitimate configuration -- the default one, in fact -- and leaves
    WITNESS_QUORUM_SOUNDNESS reporting ``UNVERIFIABLE`` rather than
    ``HOLDS``. Manufacturing a pass here would be the estate lying on the
    SDK's behalf about the one property the invariant exists to check.

    The estate's own SDK runs with ``require_witness_quorum`` *off*, for
    the same reason it runs with ``require_external_anchor`` off: with the
    gate on, a fresh chain has no confirmed quorum, so the first
    progression refuses and the execution estate could never be built at
    all. The *gate* -- refuse before a quorum exists, proceed after, refuse
    again when the anchor moves on without a new round -- is exercised end
    to end by the v3.5 tests, which is where a progression path belongs.
    What the estate establishes is the other half: that the protocol is
    wired, that N distinct identities authenticate one anchor state, and
    that a confirmation was earned rather than assumed.
    """

    if not witnesses:
        return False

    try:
        checkpoints = sdk.anchor_receipts()
    except Exception:  # noqa: BLE001 - an unreadable journal
        return False

    if not checkpoints:
        return False

    confirmed = 0

    for checkpoint in checkpoints:
        try:
            sdk.quorum_bind_checkpoint(checkpoint)

            for witness in witnesses:
                sdk.quorum_submit_receipt(
                    witness.sign(
                        QuorumReceipt(
                            anchor_kind=checkpoint.kind.value,
                            anchor_id=checkpoint.anchor_id,
                            sequence=int(checkpoint.sequence),
                            digest=checkpoint.digest,
                            checkpoint_id=checkpoint.checkpoint_id,
                            policy_id=(
                                sdk.quorum_active_policy().policy_id
                            ),
                            witness_id="",
                            issued_at=0.0,
                        )
                    )
                )

            decision = sdk.quorum_confirm(
                AnchorKind.LINEAGE_HEAD,
                checkpoint.anchor_id,
            )
        except QuorumError:
            # No usable quorum configuration on this SDK. A true statement
            # about the configuration, not an exercise failure.
            return False

        if not decision.satisfied:
            raise ExerciseError(
                "a full quorum of witnesses authenticated a confirmed "
                "anchor checkpoint and the round still did not confirm, so "
                "WITNESS_QUORUM_SOUNDNESS cannot hold; the estate is "
                "correct and the firewall is not"
            )

        confirmed += 1

    return confirmed > 0


def check_exercised(
    sdk: Optional[FirewallSDK] = None,
) -> Any:
    """Run the full suite against a canonical estate and return the report.

    The estate is closed before returning, so the report cannot be used
    to reach back into the SDK it described. It is an
    :class:`~firewall.invariants.model.InvariantReport` -- data, with no
    authority attached.
    """

    from firewall.invariants.registry import check_all

    with canonical_estate(sdk) as estate:
        return check_all(
            estate.sdk,
            policy_history=list(estate.policy_history),
        )


def _quiet_close(sdk: FirewallSDK) -> None:
    try:
        sdk.close()
    except Exception:  # noqa: BLE001 - teardown of a throwaway
        pass


def unexercised_names(
    results: Sequence[Any],
) -> tuple[str, ...]:
    """Names of invariants still unverifiable after exercising.

    A non-empty result from a canonical run is a finding about this
    module: a state-dependent invariant exists that the estate does not
    reach, and the strict gate is quietly narrower than thirty-three.
    """

    from firewall.invariants.model import InvariantStatus

    return tuple(
        item.name
        for item in results
        if item.status is InvariantStatus.UNVERIFIABLE
    )


#: The external effect exercised by the canonical estate, and the effect
#: type it is recorded under. One effect per exercised execution, so the
#: SIDE_EFFECT_COMMIT_INTEGRITY invariant has a real side-effect row to
#: audit rather than an algebra with nothing recorded under it.
EFFECT_EXERCISE_TYPE = "effect.exercise"
EFFECT_EXERCISE_PAYLOAD = {"channel": "exercise", "amount": 1}

#: The external issuer the canonical estate registers, and the key id its
#: throwaway signing key is registered under.
#:
#: The estate stands in for a deployment's attestation bridge: it owns a key
#: that a real external system would own, registers its public half the way
#: an operator registers a provider's, and signs a statement about the state
#: that system is in. Minting one here is what makes
#: EXTERNAL_STATE_ATTESTATION_SOUNDNESS auditable at all -- a fresh SDK has
#: never seen a signed envelope, so the record half of that invariant would
#: have nothing to inspect.
EXTERNAL_ISSUER_ID = "invariant-external-issuer"
EXTERNAL_ISSUER_KEY_ID = "invariant-external-key"


def _exercise_effects(
    sdk: FirewallSDK,
) -> None:
    """Walk one external side effect through the full protocol to COMPLETED.

    SIDE_EFFECT_COMMIT_INTEGRITY, EFFECT_VERIFICATION_SOUNDNESS and
    EXTERNAL_STATE_ATTESTATION_SOUNDNESS audit the side-effect,
    verification and attestation rows an SDK actually produced, so a fresh
    SDK leaves all three ``UNVERIFIABLE``. This walks one execution of the
    canonical estate through the whole protocol -- authorize, reserve,
    start, prepare, attempt, a recorded success receipt with provider
    evidence, a named authenticator's VERIFIED claim, a registered external
    issuer's signed ATTESTED statement, then commit -- so all three
    invariants can audit real rows: a side effect that succeeded under
    currently valid authority, was independently verified, and whose
    resulting state an external system authenticated before it completed.

    Raises :class:`ExerciseError` if any step the firewall is supposed to
    allow is refused, or if the execution does not end in a clean
    ``COMPLETED`` over the succeeded effect.
    """

    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    from firewall.effect import (
        EffectOutcome,
        ReceiptKind,
    )
    from firewall.external_attestation import (
        build_attestation,
        canonical_external_state_digest,
    )
    from firewall.effect_verification import (
        VerificationOutcome,
        VerifierVerdict,
    )

    def expect(outcome: Any, what: str) -> None:
        if not outcome.allowed:
            raise ExerciseError(
                f"{what} was refused ({outcome.reason}); the exercised "
                "side-effect lifecycle could not be built"
            )

    def authenticator(evidence: Any) -> VerifierVerdict:
        # The named deployment verifier used by the commit below. It
        # authenticates the provider's recorded status for the
        # exercise correlation id, which is what provider-labelled
        # evidence needs -- the structural verifier must not confirm
        # it.
        return VerifierVerdict(
            outcome=VerificationOutcome.VERIFIED,
            method="exercise-authenticator",
            note="the exercise authenticator confirms the provider "
            "status recorded under invariant-effect-ext",
        )

    action = EXECUTION_EXERCISE_ACTION
    request = dict(EXECUTION_EXERCISE_REQUEST)

    capability = sdk.issue(
        agent="agent-effect",
        capability=action,
        constraints={"amount_max": 10, "allowed_actions": [action]},
    )
    issued = sdk.authorize_execution(
        capability,
        action,
        request,
    )
    expect(issued, "authorizing the side-effect execution")
    reserved = sdk.reserve_execution(
        issued.lease,
        capability,
        action,
        request,
        execution_id="invariant-effect",
    )
    expect(reserved, "reserving the side-effect execution")
    started = sdk.start_execution(
        reserved.lease,
        capability,
        action,
        request,
    )
    expect(started, "starting the side-effect execution")

    prepared = sdk.prepare_effect(
        started.lease,
        capability,
        action,
        request,
        effect=dict(EFFECT_EXERCISE_PAYLOAD),
        effect_type=EFFECT_EXERCISE_TYPE,
        idempotency_key="invariant-effect-key",
    )
    expect(prepared, "preparing the side effect")
    attempted = sdk.attempt_effect(
        started.lease,
        capability,
        action,
        request,
        effect=dict(EFFECT_EXERCISE_PAYLOAD),
        effect_type=EFFECT_EXERCISE_TYPE,
        idempotency_key="invariant-effect-key",
    )
    expect(attempted, "attempting the side effect")

    receipt = sdk.record_effect_receipt(
        started.lease,
        capability,
        action,
        request,
        effect=dict(EFFECT_EXERCISE_PAYLOAD),
        effect_type=EFFECT_EXERCISE_TYPE,
        idempotency_key="invariant-effect-key",
        observed_outcome=EffectOutcome.SUCCEEDED,
        evidence_kind=ReceiptKind.PROVIDER_EVIDENCE,
        external_request_id="invariant-effect-ext",
        provider="exercise-provider",
    )
    expect(receipt, "recording the side-effect receipt")

    # v3.1: ATTESTED. The estate plays the part of the deployment's bridge
    # to the external system: it holds a signing key the external system
    # would hold, registers the public half the way an operator registers a
    # provider's, and signs a statement about the state the provider is in.
    # The firewall verifies that statement against the *journal row* -- the
    # scope it was signed for, the correlation handle the receipt recorded,
    # the window it claims, and the nonce it used -- never against anything
    # this module asserts about it.
    issuer_private = Ed25519PrivateKey.generate()

    sdk.trust_external_issuer(
        EXTERNAL_ISSUER_ID,
        EXTERNAL_ISSUER_KEY_ID,
        issuer_private.public_key(),
    )

    attested_row = sdk.effects.by_lease(started.lease.lease_id)

    if attested_row is None:
        raise ExerciseError(
            "the prepared side effect vanished before it could be "
            "attested, so EXTERNAL_STATE_ATTESTATION_SOUNDNESS has no "
            "effect to attest"
        )

    envelope = build_attestation(
        issuer_id=EXTERNAL_ISSUER_ID,
        key_id=EXTERNAL_ISSUER_KEY_ID,
        private_key=issuer_private,
        effect_id=attested_row.effect_id,
        lease_id=attested_row.lease_id,
        attempt_id=attested_row.attempt_id,
        effect_digest=attested_row.effect_digest,
        capability_fingerprint=attested_row.capability_fingerprint,
        agent_id=attested_row.agent_id,
        action=attested_row.action,
        idempotency_key=attested_row.idempotency_key,
        state_digest=canonical_external_state_digest(
            {
                "channel": "exercise",
                "amount": 1,
                "external_request_id": attested_row.external_request_id,
            }
        ),
        external_request_id=attested_row.external_request_id or "",
        observed_outcome="succeeded",
        provider=attested_row.provider,
        execution_id=attested_row.execution_id,
    )

    attested = sdk.record_attestation(
        started.lease,
        capability,
        action,
        request,
        effect=dict(EFFECT_EXERCISE_PAYLOAD),
        effect_type=EFFECT_EXERCISE_TYPE,
        idempotency_key="invariant-effect-key",
        attestation=envelope,
    )
    expect(attested, "recording the external attestation")

    # v2.9: OBSERVED does not complete. The commit verifies the
    # recorded claim with the named authenticator -- provider
    # evidence is only confirmed by a verifier the deployment wired,
    # never by the structural method -- and only a VERIFIED claim
    # closes COMPLETED.
    committed = sdk.commit_effect(
        started.lease,
        capability,
        action,
        request,
        effect=dict(EFFECT_EXERCISE_PAYLOAD),
        effect_type=EFFECT_EXERCISE_TYPE,
        idempotency_key="invariant-effect-key",
        verifier=authenticator,
        method="exercise-authenticator",
        attestation=envelope,
        attestation_required=True,
    )

    if not committed.allowed:
        raise ExerciseError(
            f"the side-effect execution could not be committed "
            f"({committed.reason}); the exercised side-effect lifecycle "
            "could not be built"
        )

    verified = sdk.verification_records()
    if not any(
        claim.outcome.value == "verified"
        and claim.method == "exercise-authenticator"
        and claim.effect_id == receipt.effect.effect_id
        for claim in verified
    ):
        raise ExerciseError(
            "the committed side effect carries no VERIFIED claim from "
            "the named authenticator, so EFFECT_VERIFICATION_SOUNDNESS "
            "has no verified claim to audit"
        )

    attested_records = sdk.attestation_records()

    if not any(
        claim.outcome.value == "attested"
        and claim.issuer_id == EXTERNAL_ISSUER_ID
        and claim.effect_id == receipt.effect.effect_id
        for claim in attested_records
    ):
        raise ExerciseError(
            "the committed side effect carries no ATTESTED claim from the "
            "registered external issuer, so "
            "EXTERNAL_STATE_ATTESTATION_SOUNDNESS has no attested claim to "
            "audit"
        )

    row = sdk.effects.by_lease(issued.lease.lease_id)
    if row is None or row.state.value != "succeeded":
        state = "missing" if row is None else row.state.value
        raise ExerciseError(
            "the committed side effect is " + state + " rather than "
            "succeeded, so the record-level commit claim is not what "
            "the invariant audits"
        )

