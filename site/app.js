(function () {
  "use strict";

  const STAGES = [
    { id: 1, title: "Transport & Profile", module: "firewall/gateway/core.py", invariant: "#31 TRANSPORT_ENFORCEMENT_EQUIVALENCE", detail: "Validates transport allowlist, snapshots arguments once to block TOCTOU, enforces non-weakening isolation profile overrides, and rejects oversized payloads (HTTP 413)." },
    { id: 2, title: "Tenant Boundary", module: "firewall/gateway/tenants.py", invariant: "#32 TENANT_ISOLATION_SOUNDNESS", detail: "Resolves an isolated per-tenant FirewallSDK and signing keypair. Unknown tenants and agents outside allowed_agents fail closed with HTTP 403." },
    { id: 3, title: "Capability Verify", module: "firewall/sdk.py", invariant: "#1 AUTHORIZATION_UNIQUENESS", detail: "Decodes and cryptographically verifies the capability signature inside the tenant SDK, checking agent_id and optional tenant constraints." },
    { id: 4, title: "Central Policy", module: "firewall/gateway/config.py", invariant: "#10 POLICY_NON_WIDENING", detail: "Applies profile denied/allowed actions and subtractive global + tenant rules. Can only subtract authority, never grant it." },
    { id: 5, title: "Canonical Authorize", module: "firewall/authorization.py", invariant: "#6 MODEL_NON_AUTHORITY", detail: "Calls FirewallSDK.authorize_execution, delegating to the single allow origin in firewall/authorization.py::authorize and minting an execution lease." },
    { id: 6, title: "Replay Protection", module: "firewall/replay_store.py", invariant: "#5 FAIL_CLOSED", detail: "Consumes the request nonce only after authorization succeeds. Missing nonces (400), store errors (503), and replays (409) abort the lease." },
    { id: 7, title: "Execution Continuity", module: "firewall/execution_lease.py", invariant: "#18 EXECUTION_AUTHORITY_CONTINUITY", detail: "Atomically transitions the lease through reserve_execution and start_execution, re-validating authority before touching any handler." },
    { id: 8, title: "Witness Quorum", module: "firewall/quorum.py", invariant: "#25 WITNESS_QUORUM_SOUNDNESS", detail: "When required by request, profile, or tenant, verifies active quorum policy and absence of equivocation/findings before invoking the tool." },
    { id: 9, title: "Protected Call", module: "firewall/tools.py", invariant: "#33 EXECUTION_GATEWAY_INTEGRITY", detail: "Prepares and attempts the durable side-effect record, executes the handler once with copied arguments, and tags string outputs with UntrustedString." },
    { id: 10, title: "Receipt & Audit", module: "firewall/gateway/events.py", invariant: "#19 SIDE_EFFECT_COMMIT_INTEGRITY", detail: "Records effect receipt, verifies and commits completion, emits redacted SSE/JSONL audit events, updates Prometheus histograms, and closes OTel spans." },
  ];

  const host = document.getElementById("arch-stages");
  const detail = document.getElementById("arch-detail");
  if (!host || !detail) return;

  function show(stage) {
    host.querySelectorAll(".stage-btn").forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.id) === stage.id);
    });
    detail.innerHTML = "";
    const title = document.createElement("h3");
    title.style.margin = "0 0 0.4rem";
    title.textContent = `Stage ${stage.id}: ${stage.title}`;
    const meta = document.createElement("p");
    meta.style.margin = "0 0 0.5rem";
    meta.style.color = "#38bdf8";
    meta.style.fontSize = "0.85rem";
    meta.textContent = `Module: ${stage.module} · Invariant: ${stage.invariant}`;
    const desc = document.createElement("p");
    desc.style.margin = "0";
    desc.textContent = stage.detail;
    detail.appendChild(title);
    detail.appendChild(meta);
    detail.appendChild(desc);
  }

  STAGES.forEach((stage) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "stage-btn";
    btn.dataset.id = String(stage.id);
    const num = document.createElement("span");
    num.className = "stage-num";
    num.textContent = `STAGE ${stage.id}`;
    const name = document.createElement("strong");
    name.textContent = stage.title;
    btn.appendChild(num);
    btn.appendChild(name);
    btn.addEventListener("click", () => show(stage));
    host.appendChild(btn);
  });

  show(STAGES[0]);
})();
