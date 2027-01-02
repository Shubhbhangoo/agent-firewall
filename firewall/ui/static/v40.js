(function () {
  "use strict";

  const SECTIONS = [
    ["overview", "Overview"],
    ["agents", "Agents"],
    ["policies", "Policies"],
    ["executions", "Executions"],
    ["witnesses", "Witnesses"],
    ["incidents", "Incidents"],
    ["evidence", "Evidence"],
    ["infrastructure", "Infrastructure"],
  ];

  const SAMPLE_POLICY = [
    'version: "3.9"',
    "trusted_issuers:",
    "  - trusted-issuer",
    "rules:",
    "  - action: payments.send",
    "    effect: allow",
    "    constraints:",
    "      amount:",
    "        lte: 250",
    "tenants:",
    "  default:",
    "    default_profile: standard",
  ].join("\n");

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = v;
        else node.setAttribute(k, String(v));
      });
    }
    (children || []).forEach((child) => {
      if (child != null) node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    });
    return node;
  }

  function renderTable(headers, rows) {
    const thead = el("thead", null, [
      el("tr", null, headers.map((h) => el("th", { text: h }))),
    ]);
    const tbody = el("tbody", null, rows.map((row) =>
      el("tr", null, row.map((cell) => el("td", null, [cell == null ? "—" : cell])))
    ));
    return el("div", { class: "v40-table-wrap" }, [el("table", { class: "v40-table" }, [thead, tbody])]);
  }

  function kpi(label, value) {
    return el("div", { class: "v40-kpi" }, [
      el("span", { class: "v40-kpi__label", text: label }),
      el("span", { class: "v40-kpi__val", text: String(value) }),
    ]);
  }

  async function fetchJson(url, opts) {
    const resp = await fetch(url, opts);
    return resp.json();
  }

  function init() {
    const tabsHost = document.querySelector('[data-bind="v40Tabs"]');
    const bodyHost = document.querySelector('[data-bind="v40Body"]');
    const refreshBtn = document.querySelector('[data-bind="v40Refresh"]');
    if (!tabsHost || !bodyHost) return;

    let active = "overview";

    async function renderSection(name) {
      active = name;
      tabsHost.querySelectorAll(".v40-tab").forEach((b) => {
        b.classList.toggle("v40-tab--active", b.dataset.section === name);
      });
      bodyHost.textContent = "Loading…";
      try {
        const data = await fetchJson(`/api/v40/${name}`);
        if (active !== name) return;
        bodyHost.textContent = "";
        const source = {
          attached: "Live gateway · decision counts since startup",
          sdk: "Attached SDK · gateway traffic unavailable",
          configuration: "Configuration preview · no live traffic",
          demo: "Demo · simulated activity",
        };
        bodyHost.appendChild(el("p", { class: "v40-source", text: source[data.mode] || "Source unknown" }));

        if (name === "overview") {
          bodyHost.appendChild(el("div", { class: "v40-kpis" }, [
            kpi("Status", data.system_status),
            kpi("Decisions", data.decisions),
            kpi("Denials", data.denied),
            kpi("Allow rate", `${data.allow_rate_pct}%`),
            kpi("Active agents", data.active_agents),
            kpi("Invariants", data.enforced_invariants),
            kpi("Auth origins", data.authorization_origins),
            kpi("p95 latency", `${data.latency_ms.p95} ms`),
          ]));
          const rows = (data.recent_events || []).map((ev) => [
            ev.tenant_id,
            ev.agent_id,
            ev.transport,
            ev.action,
            ev.allowed == null ? "pending" : el("span", { class: `v40-pill ${ev.allowed ? "v40-pill--ok" : "v40-pill--deny"}`, text: ev.allowed ? "allow" : "deny" }),
            ev.reason,
          ]);
          bodyHost.appendChild(renderTable(["Tenant", "Agent", "Transport", "Action", "Outcome", "Reason"], rows));
        } else if (name === "agents") {
          const rows = (data.agents || []).map((a) => [
            a.tenant_id,
            a.agent_id,
            String(a.capabilities),
            String(a.revoked),
            (a.aegis_states || []).join(", "),
            String(a.recent_activity),
            a.last_reason,
          ]);
          bodyHost.appendChild(renderTable(["Tenant", "Agent", "Caps", "Revoked", "Aegis", "Activity", "Last Reason"], rows));
        } else if (name === "policies") {
          const rows = (data.profiles || []).map((p) => [
            p.name,
            String(p.max_argument_bytes),
            `${p.max_execution_seconds}s`,
            String(p.require_nonce),
            String(p.require_effect_receipt),
            String(p.require_witness_quorum),
          ]);
          bodyHost.appendChild(renderTable(["Profile", "Max Bytes", "Max Exec", "Nonce", "Receipt", "Quorum"], rows));
          const editor = el("textarea", { class: "v40-editor" });
          editor.value = SAMPLE_POLICY;
          const resultBox = el("pre", { class: "panel__sub", text: "" });
          const validateBtn = el("button", { class: "btn btn--primary", type: "button", text: "Validate policy YAML" });
          validateBtn.addEventListener("click", async () => {
            const res = await fetchJson("/api/v40/policies/validate", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ yaml: editor.value }),
            });
            resultBox.textContent = JSON.stringify(res, null, 2);
          });
          bodyHost.appendChild(editor);
          bodyHost.appendChild(el("div", { class: "v40-actions" }, [validateBtn]));
          bodyHost.appendChild(resultBox);
        } else if (name === "executions") {
          const rows = (data.executions || []).map((x) => [
            x.tenant_id,
            x.execution_id || "—",
            x.agent_id,
            x.action,
            el("span", { class: `v40-pill ${x.state === "completed" ? "v40-pill--ok" : "v40-pill--deny"}`, text: x.state }),
            String(x.executed),
            x.effect_state || "—",
          ]);
          bodyHost.appendChild(renderTable(["Tenant", "Execution", "Agent", "Action", "State", "Executed", "Effect"], rows));
        } else if (name === "witnesses") {
          const rows = (data.witness_domains || []).map((w) => [
            w.tenant_id,
            String(w.quorum_required),
            w.active_policy_id || "none",
            w.threshold != null ? `${w.threshold}/${w.witnesses.length}` : "—",
            String(w.decisions_count),
            String(w.equivocations_count),
            w.health,
          ]);
          bodyHost.appendChild(renderTable(["Tenant", "Required", "Policy", "Threshold", "Decisions", "Equivocations", "Health"], rows));
        } else if (name === "incidents") {
          const rows = (data.incidents || []).map((i) => [
            i.incident_id,
            i.tenant_id,
            i.agent_id,
            i.severity,
            i.action,
            i.reason,
            i.status,
          ]);
          bodyHost.appendChild(renderTable(["ID", "Tenant", "Agent", "Severity", "Action", "Reason", "Status"], rows));
        } else if (name === "evidence") {
          const exportBtn = el("button", { class: "btn btn--primary", type: "button", text: "Export evidence bundle (JSON)" });
          exportBtn.addEventListener("click", async () => {
            const bundle = await fetchJson("/api/v40/evidence/export");
            const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
            const url = URL.createObjectURL(blob);
            const a = el("a", { href: url, download: "agent-firewall-evidence.json" });
            a.click();
            URL.revokeObjectURL(url);
          });
          bodyHost.appendChild(el("div", { class: "v40-kpis" }, [
            kpi("Events", data.event_count),
            kpi("Integrity", "Digest only"),
            kpi("SHA-256", (data.bundle_sha256 || "").slice(0, 12) + "…"),
          ]));
          bodyHost.appendChild(el("div", { class: "v40-actions" }, [exportBtn]));
        } else if (name === "infrastructure") {
          bodyHost.appendChild(el("div", { class: "v40-kpis" }, [
            kpi("Gateway", data.gateway_health.status),
            kpi("Storage", data.storage.active_backend),
            kpi("Schema version", data.storage.migrations?.current_version ?? "—"),
            kpi("Audit storage", data.storage.ready ? "Ready" : "Unavailable"),
            kpi("OTel Installed", String(data.telemetry.opentelemetry_installed)),
            kpi("Buffered Spans", data.telemetry.buffered_spans),
          ]));
          const rows = (data.gateway_health.checks || []).map((c) => [c.name, c.status.toUpperCase(), c.detail]);
          bodyHost.appendChild(renderTable(["Check", "Status", "Detail"], rows));
        }
      } catch (err) {
        bodyHost.textContent = `Error loading ${name}: ${err}`;
      }
    }

    SECTIONS.forEach(([id, label]) => {
      const btn = el("button", { class: "v40-tab", type: "button", text: label });
      btn.dataset.section = id;
      btn.addEventListener("click", () => renderSection(id));
      tabsHost.appendChild(btn);
    });

    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => renderSection(active));
    }
    renderSection("overview");
  }

  document.addEventListener("DOMContentLoaded", init);
})();
