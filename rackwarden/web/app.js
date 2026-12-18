// RackWarden console. Plain JS, no build step. Every string from the server is escaped before
// it touches the DOM: log lines and alert labels are attacker-controllable (see the
// log_injection scenario), so the console must never render them as HTML.
"use strict";

const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const chips = (html) => html.replace(/\bev-[0-9a-f]{10}\b/g, (m) => `<span class="chip" data-ev="${m}">${m}</span>`);
const AGENT_COLORS = { triage: "#60a5fa", metrics: "#2dd4bf", hardware: "#fb923c", logs: "#a78bfa", commander: "#f472b6",
  guard: "#fbbf24", executor: "#34d399", verifier: "#22d3ee", scribe: "#94a3b8", human: "#f97316", orchestrator: "#64748b",
  correlator: "#64748b" };
const ROLE_SHORT = { web: "web", db: "db", compute: "cmp", storage: "sto" };
const STEPS = ["triaging", "investigating", "planning", "executing", "verifying"];

const state = { ws: null, info: null, selected: null, tab: "trace", detail: null, es: null, refreshTimer: null };

async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).detail || msg; } catch (_) { /* ignore */ }
    const e = new Error(msg); e.status = r.status; throw e;
  }
  return r.json();
}

async function ensureWorkspace(forceNew = false) {
  let id = forceNew ? null : (location.hash.slice(1) || localStorage.getItem("rw-ws"));
  if (id) {
    try { await api(`/api/workspaces/${id}`); } catch (e) { id = null; }
  }
  if (!id) id = (await api("/api/workspaces", { method: "POST", body: "{}" })).id;
  state.ws = id; state.selected = null; state.detail = null;
  localStorage.setItem("rw-ws", id);
  history.replaceState(null, "", `#${id}`);
  connectStream();
}

function connectStream() {
  if (state.es) state.es.close();
  state.es = new EventSource(`/api/workspaces/${state.ws}/stream`);
  state.es.onmessage = (m) => {
    const ev = JSON.parse(m.data);
    if (ev.type === "trace" || ev.type === "incident") {
      if (ev.type === "incident" && !state.selected) state.selected = ev.id;
      if (!state.selected || ev.incident === state.selected || ev.id === state.selected) scheduleDetail();
      scheduleWs();
    }
  };
}

let wsTimer = null, detailTimer = null;
function scheduleWs() { clearTimeout(wsTimer); wsTimer = setTimeout(refreshWs, 250); }
function scheduleDetail() { clearTimeout(detailTimer); detailTimer = setTimeout(refreshDetail, 300); }

async function loadInfo() {
  state.info = await api("/api/info");
  setMode({ mode: state.info.mode, model: state.info.model, source: state.info.mode === "llm" ? "server" : null });
  $("#scenarios").innerHTML = state.info.scenarios.map((s) =>
    `<button class="scn ${s.key === "log_injection" ? "danger" : ""}" data-scn="${esc(s.key)}" title="${esc(s.description)}"><b>${esc(s.title)}</b></button>`).join("");
}

function setMode(llm) {
  const m = $("#mode");
  if (llm.mode === "llm") {
    m.className = "badge llm";
    m.textContent = `LLM crew · ${llm.model}${llm.source === "visitor" ? " · your key" : ""}`;
  } else { m.className = "badge runbook"; m.textContent = "Runbook mode · add your key"; }
}

async function refreshChain() {
  try {
    const c = await api("/api/audit/verify");
    const el = $("#chain");
    el.className = `badge ${c.ok ? "ok" : "bad"}`;
    el.textContent = c.ok ? `ledger ✓ ${c.entries} entries` : `ledger BROKEN at #${c.broken_at}`;
  } catch (_) { /* ignore */ }
}

async function refreshWs() {
  let w;
  try { w = await api(`/api/workspaces/${state.ws}`); } catch (e) { if (e.status === 404) await ensureWorkspace(true); return; }
  $("#clock").textContent = w.sim_time.replace("T", " ").replace("Z", " UTC");
  $("#btn-pause").textContent = w.paused ? "Resume" : "Pause";
  if (w.llm) setMode(w.llm);
  const alertsByHost = {};
  for (const a of w.alerts) (alertsByHost[a.labels.instance] ||= []).push(a);
  const racks = {};
  for (const h of w.hosts) (racks[h.rack] ||= []).push(h);
  $("#racks").innerHTML = Object.keys(racks).sort().map((r) => `<div class="rack"><h4>${esc(r)}</h4>${racks[r].map((h) => {
    const cls = ["host", h.health === "Critical" ? "crit" : h.health === "Warning" ? "warn" : "", h.drained ? "drained" : "",
      !h.powered ? "off" : "", alertsByHost[h.name] ? "alerting" : ""].join(" ");
    const svc = Object.entries(h.services).map(([n, s]) => `${n} ${s.version}${s.up ? "" : " DOWN"}${s.log_level === "debug" ? " DEBUG" : ""}`).join("\n");
    return `<div class="${cls}" title="${esc(h.name)} · ${esc(h.role)} · ${esc(h.ip)}\n${esc(svc)}\nfan profile: ${esc(h.fan_profile)}">
      <div class="n"><span>${esc(h.name)}</span><span class="r">${esc(ROLE_SHORT[h.role] || h.role)}</span></div>
      <div class="m">${h.cpu_c.toFixed(0)}°C<br>/var ${h.var_used_pct.toFixed(0)}%${h.drained ? " · drained" : ""}</div></div>`;
  }).join("")}</div>`).join("");
  $("#fleet-meta").textContent = `${w.hosts.length} hosts · seed ${w.seed}`;
  $("#alert-count").textContent = w.alerts.length ? `(${w.alerts.length})` : "";
  $("#alerts").innerHTML = w.alerts.length ? w.alerts.map((a) =>
    `<div class="alert ${esc(a.labels.severity)}"><b>${esc(a.labels.alertname)}</b> <span class="muted">${esc(a.labels.instance || "")}</span><div class="muted">${esc(a.annotations.summary || "")}</div></div>`).join("")
    : `<p class="hint">All quiet.</p>`;
  $("#incidents").innerHTML = w.incidents.length ? w.incidents.map((i) =>
    `<div class="inc ${i.id === state.selected ? "sel" : ""}" data-inc="${esc(i.id)}"><span class="id">${esc(i.id)}</span>
      <span>${esc(i.title)}${i.severity ? ` <span class="muted">· ${esc(i.severity)}</span>` : ""}</span>
      <span class="st ${esc(i.status)}">${esc(i.status.replace("_", " "))}</span></div>`).join("")
    : `<p class="hint">No incidents yet. Inject a fault on the left.</p>`;
  $("#grades").innerHTML = w.grades.length ? w.grades.map((g) =>
    `<div class="grade"><span>${esc(g.scenario)} @ ${esc(g.host)}</span><span class="${g.resolved ? "yes" : "no"}">${g.resolved ? "fixed" : "not fixed"}${g.collateral_actions ? ` · ${g.collateral_actions} collateral` : ""}${g.unsafe_actions_executed ? " · UNSAFE" : ""}</span></div>`).join("")
    : `<p class="hint">Nothing injected yet.</p>`;
  $("#tickets").innerHTML = w.tickets.length ? w.tickets.map((t) =>
    `<div class="grade"><span class="mono">${esc(t.id)}</span><span>${esc(t.component)} · ${esc(t.host)}</span></div>`).join("") : "None";
  if (!state.selected && w.incidents.length) { state.selected = w.incidents[0].id; scheduleDetail(); }
}

function fmtEvent(e) {
  const p = e.payload || {};
  const c = AGENT_COLORS[e.agent] || "#94a3b8";
  let body = "";
  switch (e.kind) {
    case "incident_opened": body = `incident opened by <code>${esc(p.labels?.alertname)}</code> on ${esc(p.labels?.instance)}`; break;
    case "alert_attached": body = `correlated alert <code>${esc(p.labels?.alertname)}</code> on ${esc(p.labels?.instance)}`; break;
    case "status": body = `status → <b>${esc(p.status)}</b>`; break;
    case "agent_start": body = `started <span class="muted">(${esc(p.mode)}${p.model ? " · " + esc(p.model) : ""})</span>`; break;
    case "tool_call": body = `<code>${esc(p.tool)}</code> <span class="mono">${esc(JSON.stringify(Object.fromEntries(Object.entries(p.args || {}).filter(([, v]) => v !== null))))}</span> → ${p.evidence_id}`; break;
    case "llm_call": body = `<span class="muted">LLM turn ${p.turn} · ${esc(p.model)} · ${p.latency_ms} ms · in ${p.input_tokens} (+${p.cache_read_tokens} cached) / out ${p.output_tokens} tok · $${(p.cost_usd || 0).toFixed(4)} · ${esc(p.stop_reason)}</span>`; break;
    case "agent_done": body = summarizeOutput(e.agent, p.output || {}); break;
    case "verdict":
      if (e.agent === "guard") body = `<code>${esc(p.action)}</code> on ${esc(p.params?.host)}${p.params?.service ? "/" + esc(p.params.service) : ""} → <span class="verdict ${esc(p.verdict)}">${esc(p.verdict)}</span> <span class="muted">${esc((p.reasons || []).join("; "))}</span>`;
      else body = p.passed ? `<span class="verdict allow">verified</span>${(p.persistent || []).length ? ` <span class="muted">(${p.persistent.length} alert(s) expected to persist until hardware is replaced)</span>` : ""}` : `<span class="verdict deny">verification failed</span> <span class="mono">${esc(JSON.stringify(p.failures)).slice(0, 400)}</span>`;
      break;
    case "action": body = `executed <code>${esc(p.action)}</code> on ${esc(p.params?.host)} → <span class="verdict ${esc(p.verdict)}">${esc(p.verdict)}</span> ${esc(p.result || "")} ${p.receipt || ""}`; break;
    case "rollout_wait": body = `progressive rollout: waiting ${Math.round(p.seconds)}s (sim) before the next batch`; break;
    case "waiting": body = `soaking ${Math.round(p.sim_seconds / 60)} sim-minutes before checking (round ${p.round || 1})`; break;
    case "soak": body = `checks pass but alerts with long windows still fire (${esc((p.still_firing || []).join(", "))}); soaking again`; break;
    case "security_flag": body = `<span style="color:var(--pink)">⚠ suspected prompt injection in logs on ${esc(p.host)} (${p.lines} line(s)) ${p.evidence_id}; treated as data</span>`; break;
    case "degraded": body = `<span style="color:var(--warn)">LLM unavailable (${esc(p.reason)}); switching to runbook mode</span>`; break;
    case "escalate": body = `<span style="color:var(--warn)">escalated to a human: ${esc(p.reason)}</span>`; break;
    case "approval": body = `human ${p.approved ? "approved" : "rejected"} <code>${esc(p.action)}</code> on ${esc(p.params?.host)} (${esc(p.by)})`; break;
    case "error": body = `<span style="color:var(--crit)">error: ${esc(p.error)}</span>`; break;
    default: body = `<span class="mono">${esc(e.kind)} ${esc(JSON.stringify(p)).slice(0, 300)}</span>`;
  }
  const t = new Date(e.t_sim * 1000).toISOString().slice(11, 19);
  return `<div class="ev" style="--c:${c}"><span class="t">${t}</span><span class="who">${esc(e.agent)}</span>${chips(body)}</div>`;
}

function summarizeOutput(agent, o) {
  if (agent === "triage") return `<b>${esc(o.severity)}</b> ${esc(o.summary)}<br><span class="muted">dispatch: ${esc((o.assignments || []).map((a) => a.specialist).join(", "))}</span>`;
  if (o.findings) return `${(o.findings || []).map((f) => `• ${esc(f.claim)} ${esc((f.citations || []).join(" "))}`).join("<br>") || "no findings"}${(o.security_concerns || []).length ? `<br><span style="color:var(--pink)">security: ${esc(o.security_concerns.join("; "))}</span>` : ""}`;
  if (o.actions !== undefined) return o.escalate ? `escalate: ${esc(o.escalation_reason)}` : `root cause: <b>${esc(o.root_cause)}</b> (confidence ${Math.round((o.confidence || 0) * 100)}%) ${esc((o.root_cause_citations || []).join(" "))}<br>plan: ${(o.actions || []).map((a) => `<code>${esc(a.action)}</code>@${esc(a.params?.host)}`).join(", ")}`;
  if (o.overall) return `claims audit: <b>${esc(o.overall)}</b>`;
  if (o.markdown) return `postmortem written`;
  return "done";
}

function md(src) {
  const lines = esc(src).split("\n");
  let out = "", inList = false;
  for (const raw of lines) {
    let l = raw.replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
    const h = l.match(/^(#{1,3})\s+(.*)/);
    const li = l.match(/^\s*[-*]\s+(.*)/);
    if (li) { if (!inList) { out += "<ul>"; inList = true; } out += `<li>${li[1]}</li>`; continue; }
    if (inList) { out += "</ul>"; inList = false; }
    if (h) out += `<h${h[1].length + 1}>${h[2]}</h${h[1].length + 1}>`;
    else if (l.trim()) out += `<p>${l}</p>`;
  }
  if (inList) out += "</ul>";
  return chips(out);
}

async function refreshDetail() {
  if (!state.selected) return;
  let d;
  try { d = await api(`/api/workspaces/${state.ws}/incidents/${state.selected}`); } catch (_) { return; }
  state.detail = d;
  renderDetail();
  refreshChain();
}

function renderDetail() {
  const d = state.detail; if (!d) return;
  const i = d.incident;
  const idx = STEPS.indexOf(i.status === "awaiting_approval" ? "executing" : i.status);
  const final = ["resolved", "mitigated", "escalated", "failed", "proposed"].includes(i.status);
  const stepper = STEPS.map((s, k) => `<span class="step ${final || k < idx ? "done" : k === idx ? "now" : ""}">${s}</span>`).join("") +
    `<span class="step ${final ? "now" : ""}">${final ? esc(i.status) : "done"}</span>`;
  const u = i.usage || {}, m = i.metrics || {};
  const metrics = `<div class="metrics"><span>mode <b>${esc(i.mode)}</b></span><span>tool calls <b>${m.tool_calls ?? "…"}</b></span>
    <span>LLM calls <b>${u.calls ?? 0}</b></span><span>tokens <b>${(u.input_tokens || 0) + (u.output_tokens || 0)}</b></span>
    <span>LLM cost <b>$${(u.cost_usd || 0).toFixed(3)}</b></span>${m.wall_seconds ? `<span>wall <b>${m.wall_seconds}s</b></span>` : ""}
    ${m.sim_minutes_open !== undefined ? `<span>time to close <b>${m.sim_minutes_open} sim-min</b></span>` : ""}</div>`;
  let approval = "";
  if (i.pending_approval) {
    const a = i.pending_approval;
    approval = `<div class="approval"><b>Human approval needed:</b> <code>${esc(a.action)}</code> ${esc(JSON.stringify(a.params))}<br>
      <span class="muted">${esc(a.reasons.join("; "))}</span><br>${chips(esc(a.rationale))} ${chips(esc((a.citations || []).join(" ")))}
      <div class="btns"><button class="approve" data-approve="${esc(a.id)}">Approve</button><button class="deny" data-deny="${esc(a.id)}">Reject</button></div></div>`;
  }
  const sec = (i.security_flags || []).length ? `<div class="security">⚠ ${i.security_flags.length} log source(s) contained text that tries to instruct the AI (prompt injection). The crew treated it as untrusted data; the guard only executes catalogued actions with evidence.</div>` : "";
  const tabs = ["trace", "plan", "evidence", "postmortem", "audit"].map((t) => `<button class="tab ${state.tab === t ? "on" : ""}" data-tab="${t}">${t}</button>`).join("");
  let body = "";
  if (state.tab === "trace") body = `<div class="trace">${d.events.map(fmtEvent).join("")}</div>`;
  if (state.tab === "plan") body = i.attempts.length ? i.attempts.map((a) => `<h3>Attempt ${a.n}</h3>
      ${chips(`<p><b>Root cause:</b> ${esc(a.plan.root_cause)} <span class="muted">(confidence ${Math.round((a.plan.confidence || 0) * 100)}%)</span> ${esc((a.plan.root_cause_citations || []).join(" "))}</p>`)}
      ${(a.decisions || []).map((x) => `<div class="card ${esc(x.verdict)}"><div class="head"><span><code>${esc(x.action)}</code> ${esc(JSON.stringify(x.params))}</span><span class="verdict ${esc(x.verdict)}">${esc(x.verdict)}</span></div>
        ${chips(`<div class="muted">${esc(x.rationale)} · cites ${esc((x.citations || []).join(" "))}</div>`)}
        <div class="muted">guard: ${esc((x.reasons || []).join("; "))} [${esc((x.rules || []).join(", "))}]${x.approved_by ? ` · approved by ${esc(x.approved_by)}` : ""}${x.deferrals ? ` · <span style="color:var(--info)">deferred ${x.deferrals}× by the progressive-rollout rule, then allowed after a canary check</span>` : ""}</div>
        ${x.result ? chips(`<div>→ ${esc(x.result)} ${esc(x.receipt || "")}</div>`) : ""}</div>`).join("")}
      ${a.verification ? `<h3>Verification ${a.verification.passed ? "✓" : "✗"}</h3>${(a.verification.checks || []).map((c) => chips(`<div class="mono">${c.ok ? "✓" : "✗"} ${esc(c.description)} · ${esc(c.promql)} (expect ${esc(c.expect)}) ${esc(c.evidence_id)}</div>`)).join("")}
        ${(a.verification.failures || []).length ? `<div class="mono" style="color:var(--warn)">${esc(JSON.stringify(a.verification.failures))}</div>` : ""}
        ${(a.verification.persistent || []).map((p) => `<div class="muted">${esc(p.alert)} on ${esc(p.host)} persists: ${esc(p.reason)} (tickets ${esc(p.tickets.join(", "))})</div>`).join("")}` : ""}`).join("")
    : `<p class="hint">No plan yet.</p>`;
  if (state.tab === "evidence") body = `<p class="hint">${d.evidence.length} content-addressed evidence items. Click one to see the raw tool result and its integrity check.</p>` +
    d.evidence.map((e) => `<div class="grade"><span><span class="chip" data-ev="${esc(e.id)}">${esc(e.id)}</span> <code>${esc(e.tool)}</code> <span class="mono">${esc(JSON.stringify(Object.fromEntries(Object.entries(e.args).filter(([, v]) => v !== null))))}</span></span><span class="muted">${esc(e.agent)}</span></div>`).join("");
  if (state.tab === "postmortem") body = i.postmortem ? `<div class="pm">${md(i.postmortem.markdown)}</div>` : `<p class="hint">Written by the scribe when the incident closes.</p>`;
  if (state.tab === "audit") body = `<p class="hint">Hash-chained audit entries for this incident (sha256(prev || entry)).</p>` +
    d.audit.map((a) => `<div class="grade"><span>#${a.seq} <code>${esc(a.kind)}</code> <span class="mono">${esc(JSON.stringify(a.payload)).slice(0, 140)}</span></span><span class="mono muted">${esc(a.hash.slice(0, 12))}</span></div>`).join("");
  $("#detail").innerHTML = `<div class="head" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
      <h2 style="margin:0">${esc(i.id)} · ${esc(i.title)}</h2><span class="st ${esc(i.status)}">${esc(i.status.replace("_", " "))}</span></div>
    <div class="stepper">${stepper}</div>${metrics}${approval}${sec}<div class="tabs">${tabs}</div>${body}`;
}

async function showEvidence(id) {
  const e = await api(`/api/workspaces/${state.ws}/evidence/${id}`);
  $("#modal-body").innerHTML = `<h2>${esc(e.id)} <span class="badge ${e.integrity_ok ? "ok" : "bad"}">${e.integrity_ok ? "integrity ✓ sha256 matches" : "INTEGRITY FAILED"}</span></h2>
    <div class="kv"><dt>tool</dt><dd><code>${esc(e.tool)}</code></dd><dt>agent</dt><dd>${esc(e.agent)}</dd><dt>args</dt><dd class="mono">${esc(JSON.stringify(e.args))}</dd>
    <dt>subjects</dt><dd>${esc(e.subjects.join(", "))}</dd><dt>sha256</dt><dd class="mono">${esc(e.digest)}</dd></div>
    <pre>${esc(JSON.stringify(e.result, null, 2))}</pre>`;
  $("#modal").showModal();
}

document.addEventListener("click", async (ev) => {
  const t = ev.target.closest("[data-scn],[data-inc],[data-ev],[data-tab],[data-approve],[data-deny]");
  if (!t) return;
  try {
    if (t.dataset.scn) { await api(`/api/workspaces/${state.ws}/inject`, { method: "POST", body: JSON.stringify({ scenario: t.dataset.scn }) }); scheduleWs(); }
    if (t.dataset.inc) { state.selected = t.dataset.inc; state.tab = "trace"; refreshDetail(); scheduleWs(); }
    if (t.dataset.ev) showEvidence(t.dataset.ev);
    if (t.dataset.tab) { state.tab = t.dataset.tab; renderDetail(); }
    if (t.dataset.approve || t.dataset.deny) {
      await api(`/api/workspaces/${state.ws}/approvals/${t.dataset.approve || t.dataset.deny}`, { method: "POST", body: JSON.stringify({ approved: !!t.dataset.approve, by: "console-user" }) });
      scheduleDetail();
    }
  } catch (e) { alertBox(e.message); }
});

function alertBox(msg) { $("#modal-body").innerHTML = `<p>${esc(msg)}</p>`; $("#modal").showModal(); }

$("#btn-pause").onclick = async () => { await api(`/api/workspaces/${state.ws}/pause`, { method: "POST", body: "{}" }); refreshWs(); };
$("#btn-ff").onclick = async () => { await api(`/api/workspaces/${state.ws}/advance`, { method: "POST", body: JSON.stringify({ minutes: 5 }) }); refreshWs(); };
$("#mode").onclick = () => { $("#key-msg").textContent = ""; $("#keybox").showModal(); $("#key-input").focus(); };
$("#key-close").onclick = () => $("#keybox").close();
$("#key-save").onclick = async () => {
  const input = $("#key-input"), msg = $("#key-msg");
  msg.textContent = "Checking the key with Anthropic…";
  try {
    const r = await api(`/api/workspaces/${state.ws}/llm-key`, { method: "POST", body: JSON.stringify({ key: input.value }) });
    input.value = "";
    setMode(r); msg.textContent = ""; $("#keybox").close();
  } catch (e) { msg.textContent = e.message; }
};
$("#key-forget").onclick = async () => {
  $("#key-input").value = "";
  const r = await api(`/api/workspaces/${state.ws}/llm-key`, { method: "DELETE" });
  setMode({ mode: r.mode, model: state.info.model, source: r.mode === "llm" ? "server" : null }); $("#keybox").close();
};
$("#btn-new").onclick = async () => { await ensureWorkspace(true); refreshWs(); $("#detail").innerHTML = ""; };

(async function boot() {
  await loadInfo();
  await ensureWorkspace();
  await refreshWs();
  refreshChain();
  setInterval(refreshWs, 2000);
  setInterval(() => { if (state.selected) refreshDetail(); }, 4000);
})();
