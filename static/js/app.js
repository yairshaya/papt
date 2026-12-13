/* PAPT — Prisma Access CDSS Security Validation Platform */
"use strict";

const API = "";  // same origin
let catalog = {};

// ── Session state ─────────────────────────────────────────────────────────────
let session = { customer: "", tester: "Yair Shaya", label: "", startTime: null };

function _saveSession() {
  localStorage.setItem("papt_session", JSON.stringify({
    ...session, startTime: session.startTime ? session.startTime.toISOString() : null
  }));
}

function _updateSessionChip() {
  const chip = document.getElementById("sessionChip");
  const name = document.getElementById("sessionChipName");
  if (session.customer) {
    chip.style.display = "flex";
    name.textContent = session.customer + (session.label ? " — " + session.label : "");
  } else {
    chip.style.display = "none";
  }
}

function initSession() {
  // Auto-fill lobby date in label placeholder
  const lbl = document.getElementById("lobbyLabel");
  if (lbl) lbl.placeholder = `e.g. POV Demo — ${new Date().toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric"})}`;

  const saved = localStorage.getItem("papt_session");
  if (saved) {
    try {
      const s = JSON.parse(saved);
      if (s.customer) {
        session.customer = s.customer;
        session.tester = s.tester || "Yair Shaya";
        session.label = s.label || "";
        session.startTime = s.startTime ? new Date(s.startTime) : new Date();
        _updateSessionChip();
        // Restore persisted results
        const sr = localStorage.getItem("papt_results");
        if (sr) { try { results = JSON.parse(sr); } catch {} }
        init();
        return;
      }
    } catch {}
  }
  document.getElementById("lobbyOverlay").style.display = "flex";
  setTimeout(() => document.getElementById("lobbyCustomer").focus(), 100);
}

function startSession() {
  const customer = document.getElementById("lobbyCustomer").value.trim();
  const errEl = document.getElementById("lobbyError");
  if (!customer) { errEl.textContent = "Please enter a customer or organization name."; return; }
  errEl.textContent = "";
  session.customer = customer;
  session.tester = document.getElementById("lobbyTester").value.trim() || "Yair Shaya";
  session.label = document.getElementById("lobbyLabel").value.trim();
  session.startTime = new Date();
  _saveSession();
  _updateSessionChip();
  document.getElementById("lobbyOverlay").style.display = "none";
  init();
}

function newSession() {
  if (Object.keys(results).length > 0) {
    if (!confirm("Start a new session? Current results will be cleared.")) return;
  }
  results = {};
  localStorage.removeItem("papt_session");
  localStorage.removeItem("papt_results");
  session = { customer: "", tester: "Yair Shaya", label: "", startTime: null };
  _updateSessionChip();
  document.getElementById("btnReport").style.display = "none";
  document.getElementById("lobbyCustomer").value = "";
  document.getElementById("lobbyTester").value = "Yair Shaya";
  document.getElementById("lobbyLabel").value = "";
  document.getElementById("lobbyError").textContent = "";
  document.getElementById("lobbyOverlay").style.display = "flex";
  setTimeout(() => document.getElementById("lobbyCustomer").focus(), 100);
  renderEngines();
  updateSummary();
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    method: opts.method || "GET",
    headers: { "Content-Type": "application/json" },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}
let results = {};  // { testId: { status, details, response_html, ... } }
let running = new Set();

// ── Bootstrap ──────────────────────────────────────────────────────────────

async function init() {
  try {
    const res = await fetch(`${API}/api/catalog`);
    catalog = await res.json();
    renderEngines();
    document.getElementById("summaryBar").style.display = "flex";
    updateSummary();
  } catch (err) {
    document.getElementById("enginesGrid").innerHTML =
      `<div class="loading-state" style="color:#EF4444">Failed to load catalog: ${err.message}</div>`;
  }
}

// ── Render engines grid ─────────────────────────────────────────────────────

function renderEngines() {
  const grid = document.getElementById("enginesGrid");
  grid.innerHTML = "";

  for (const [engineId, engine] of Object.entries(catalog)) {
    const card = createEngineCard(engineId, engine);
    grid.appendChild(card);
  }
}

function createEngineCard(engineId, engine) {
  const card = document.createElement("div");
  card.className = "engine-card";
  card.dataset.engine = engineId;
  card.id = `engine-${engineId}`;

  card.innerHTML = `
    <div class="engine-header">
      <div class="engine-title-row">
        <div class="engine-icon" style="background:${engine.color}22; color:${engine.color}">
          ${engine.icon}
        </div>
        <div>
          <div class="engine-name" style="color:${engine.color}">${engine.label}</div>
          <div class="engine-desc">${engine.description}</div>
        </div>
      </div>
      <div class="engine-actions">
        <span class="engine-status-badge" id="badge-${engineId}">0/${engine.tests.length}</span>
        <button class="btn-run-engine" id="run-engine-${engineId}"
                onclick="runEngine('${engineId}')">▶ Run All</button>
      </div>
    </div>
    <div class="tests-list" id="tests-${engineId}">
      ${engine.tests.map(t => createTestItemHTML(t, engineId, engine.color)).join("")}
    </div>
  `;
  return card;
}

function createTestItemHTML(test, engineId, color) {
  return `
    <div class="test-item" id="item-${test.id}"
         onclick="showResult('${test.id}')">
      <div class="test-status-indicator PENDING" id="indicator-${test.id}"></div>
      <div class="test-info">
        <div class="test-name">${test.name || test.id}</div>
        <div class="test-desc">${test.description || ""}</div>
      </div>
      <div class="test-right">
        <span class="test-badge PENDING" id="badge-test-${test.id}">PENDING</span>
        <span class="test-duration" id="dur-${test.id}"></span>
        <button class="btn-run-test" id="btn-${test.id}"
                onclick="event.stopPropagation(); runSingleTest('${engineId}', '${test.id}')"
                title="Run this test">▶</button>
      </div>
    </div>
  `;
}

// ── Run engine (SSE streaming) ──────────────────────────────────────────────

async function runEngine(engineId) {
  const btn = document.getElementById(`run-engine-${engineId}`);
  if (btn.classList.contains("running")) return;

  btn.classList.add("running");
  btn.textContent = "⏳ Running...";

  // Mark all tests in this engine as running
  const engine = catalog[engineId];
  for (const t of engine.tests) {
    setTestStatus(t.id, "RUNNING");
  }

  try {
    const res = await fetch(`${API}/api/run-engine/${engineId}`, { method: "POST" });
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop();
      for (const line of lines) {
        if (line.startsWith("data: ")) {
          const json = line.slice(6).trim();
          if (!json) continue;
          try {
            const data = JSON.parse(json);
            if (data.done) break;
            handleTestResult(data);
          } catch {}
        }
      }
    }
  } catch (err) {
    console.error("Engine run error:", err);
  }

  btn.classList.remove("running");
  btn.textContent = "▶ Run All";
  updateEngineBadge(engineId);
  updateSummary();
}

// ── Run single test ─────────────────────────────────────────────────────────

async function runSingleTest(engineId, testId) {
  const btn = document.getElementById(`btn-${testId}`);
  if (btn.classList.contains("running")) return;

  btn.classList.add("running");
  btn.textContent = "⏳";
  setTestStatus(testId, "RUNNING");
  running.add(testId);
  updateSummary();

  try {
    const res = await fetch(`${API}/api/run/${engineId}/${testId}`, { method: "POST" });
    const data = await res.json();
    handleTestResult(data);
  } catch (err) {
    setTestStatus(testId, "ERROR");
    results[testId] = { status: "ERROR", details: err.message };
  }

  btn.classList.remove("running");
  btn.textContent = "▶";
  running.delete(testId);
  updateEngineBadge(engineId);
  updateSummary();
}

// ── Handle a test result ─────────────────────────────────────────────────────

function handleTestResult(data) {
  if (!data.test_id) return;
  data._ts = Date.now();
  results[data.test_id] = data;
  setTestStatus(data.test_id, data.status, data.duration_ms);
  running.delete(data.test_id);
  updateSummary();
  // Persist results to localStorage
  try { localStorage.setItem("papt_results", JSON.stringify(results)); } catch {}
}

function setTestStatus(testId, status, durationMs) {
  const indicator = document.getElementById(`indicator-${testId}`);
  const badge = document.getElementById(`badge-test-${testId}`);
  const dur = document.getElementById(`dur-${testId}`);

  if (indicator) {
    indicator.className = `test-status-indicator ${status}`;
  }
  if (badge) {
    badge.className = `test-badge ${status}`;
    badge.textContent = status === "RUNNING" ? "⏳" : status.replace("_", " ");
  }
  if (dur && durationMs) {
    dur.textContent = durationMs < 1000 ? `${durationMs}ms` : `${(durationMs/1000).toFixed(1)}s`;
  }
}

// ── Update engine badge ──────────────────────────────────────────────────────

function updateEngineBadge(engineId) {
  const engine = catalog[engineId];
  if (!engine) return;

  let blocked = 0, failed = 0;
  for (const t of engine.tests) {
    const r = results[t.id];
    if (!r) continue;
    if (r.status === "BLOCKED") blocked++;
    if (r.status === "NOT_BLOCKED") failed++;
  }

  const badge = document.getElementById(`badge-${engineId}`);
  if (!badge) return;

  const total = engine.tests.length;
  const done = engine.tests.filter(t => results[t.id]?.status).length;

  badge.textContent = `${blocked}/${done} blocked`;
  badge.className = `engine-status-badge ${
    done === 0 ? "" :
    failed === 0 ? "all-blocked" :
    "has-failures"
  }`;
}

// updateSummary moved to bottom of file (with Prisma status check)

// ── Run All ──────────────────────────────────────────────────────────────────

document.getElementById("btnRunAll").addEventListener("click", async () => {
  const btn = document.getElementById("btnRunAll");
  if (btn.classList.contains("running")) return;
  btn.classList.add("running");
  btn.innerHTML = "⏳ Running all tests...";

  for (const engineId of Object.keys(catalog)) {
    await runEngine(engineId);
  }

  btn.classList.remove("running");
  btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg> Run All Tests`;
});

// ── Result modal ─────────────────────────────────────────────────────────────

// Tab switching inside the RESULT modal
document.getElementById("responseModal").addEventListener("click", (e) => {
  const btn = e.target.closest(".modal-tab[data-tab]");
  if (!btn) return;
  const modal = document.getElementById("responseModal");
  modal.querySelectorAll(".modal-tab").forEach(b => b.classList.remove("active"));
  modal.querySelectorAll(".tab-panel").forEach(p => p.classList.add("hidden"));
  btn.classList.add("active");
  const panel = modal.querySelector(`#tab-${btn.dataset.tab}`);
  if (panel) panel.classList.remove("hidden");
  e.stopPropagation();
});

function esc(s) { return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }

function renderTrafficView(data) {
  const req = data.request_capture || {};
  const statusColor = data.status === "BLOCKED" ? "blocked" : data.status === "NOT_BLOCKED" ? "not-blocked" : "unknown";
  const statusIcon = data.status === "BLOCKED" ? "🛑 BLOCKED by Prisma" : data.status === "NOT_BLOCKED" ? "⚠️ NOT BLOCKED" : "⚪ UNKNOWN";

  // Full URL reconstruction
  const fullUrl = req.url || (req.host ? `http://${req.host}${req.path||"/"}` : "");
  const resolvedIps = data.resolved_ips?.length ? data.resolved_ips.join(", ") : (req.resolved_ips?.length ? req.resolved_ips.join(", ") : "");

  // Build request section
  let reqLines = "";
  // Show full URL prominently first
  if (fullUrl) reqLines += `<span class="tc-muted">▶ Full URL:</span> <span class="tc-url" style="font-size:13px;font-weight:700">${esc(fullUrl)}</span>\n`;
  if (resolvedIps) reqLines += `<span class="tc-muted">▶ Server IP:</span> <span class="tc-url">${esc(resolvedIps)}</span>\n`;
  reqLines += `\n`;
  reqLines += `<span class="tc-key">${esc(req.method||"GET")}</span> <span class="tc-url">${esc(req.path||"/")}</span> <span class="tc-muted">HTTP/1.1</span>\n`;
  reqLines += `<span class="tc-key">Host:</span> <span class="tc-url">${esc(req.host||req.url||"")}</span>\n`;
  for (const [k, v] of Object.entries(req.headers||{})) {
    if (k.toLowerCase() === "host") continue;
    reqLines += `<span class="tc-key">${esc(k)}:</span> <span class="tc-val">${esc(v)}</span>\n`;
  }
  if (req.dns_query) {
    reqLines += `\n<span class="tc-muted">── DNS Query ──</span>\n`;
    reqLines += `<span class="tc-key">Query:</span> <span class="tc-url">${esc(req.dns_query)}</span>\n`;
    if (req.resolved_ips?.length) reqLines += `<span class="tc-key">Resolved:</span> <span class="tc-val">${esc(req.resolved_ips.join(", "))}</span>\n`;
  }
  if (req.body) {
    reqLines += `\n<span class="tc-muted">── Request Body (${req.body_size||0} bytes) ──</span>\n`;
    reqLines += `<span class="tc-body">${esc(req.body.substring(0,800))}${req.body.length>800?"…":""}</span>\n`;
  }

  // Build response section
  const respHeaders = data.response_headers || {};
  let respLines = "";
  if (data.response_code) {
    respLines += `<span class="tc-key">HTTP/1.1</span> <span class="tc-url">${esc(data.response_code)}</span>\n`;
    for (const [k,v] of Object.entries(respHeaders).slice(0,12)) {
      respLines += `<span class="tc-key">${esc(k)}:</span> <span class="tc-val">${esc(String(v).substring(0,120))}</span>\n`;
    }
    if (data.response_html) {
      const bodyLen = data.response_html.length;
      respLines += `\n<span class="tc-muted">── Response Body (${bodyLen.toLocaleString()} bytes) ──</span>\n`;
      respLines += `<span class="tc-muted">[see Block Response tab for rendered view]</span>\n`;
      const textPreview = data.response_html.replace(/<[^>]*>/g,"").replace(/\s+/g," ").trim().substring(0,300);
      if (textPreview) respLines += `<span class="tc-val">${esc(textPreview)}…</span>\n`;
    }
  } else {
    respLines = `<span class="tc-muted">${esc(data.details || "No response received")}</span>`;
  }

  return `
    <div class="traffic-block">
      <div class="traffic-label">
        <span class="tl-method">${esc(req.method||"GET")}</span>
        <span style="color:var(--cyan)">${esc(req.host||"")}</span>
        <span class="tc-muted" style="font-size:11px">${esc(req.path||"")}</span>
        <span class="tl-status ${statusColor}" style="font-size:11px">${statusIcon}</span>
      </div>
      <div class="traffic-code">${reqLines}</div>
    </div>
    <div class="traffic-block">
      <div class="traffic-label" style="justify-content:space-between">
        <span>RESPONSE FROM ${data.status==="BLOCKED"?"PRISMA PROXY":"TARGET SERVER"}</span>
        ${data.response_code ? `<span>HTTP ${esc(data.response_code)}</span>` : ""}
      </div>
      <div class="traffic-code">${respLines}</div>
    </div>
    <div style="font-size:11px;color:var(--text-muted);padding:4px 2px">
      Duration: ${data.duration_ms||0}ms · ${data.final_url ? "Final URL: " + esc(data.final_url) : ""}
    </div>
  `;
}

function showResult(testId) {
  const data = results[testId];
  if (!data) return;

  let testMeta = null;
  for (const [engineId, engine] of Object.entries(catalog)) {
    const t = engine.tests.find(x => x.id === testId);
    if (t) { testMeta = { ...t, engineLabel: engine.label, engineColor: engine.color }; break; }
  }

  // Modal title
  document.getElementById("modalTitle").innerHTML = `
    <span style="color:${testMeta?.engineColor||"var(--cyan)"}">
      ${esc(testMeta?.engineLabel||data.engine)}
    </span>
    &nbsp;→&nbsp;
    <span class="meta-value ${data.status}" style="font-size:15px">
      ${esc(data.test_name||testId)}
    </span>
  `;

  // Status bar
  const statusEmoji = {BLOCKED:"✅",NOT_BLOCKED:"❌",UNKNOWN:"⚪",ERROR:"⚠️",LIKELY_BLOCKED:"🟣"}[data.status]||"❓";
  const statusLabel = {BLOCKED:"BLOCKED",NOT_BLOCKED:"NOT BLOCKED",UNKNOWN:"UNKNOWN",ERROR:"ERROR",LIKELY_BLOCKED:"LIKELY BLOCKED"}[data.status]||data.status;
  const confColor = {HIGH:"var(--blocked)",MEDIUM:"var(--running)",LOW:"var(--text-muted)"}[data.confidence]||"var(--text-muted)";
  document.getElementById("resultMeta").innerHTML = `
    <div class="meta-item">
      <div class="meta-label">Verdict</div>
      <div class="meta-value ${data.status}" style="font-size:17px">${statusEmoji} ${statusLabel}</div>
    </div>
    <div class="meta-item">
      <div class="meta-label">Confidence</div>
      <div class="meta-value" style="color:${confColor};font-size:15px">${data.confidence||"LOW"}</div>
    </div>
    <div class="meta-item">
      <div class="meta-label">HTTP Status</div>
      <div class="meta-value">${data.response_code||"—"}</div>
    </div>
    <div class="meta-item">
      <div class="meta-label">Duration</div>
      <div class="meta-value">${data.duration_ms?(data.duration_ms<1000?data.duration_ms+"ms":(data.duration_ms/1000).toFixed(1)+"s"):"—"}</div>
    </div>
    ${data.severity?`<div class="meta-item"><div class="meta-label">Severity</div><div><span class="severity-badge severity-${data.severity}">${data.severity}</span></div></div>`:""}
  `;

  // ── Tab 1: Attack Brief ────────────────────────────────────────────────
  document.getElementById("attackBrief").innerHTML = `
    <div class="brief-block">
      <h4>What This Test Does</h4>
      <p>${esc(data.description || testMeta?.description || "No description available.")}</p>
    </div>
    ${data.attack_detail ? `
    <div class="brief-block">
      <h4>How The Attack Works</h4>
      <p>${esc(data.attack_detail)}</p>
    </div>` : ""}
    ${data.attacker_goal ? `
    <div class="brief-block goal">
      <h4>⚠️ What The Attacker Gains If NOT Blocked</h4>
      <p>${esc(data.attacker_goal)}</p>
    </div>` : ""}
    ${data.what_prisma_does ? `
    <div class="brief-block defense">
      <h4>✅ What Prisma Access Does To Stop It</h4>
      <p>${esc(data.what_prisma_does)}</p>
    </div>` : ""}
    ${data.mitre_id ? (() => {
      // Build MITRE ATT&CK URL: T1071.004 → /techniques/T1071/004/
      const parts = data.mitre_id.replace("T","").split(".");
      const mitreUrl = parts.length > 1
        ? `https://attack.mitre.org/techniques/T${parts[0]}/${parts[1].padStart(3,"0")}/`
        : `https://attack.mitre.org/techniques/${data.mitre_id}/`;
      return `
    <div class="brief-mitre">
      <a href="${mitreUrl}" target="_blank" rel="noopener" class="mitre-pill" style="text-decoration:none" title="View on MITRE ATT&amp;CK">${esc(data.mitre_id)} ↗</a>
      <span style="font-size:13px">${esc(data.mitre_name||"")}</span>
      <a href="${mitreUrl}" target="_blank" rel="noopener" style="font-size:11px;color:var(--dim);margin-left:auto" title="Open MITRE ATT&amp;CK">mitre.org ↗</a>
    </div>`;
    })() : ""}
    <div style="font-size:12px;color:var(--text-muted);margin-top:4px">${esc(data.details||"")}</div>
  `;

  // ── Tab 2: Traffic Inspector ───────────────────────────────────────────
  document.getElementById("trafficView").innerHTML = renderTrafficView(data);

  // ── Tab 3: Block Response ──────────────────────────────────────────────
  const iframe = document.getElementById("responseIframe");
  const iframeContainer = document.querySelector(".iframe-container");
  if (data.response_html && data.response_html.length > 50) {
    iframe.srcdoc = data.response_html;
    iframe.style.display = "block";
    iframeContainer.querySelectorAll(".iframe-no-content").forEach(e=>e.remove());
  } else {
    iframe.style.display = "none";
    let nc = iframeContainer.querySelector(".iframe-no-content");
    if (!nc) { nc = document.createElement("div"); nc.className="iframe-no-content"; iframeContainer.appendChild(nc); }
    nc.textContent = data.status==="BLOCKED"
      ? "🚫 Blocked at network level — no HTML response body was received"
      : "⚪ No response body captured";
  }
  document.getElementById("detectMethod").innerHTML =
    data.evidence?.detection_method
      ? `Detection method: <strong>${esc(data.evidence.detection_method)}</strong>${data.evidence.engine?" | Engine: "+esc(data.evidence.engine):""}`
      : "";

  // ── Tab 4: Prisma Logs Guide ───────────────────────────────────────────
  document.getElementById("logGuide").innerHTML = `
    <div class="log-step">
      <div class="log-step-num">1</div>
      <div class="log-step-text">
        Open Prisma Access management console and navigate to:<br>
        <div class="log-path">${esc(data.log_location||"Monitor > Threat")}</div>
      </div>
    </div>
    <div class="log-step">
      <div class="log-step-num">2</div>
      <div class="log-step-text">
        Filter by time window (last 5 minutes) and look for threat name:<br>
        <span class="threat-pill">${esc(data.expected_threat_name||"See log")}</span>
      </div>
    </div>
    <div class="log-step">
      <div class="log-step-num">3</div>
      <div class="log-step-text">
        You should see: source IP (your device), destination (${esc((data.request_capture?.host)||"target")}), action: <strong>block</strong>
      </div>
    </div>
    ${data.evidence?.threat_name ? `
    <div class="log-step">
      <div class="log-step-num">4</div>
      <div class="log-step-text">
        Prisma reported threat name: <span class="threat-pill">${esc(data.evidence.threat_name)}</span>
        ${data.evidence.url_category ? `· Category: <strong>${esc(data.evidence.url_category)}</strong>` : ""}
      </div>
    </div>` : ""}
  `;

  // Reset to first tab (Attack Brief)
  document.querySelectorAll("#responseModal .modal-tab").forEach((b,i) => b.classList.toggle("active",i===0));
  document.querySelectorAll("#responseModal .tab-panel").forEach((p,i) => p.classList.toggle("hidden",i!==0));
  document.getElementById("responseModal").style.display = "flex";
}

document.getElementById("modalClose").addEventListener("click", () => {
  document.getElementById("responseModal").style.display = "none";
});
document.getElementById("responseModal").addEventListener("click", (e) => {
  if (e.target === document.getElementById("responseModal")) {
    document.getElementById("responseModal").style.display = "none";
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") document.getElementById("responseModal").style.display = "none";
});

// ── Settings modal ────────────────────────────────────────────────────────────

async function loadSettings() {
  try {
    const cfg = await fetch(`${API}/api/config`).then(r => r.json());
    document.getElementById("cfgSignature").value = cfg.block_page_signature || "";
    document.getElementById("cfgSinkhole").value = cfg.sinkhole_ip || "72.5.65.111";
    document.getElementById("cfgTenant").value = cfg.tenant_name || "";
  } catch (err) {
    console.error("Failed to load config:", err);
  }
}

document.getElementById("btnSettings").addEventListener("click", () => {
  loadSettings();
  document.getElementById("settingsModal").style.display = "flex";
});
document.getElementById("settingsClose").addEventListener("click", () => {
  document.getElementById("settingsModal").style.display = "none";
});
document.getElementById("settingsModal").addEventListener("click", (e) => {
  if (e.target === document.getElementById("settingsModal"))
    document.getElementById("settingsModal").style.display = "none";
});

document.getElementById("cfgSave").addEventListener("click", async () => {
  const status = document.getElementById("cfgStatus");
  status.textContent = "Saving...";
  try {
    await api("/api/config", { method: "POST", body: {
      block_page_signature: document.getElementById("cfgSignature").value.trim(),
      sinkhole_ip: document.getElementById("cfgSinkhole").value.trim() || "72.5.65.111",
      tenant_name: document.getElementById("cfgTenant").value.trim(),
      setup_done: true,
    }});
    status.textContent = "✅ Saved!";
    setTimeout(() => { status.textContent = ""; }, 3000);
    // Re-check Prisma status with new config
    checkPrismaStatus();
  } catch (err) {
    status.textContent = "❌ " + err.message;
  }
});

document.getElementById("cfgTestDetect").addEventListener("click", async () => {
  const btn = document.getElementById("cfgTestDetect");
  const resultDiv = document.getElementById("cfgDetectResult");
  btn.textContent = "Testing...";
  btn.disabled = true;
  resultDiv.style.display = "none";

  // Save first, then test
  try {
    await api("/api/config", { method: "POST", body: {
      block_page_signature: document.getElementById("cfgSignature").value.trim(),
      sinkhole_ip: document.getElementById("cfgSinkhole").value.trim() || "72.5.65.111",
      tenant_name: document.getElementById("cfgTenant").value.trim(),
      setup_done: true,
    }});
    const r = await fetch(`${API}/api/config/test-detection`, { method: "POST" }).then(x => x.json());
    resultDiv.style.display = "block";
    resultDiv.className = `detect-result ${r.verdict === "BLOCKED" ? "success" : "warning"}`;
    const sigLine = r.signature_configured
      ? (r.signature_detected ? "✅ Custom signature DETECTED in block page" : "⚠️ Custom signature NOT found — check the exact text matches")
      : "⚪ No custom signature configured — using PA heuristics only";
    resultDiv.innerHTML = `
      <div style="font-size:14px;font-weight:700;margin-bottom:8px">
        ${r.verdict === "BLOCKED" ? "✅ Detection working!" : "⚠️ Block not detected"}
      </div>
      <div>${sigLine}</div>
      <div style="margin-top:6px;color:var(--text-muted)">${r.suggestion}</div>
      ${r.response_html ? `
        <div style="margin-top:10px;font-size:11px;color:var(--text-muted);margin-bottom:4px">Block page preview:</div>
        <div style="background:#fff;border-radius:5px;height:120px;overflow:hidden">
          <iframe srcdoc="${r.response_html.replace(/"/g,'&quot;')}" sandbox="allow-same-origin" style="width:100%;height:100%;border:none"></iframe>
        </div>` : ""}
    `;
  } catch (err) {
    resultDiv.style.display = "block";
    resultDiv.className = "detect-result warning";
    resultDiv.textContent = "Error: " + err.message;
  }
  btn.textContent = "Test Detection";
  btn.disabled = false;
});

// ── Prisma status check ───────────────────────────────────────────────────────

async function checkPrismaStatus() {
  const banner = document.getElementById("prismaBanner");
  const text = document.getElementById("bannerText");
  banner.className = "prisma-banner";
  text.innerHTML = '<span class="banner-spinner"></span> Checking Prisma Access status...';

  try {
    const res = await fetch(`${API}/api/prisma-status`);
    const data = await res.json();

    const sigTag = data.signature_configured
      ? `<span style="color:var(--blocked);margin-left:10px">✅ Signature configured</span>`
      : `<span style="color:var(--running);margin-left:10px">⚠️ No signature — click ⚙️ to add one for 100% accurate detection</span>`;
    if (data.prisma_active) {
      banner.className = "prisma-banner active";
      text.innerHTML = `✅ <strong>Prisma Access ACTIVE</strong> — block page confirmed (${data.confidence} confidence).${sigTag}`;
    } else if (!data.has_internet) {
      banner.className = "prisma-banner inactive";
      text.innerHTML = `🔴 <strong>No internet connectivity</strong> — Cannot reach external test targets. Check network connection.`;
    } else {
      banner.className = "prisma-banner inactive";
      text.innerHTML = `⚠️ <strong>Prisma Access NOT detected</strong> — Connect GlobalProtect to Prisma Access first. Without it, tests will show NOT_BLOCKED/UNKNOWN (expected baseline). ${data.details}`;
    }
  } catch (err) {
    banner.className = "prisma-banner inactive";
    text.innerHTML = `⚠️ Could not check Prisma status: ${err.message}`;
  }
}

// ── Update summary with new statuses ──────────────────────────────────────────

function updateSummary() {
  let blocked = 0, notBlocked = 0, likelyBlocked = 0, unknown = 0, errors = 0, r = running.size;
  for (const data of Object.values(results)) {
    if (data.status === "BLOCKED") blocked++;
    else if (data.status === "NOT_BLOCKED") notBlocked++;
    else if (data.status === "LIKELY_BLOCKED") likelyBlocked++;
    else if (data.status === "UNKNOWN") unknown++;
    else if (data.status === "ERROR") errors++;
  }
  document.getElementById("countBlocked").textContent = blocked;
  document.getElementById("countNotBlocked").textContent = notBlocked;
  const lb = document.getElementById("countLikelyBlocked");
  if (lb) lb.textContent = likelyBlocked;
  const unk = document.getElementById("countUnknown");
  if (unk) unk.textContent = unknown;
  document.getElementById("countRunning").textContent = r;
  document.getElementById("countError").textContent = errors;

  const total = blocked + notBlocked + likelyBlocked;
  const scoreEl = document.getElementById("scoreValue");
  if (total > 0) {
    const pct = Math.round(((blocked + likelyBlocked * 0.5) / total) * 100);
    scoreEl.textContent = `${pct}%`;
    scoreEl.style.color = pct >= 90 ? "var(--blocked)" : pct >= 60 ? "var(--running)" : "var(--not-blocked)";
  } else {
    scoreEl.textContent = "—";
    scoreEl.style.color = "var(--cyan)";
  }
  // Show Report button once we have at least some completed results
  const doneCount = Object.values(results).filter(r => r.status && r.status !== "RUNNING").length;
  const btnRpt = document.getElementById("btnReport");
  if (btnRpt) btnRpt.style.display = doneCount >= 1 ? "flex" : "none";
}

// ── PAPT server connection check ─────────────────────────────────────────────

async function loadVersion() {
  try {
    const d = await fetch("/api/health").then(r => r.json());
    const el = document.getElementById("footerVersion");
    if (el) el.innerHTML = `PAPT &nbsp;<span style="font-family:var(--mono);font-size:11px;color:var(--cyan)">${d.version}</span>`;
  } catch {}
}

async function checkPaptServer() {
  const el = document.getElementById("paptServerStatus");
  if (!el) return;
  try {
    // Use backend proxy to avoid CORS — backend talks to papt.shop:8080 server-side
    const data = await fetch("/api/papt-server-status").then(r => r.json());
    if (data.reachable) {
      el.innerHTML = `<span style="color:var(--blocked)">✅ ${data.server} connected</span>`
        + ` · C2 checkins: <strong>${data.total_c2_checkins||0}</strong>`
        + ` · DNS events: <strong>${data.total_dns_events||0}</strong>`;
    } else {
      el.innerHTML = `<span style="color:var(--running)">⚠️ ${data.server} not reachable — deploy papt-server on AWS first</span>`;
    }
  } catch {
    el.innerHTML = `<span style="color:var(--running)">⚠️ Could not reach papt.shop</span>`;
  }
}

// ── Report generation ─────────────────────────────────────────────────────────

function generateReport() {
  const doc = document.getElementById("reportDoc");
  const now = new Date();
  const dateStr = now.toLocaleDateString("en-GB", { weekday:"long", year:"numeric", month:"long", day:"numeric" });
  const timeStr = now.toLocaleTimeString("en-GB", { hour:"2-digit", minute:"2-digit" });

  // Gather stats
  const allResults = Object.values(results);
  const done = allResults.filter(r => r.status && r.status !== "RUNNING");
  const blocked = done.filter(r => r.status === "BLOCKED");
  const likelyBlocked = done.filter(r => r.status === "LIKELY_BLOCKED");
  const notBlocked = done.filter(r => r.status === "NOT_BLOCKED");
  const unknown = done.filter(r => r.status === "UNKNOWN" || r.status === "ERROR");
  const totalDone = done.length;
  const pct = totalDone > 0 ? Math.round(((blocked.length + likelyBlocked.length * 0.5) / totalDone) * 100) : 0;
  const scoreColor = pct >= 90 ? "#22C55E" : pct >= 60 ? "#F59E0B" : "#EF4444";

  // Per-engine stats
  const engineRows = Object.entries(catalog).map(([eid, eng]) => {
    const tests = eng.tests;
    const ran = tests.filter(t => results[t.id] && results[t.id].status !== "RUNNING");
    const bl  = ran.filter(t => results[t.id].status === "BLOCKED");
    const lb  = ran.filter(t => results[t.id].status === "LIKELY_BLOCKED");
    const nb  = ran.filter(t => results[t.id].status === "NOT_BLOCKED");
    const epct = ran.length > 0 ? Math.round(((bl.length + lb.length*0.5)/ran.length)*100) : null;
    const ec = epct === null ? "#64748B" : epct >= 90 ? "#22C55E" : epct >= 60 ? "#F59E0B" : "#EF4444";
    return { eid, eng, tests, ran, bl, lb, nb, epct, ec };
  }).filter(e => e.ran.length > 0);

  // Collect MITRE IDs from blocked tests
  const mitreCovered = new Set();
  blocked.forEach(r => { if (r.mitre_id) mitreCovered.add(r.mitre_id); });
  likelyBlocked.forEach(r => { if (r.mitre_id) mitreCovered.add(r.mitre_id); });

  // Find test meta
  const testMeta = {};
  Object.entries(catalog).forEach(([eid, eng]) => {
    eng.tests.forEach(t => { testMeta[t.id] = { ...t, engineLabel: eng.label, engineColor: eng.color, engineIcon: eng.icon }; });
  });

  const verdictBadge = (s) => {
    const map = { BLOCKED:"#22C55E", LIKELY_BLOCKED:"#A78BFA", NOT_BLOCKED:"#EF4444", UNKNOWN:"#64748B", ERROR:"#64748B" };
    const lbl = { BLOCKED:"BLOCKED", LIKELY_BLOCKED:"LIKELY BLOCKED", NOT_BLOCKED:"NOT BLOCKED", UNKNOWN:"UNKNOWN", ERROR:"ERROR" };
    return `<span style="background:${map[s]||"#64748B"}20;color:${map[s]||"#64748B"};border:1px solid ${map[s]||"#64748B"}40;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;white-space:nowrap">${lbl[s]||s}</span>`;
  };

  const sevBadge = (s) => {
    const map = { CRITICAL:"#EF4444", HIGH:"#F59E0B", MEDIUM:"#A78BFA", LOW:"#64748B" };
    return s ? `<span style="color:${map[s]||"#94A3B8"};font-size:11px;font-weight:600">${s}</span>` : "";
  };

  const barPct = (p) => `<div style="background:#E2E8F0;border-radius:3px;height:8px;width:100%;margin-top:4px"><div style="background:${p>=90?"#22C55E":p>=60?"#F59E0B":"#EF4444"};height:8px;border-radius:3px;width:${p}%"></div></div>`;

  const toolbar = document.getElementById("reportToolbarMeta");
  if (toolbar) toolbar.textContent = `${session.customer} · ${dateStr}`;

  doc.innerHTML = `
    <div class="rpt-page">
      <!-- Header -->
      <div class="rpt-header">
        <div class="rpt-header-left">
          <svg width="44" height="44" viewBox="0 0 36 36" fill="none">
            <circle cx="18" cy="18" r="18" fill="#00C1D4" opacity="0.2"/>
            <path d="M18 6C11.373 6 6 11.373 6 18C6 24.627 11.373 30 18 30C24.627 30 30 24.627 30 18C30 11.373 24.627 6 18 6Z" fill="#00C1D4" opacity="0.5"/>
            <path d="M18 10C13.582 10 10 13.582 10 18C10 22.418 13.582 26 18 26C22.418 26 26 22.418 26 18C26 13.582 22.418 10 18 10Z" fill="#00C1D4"/>
            <path d="M15 15L21 18L15 21V15Z" fill="#003366"/>
          </svg>
          <div>
            <div style="font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:#00C1D4;font-weight:600">Palo Alto Networks · Prisma SASE</div>
            <div style="font-size:20px;font-weight:700;color:#003366;margin-top:2px">CDSS Security Validation Report</div>
          </div>
        </div>
        <div class="rpt-header-right">
          <div class="rpt-meta-row"><span class="rpt-meta-lbl">Customer</span><span class="rpt-meta-val">${esc(session.customer)}</span></div>
          ${session.label ? `<div class="rpt-meta-row"><span class="rpt-meta-lbl">Session</span><span class="rpt-meta-val">${esc(session.label)}</span></div>` : ""}
          <div class="rpt-meta-row"><span class="rpt-meta-lbl">Date</span><span class="rpt-meta-val">${dateStr}, ${timeStr}</span></div>
          <div class="rpt-meta-row"><span class="rpt-meta-lbl">Conducted by</span><span class="rpt-meta-val">${esc(session.tester)} · Palo Alto Networks SE</span></div>
        </div>
      </div>

      <!-- Score row -->
      <div class="rpt-score-row">
        <div class="rpt-score-circle" style="border-color:${scoreColor}">
          <div class="rpt-score-num" style="color:${scoreColor}">${pct}%</div>
          <div class="rpt-score-lbl">Security Score</div>
        </div>
        <div class="rpt-kpis">
          <div class="rpt-kpi"><div class="rpt-kpi-num" style="color:#22C55E">${blocked.length + likelyBlocked.length}</div><div class="rpt-kpi-lbl">Attacks Blocked</div></div>
          <div class="rpt-kpi"><div class="rpt-kpi-num" style="color:#EF4444">${notBlocked.length}</div><div class="rpt-kpi-lbl">Not Blocked</div></div>
          <div class="rpt-kpi"><div class="rpt-kpi-num" style="color:#64748B">${unknown.length}</div><div class="rpt-kpi-lbl">Inconclusive</div></div>
          <div class="rpt-kpi"><div class="rpt-kpi-num" style="color:#003366">${totalDone}</div><div class="rpt-kpi-lbl">Tests Run</div></div>
          <div class="rpt-kpi"><div class="rpt-kpi-num" style="color:#003366">${engineRows.length}</div><div class="rpt-kpi-lbl">Engines Tested</div></div>
          <div class="rpt-kpi"><div class="rpt-kpi-num" style="color:#00C1D4">${mitreCovered.size}</div><div class="rpt-kpi-lbl">MITRE Techniques</div></div>
        </div>
      </div>

      <!-- Narrative -->
      <div class="rpt-narrative">
        On <strong>${dateStr}</strong>, Palo Alto Networks SE <strong>${esc(session.tester)}</strong> conducted a live Prisma Access CDSS security validation for <strong>${esc(session.customer)}</strong>.
        Real attack traffic was sent from an endpoint protected by Prisma Access GlobalProtect, testing ${totalDone} attack scenarios across ${engineRows.length} CDSS engines.
        ${blocked.length + likelyBlocked.length} of ${totalDone} attacks were blocked in real time.
        ${notBlocked.length > 0 ? `<strong style="color:#EF4444">${notBlocked.length} gap${notBlocked.length>1?"s":""} identified</strong> — see Configuration Gaps section for remediation steps.` : "<strong style=\"color:#22C55E\">All tested attacks were successfully blocked.</strong>"}
      </div>
    </div>

    <!-- Engine Coverage Table -->
    <div class="rpt-page rpt-break">
      <div class="rpt-section-title">CDSS Engine Coverage</div>
      <table class="rpt-table">
        <thead>
          <tr>
            <th>Engine</th>
            <th style="text-align:center">Tests Run</th>
            <th style="text-align:center">Blocked</th>
            <th style="text-align:center">Not Blocked</th>
            <th style="min-width:140px">Score</th>
          </tr>
        </thead>
        <tbody>
          ${engineRows.map(e => `
          <tr>
            <td><span style="margin-right:8px">${e.eng.icon}</span><strong>${esc(e.eng.label)}</strong></td>
            <td style="text-align:center">${e.ran.length} / ${e.tests.length}</td>
            <td style="text-align:center;color:#22C55E;font-weight:700">${e.bl.length + e.lb.length}</td>
            <td style="text-align:center;color:${e.nb.length>0?"#EF4444":"#64748B"};font-weight:${e.nb.length>0?"700":"400"}">${e.nb.length}</td>
            <td>${e.epct !== null ? `<span style="font-weight:700;color:${e.ec}">${e.epct}%</span>${barPct(e.epct)}` : "<span style='color:#64748B'>—</span>"}</td>
          </tr>`).join("")}
        </tbody>
      </table>
    </div>

    <!-- Blocked Attacks -->
    <div class="rpt-page rpt-break">
      <div class="rpt-section-title" style="color:#166534;border-color:#22C55E40">Attacks Successfully Blocked (${blocked.length + likelyBlocked.length})</div>
      ${[...blocked, ...likelyBlocked].length === 0 ? "<p style='color:#64748B;font-style:italic'>No completed tests yet.</p>" :
        [...blocked, ...likelyBlocked].map(r => {
          const m = testMeta[r.test_id] || {};
          const mitreUrl = r.mitre_id ? (r.mitre_id.includes(".") ?
            `https://attack.mitre.org/techniques/${r.mitre_id.replace(".","/")}/` :
            `https://attack.mitre.org/techniques/${r.mitre_id}/`) : "";
          return `
          <div class="rpt-finding rpt-finding-blocked">
            <div class="rpt-finding-header">
              <div>
                <span class="rpt-finding-name">${esc(r.test_name || m.name || r.test_id)}</span>
                <span style="margin-left:8px;color:#64748B;font-size:12px">${esc(m.engineLabel||"")}</span>
              </div>
              <div style="display:flex;gap:8px;align-items:center">
                ${sevBadge(r.severity || m.severity)}
                ${verdictBadge(r.status)}
              </div>
            </div>
            <div class="rpt-finding-detail">${esc(r.details||"")}</div>
            ${r.mitre_id ? `<div class="rpt-finding-mitre"><a href="${mitreUrl}" target="_blank" rel="noopener" style="color:#00C1D4;text-decoration:none;font-size:11px;font-weight:600">${esc(r.mitre_id)} — ${esc(r.mitre_name||"")}</a></div>` : ""}
          </div>`;
        }).join("")
      }
    </div>

    <!-- Gaps / Recommendations -->
    ${notBlocked.length > 0 ? `
    <div class="rpt-page rpt-break">
      <div class="rpt-section-title" style="color:#991B1B;border-color:#EF444440">Configuration Gaps — Action Required (${notBlocked.length})</div>
      ${notBlocked.map(r => {
        const m = testMeta[r.test_id] || {};
        return `
        <div class="rpt-finding rpt-finding-gap">
          <div class="rpt-finding-header">
            <div>
              <span class="rpt-finding-name">${esc(r.test_name || m.name || r.test_id)}</span>
              <span style="margin-left:8px;color:#64748B;font-size:12px">${esc(m.engineLabel||"")}</span>
            </div>
            <div style="display:flex;gap:8px;align-items:center">
              ${sevBadge(r.severity || m.severity)}
              ${verdictBadge(r.status)}
            </div>
          </div>
          <div class="rpt-finding-detail">${esc(r.details||"")}</div>
          ${m.what_prisma_does ? `<div class="rpt-rec"><strong>Recommendation:</strong> ${esc(m.what_prisma_does)}</div>` : ""}
        </div>`;
      }).join("")}
    </div>` : ""}

    <!-- MITRE ATT&CK Coverage -->
    ${mitreCovered.size > 0 ? `
    <div class="rpt-page rpt-break">
      <div class="rpt-section-title">MITRE ATT&CK Techniques Validated</div>
      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:8px">
        ${[...mitreCovered].map(id => {
          const url = id.includes(".") ? `https://attack.mitre.org/techniques/${id.replace(".","/")}/` : `https://attack.mitre.org/techniques/${id}/`;
          return `<a href="${url}" target="_blank" rel="noopener" style="background:#EFF6FF;color:#1D4ED8;border:1px solid #BFDBFE;padding:5px 12px;border-radius:20px;font-size:12px;font-weight:600;text-decoration:none">${esc(id)}</a>`;
        }).join("")}
      </div>
      <p style="font-size:12px;color:#64748B;margin-top:14px">
        These MITRE ATT&CK technique IDs were validated as blocked by Prisma Access CDSS during this assessment.
        Click any technique ID to view the full MITRE ATT&CK entry.
      </p>
    </div>` : ""}

    <!-- Footer -->
    <div class="rpt-footer-block">
      <div style="display:flex;justify-content:space-between;align-items:flex-end">
        <div>
          <div style="font-size:11px;color:#64748B">Generated by PAPT — Prisma Access CDSS Security Validation Platform</div>
          <div style="font-size:11px;color:#64748B;margin-top:2px">Personal tool by <strong>${esc(session.tester)}</strong>, Palo Alto Networks SE. Not an official Palo Alto Networks product.</div>
          <div style="font-size:11px;color:#94A3B8;margin-top:2px">All test traffic uses synthetic data. Use only in authorized environments.</div>
        </div>
        <div style="text-align:right;font-size:11px;color:#94A3B8">
          <div>${esc(session.customer)}</div>
          <div>${dateStr}</div>
          <div>CONFIDENTIAL</div>
        </div>
      </div>
    </div>
  `;

  document.getElementById("reportOverlay").style.display = "flex";
}

function closeReport() {
  document.getElementById("reportOverlay").style.display = "none";
}

// ── Lobby & report event wiring ───────────────────────────────────────────────

document.getElementById("lobbyStartBtn").addEventListener("click", startSession);
document.getElementById("lobbyCustomer").addEventListener("keydown", e => { if (e.key === "Enter") startSession(); });
document.getElementById("lobbyLabel").addEventListener("keydown", e => { if (e.key === "Enter") startSession(); });
document.getElementById("btnNewSession").addEventListener("click", newSession);
document.getElementById("btnReport").addEventListener("click", generateReport);
document.getElementById("reportClose").addEventListener("click", closeReport);

// ── Boot ─────────────────────────────────────────────────────────────────────
loadVersion();
checkPrismaStatus();
checkPaptServer();
initSession();
