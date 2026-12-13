/* PAPT — Prisma Access CDSS Security Validation Platform */
"use strict";

const API = "";  // same origin
let catalog = {};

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
  results[data.test_id] = data;
  setTestStatus(data.test_id, data.status, data.duration_ms);
  running.delete(data.test_id);
  updateSummary();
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

// Tab switching inside the RESULT modal (scoped to #responseModal only)
document.getElementById("responseModal").addEventListener("click", (e) => {
  const btn = e.target.closest(".tab[data-tab]");
  if (!btn) return;
  const modal = document.getElementById("responseModal");
  modal.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
  modal.querySelectorAll(".tab-panel").forEach(p => p.classList.add("hidden"));
  btn.classList.add("active");
  const panel = modal.querySelector(`#tab-${btn.dataset.tab}`);
  if (panel) panel.classList.remove("hidden");
  e.stopPropagation(); // prevent modal-close handler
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

  // Reset to first tab
  document.querySelectorAll(".modal .tab").forEach((b,i) => b.classList.toggle("active",i===0));
  document.querySelectorAll(".modal .tab-panel").forEach((p,i) => p.classList.toggle("hidden",i!==0));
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

// ── Boot ─────────────────────────────────────────────────────────────────────
loadVersion();
checkPrismaStatus();
checkPaptServer();
init();
