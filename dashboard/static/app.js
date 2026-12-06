"use strict";

const state = {
  overview: null,
  codeDiffs: [],
  simTimerIds: [],
  enabledStages: new Set(),
  livePipeData: null,
  selectedRunStage: "secrets",
  expandedFindingIdx: null,
};

function escHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sevOrder(sev) {
  return { Critical: 0, High: 1, Medium: 2, Low: 3 }[sev] ?? 9;
}

function countByStage(findings) {
  const counts = {};
  (findings || []).forEach((f) => {
    counts[f.stage] = (counts[f.stage] || 0) + 1;
  });
  return counts;
}

function switchTab(tabName) {
  document.querySelectorAll(".tab").forEach((t) => {
    t.classList.toggle("active", t.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
}

function syncCustomSelects() {
  document.querySelectorAll(".c-select").forEach((wrap) => {
    const sel = wrap.querySelector("select");
    const labelEl = wrap.querySelector(".c-select-label");
    if (!sel || !labelEl) return;
    const activeOpt = sel.options[sel.selectedIndex];
    labelEl.textContent = activeOpt ? activeOpt.textContent : "";
    wrap.querySelectorAll(".c-select-option").forEach((optBtn) => {
      optBtn.classList.toggle("selected", optBtn.dataset.value === sel.value);
    });
  });
}

function initCustomSelects() {
  document.querySelectorAll("select").forEach((sel) => {
    if (sel.dataset.customized === "1") return;
    sel.dataset.customized = "1";

    const wrap = document.createElement("div");
    wrap.className = "c-select" + (sel.style.width === "100%" ? " full-width" : "");
    sel.parentNode.insertBefore(wrap, sel);
    wrap.appendChild(sel);
    sel.classList.add("c-select-native");

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "c-select-trigger";
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    trigger.innerHTML = `
      <span class="c-select-label"></span>
      <svg class="c-select-arrow" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="6 9 12 15 18 9"/>
      </svg>
    `;

    const menu = document.createElement("div");
    menu.className = "c-select-menu";
    menu.setAttribute("role", "listbox");

    Array.from(sel.options).forEach((opt) => {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "c-select-option";
      item.dataset.value = opt.value;
      item.textContent = opt.textContent;
      item.addEventListener("click", (e) => {
        e.stopPropagation();
        sel.value = opt.value;
        wrap.classList.remove("open");
        trigger.setAttribute("aria-expanded", "false");
        syncCustomSelects();
        sel.dispatchEvent(new Event("change", { bubbles: true }));
      });
      menu.appendChild(item);
    });

    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = !wrap.classList.contains("open");
      document.querySelectorAll(".c-select.open").forEach((other) => {
        other.classList.remove("open");
        other.querySelector(".c-select-trigger")?.setAttribute("aria-expanded", "false");
      });
      if (willOpen) {
        wrap.classList.add("open");
        trigger.setAttribute("aria-expanded", "true");
      }
    });

    wrap.appendChild(trigger);
    wrap.appendChild(menu);
  });

  document.addEventListener("click", () => {
    document.querySelectorAll(".c-select.open").forEach((w) => {
      w.classList.remove("open");
      w.querySelector(".c-select-trigger")?.setAttribute("aria-expanded", "false");
    });
  });

  syncCustomSelects();
}

function initTabs() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
}

/* ── TAB 1: PIPELINE SIMULATOR & LIVE GATE ──────────────────────────────────── */

function renderStageChips(stages, stageCounts = null) {
  const container = document.getElementById("stage-cards");
  container.innerHTML = stages
    .map((s) => {
      const isEnabled = state.enabledStages.has(s.name);
      const cnt = stageCounts ? stageCounts[s.name] ?? 0 : null;
      const badgeText = !isEnabled ? "SKIP" : cnt !== null ? `${cnt}` : "READY";
      let statusCls = isEnabled ? "" : "off";
      if (isEnabled && cnt !== null) {
        statusCls = cnt === 0 ? "scan-clean" : cnt >= 3 ? "scan-crit" : "scan-hit";
      }
      return `
      <div class="stage-chip ${statusCls}" data-stage="${escHtml(s.name)}">
        <div class="stage-chip-top">
          <button type="button" class="stage-name-btn" data-inspect="${escHtml(s.name)}">${escHtml(s.name)}</button>
          <div class="stage-right-actions">
            <span class="count-tag">${escHtml(badgeText)}</span>
            <button type="button" class="toggle-btn ${isEnabled ? "on" : ""}" data-toggle="${escHtml(s.name)}">${isEnabled ? "ON" : "OFF"}</button>
          </div>
        </div>
        <small data-inspect="${escHtml(s.name)}">${escHtml(s.tool || "")}</small>
      </div>`;
    })
    .join("");

  container.querySelectorAll("[data-inspect]").forEach((el) => {
    el.addEventListener("click", () => {
      container.querySelectorAll(".stage-chip").forEach((c) => c.classList.remove("selected"));
      el.closest(".stage-chip").classList.add("selected");
      const stage = stages.find((st) => st.name === el.dataset.inspect);
      showStageInspector(stage);
    });
  });

  container.querySelectorAll("[data-toggle]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const name = btn.dataset.toggle;
      if (state.enabledStages.has(name)) state.enabledStages.delete(name);
      else state.enabledStages.add(name);
      runLivePipeline(false);
    });
  });
}

function showStageInspector(stage) {
  const box = document.getElementById("stage-inspector");
  if (!stage) return;
  const findings = (state.livePipeData?.findings || []).filter((f) => f.stage === stage.name);
  const isOn = state.enabledStages.has(stage.name);
  box.classList.remove("hidden");
  box.innerHTML = `
    <div class="card-head" style="margin-bottom:0.35rem">
      <div><strong>Stage: <code>${escHtml(stage.name)}</code></strong> | ${escHtml(stage.tool || "")}</div>
      <div class="btn-group">
        <span class="tag ${isOn ? "pass" : "neutral"}">Owner: ${escHtml(stage.owner)} | ${isOn ? "Active" : "Skipped"}</span>
        ${stage.enabled ? `<button type="button" class="btn small-btn run-btn" id="insp-run-one">Run ${escHtml(stage.name)} Live</button>` : ""}
        <button type="button" class="btn small-btn" id="insp-jump-findings">View ${findings.length} Finding(s)</button>
      </div>
    </div>
    <div class="small"><strong>Purpose:</strong> ${escHtml(stage.purpose || "")} | <strong>Detects:</strong> ${escHtml(stage.catches || "")}</div>
  `;
  const runBtn = document.getElementById("insp-run-one");
  if (runBtn) {
    runBtn.addEventListener("click", () => {
      selectStageToRun(stage.name);
      switchTab("stages");
      executeSelectedStage();
    });
  }
  document.getElementById("insp-jump-findings").addEventListener("click", () => {
    jumpToFindings({ dataset: document.getElementById("pipe-target").value, stage: stage.name });
  });
}

function showNodeInspector(nodeType) {
  const box = document.getElementById("stage-inspector");
  box.classList.remove("hidden");
  if (nodeType === "commit") {
    const target = document.getElementById("pipe-target").value;
    box.innerHTML = `
      <div class="card-head" style="margin-bottom:0.25rem">
        <strong>Target Code: <code>demo-app/${escHtml(target)}</code></strong>
        <button type="button" class="btn small-btn run-btn" id="insp-goto-bugs">Open Bugs vs. Fixed</button>
      </div>
      <div class="small muted">Compare the 10 seeded flaws in demo-app/vulnerable against their fixes in demo-app/fixed.</div>
    `;
    document.getElementById("insp-goto-bugs").addEventListener("click", () => switchTab("bugs"));
  } else if (nodeType === "contracts") {
    box.innerHTML = `
      <div class="card-head" style="margin-bottom:0.25rem">
        <strong>Contract Validation (<code>contracts/validate.py</code>)</strong>
        <button type="button" class="btn small-btn run-btn" id="insp-run-val">Run Validator Live</button>
      </div>
      <div class="small muted">Validates SARIF 2.1.0 schema, pinned tool versions, and security-policy.yaml before gate evaluation.</div>
    `;
    document.getElementById("insp-run-val").addEventListener("click", () => {
      switchTab("stages");
      runSuiteCheck("validate");
    });
  } else if (nodeType === "gate") {
    box.innerHTML = `
      <div class="card-head" style="margin-bottom:0.25rem">
        <strong>Policy Gate (<code>gate/run_gate.py</code>)</strong>
        <button type="button" class="btn small-btn run-btn" id="insp-run-int">Run 4 Gate Scenarios</button>
      </div>
      <div class="small muted">Applies waivers and checks thresholds. Exit 0 permits deploy; Exit 1 or 2 blocks deploy.</div>
    `;
    document.getElementById("insp-run-int").addEventListener("click", () => {
      switchTab("stages");
      runSuiteCheck("integration");
    });
  }
}

function clearPipelineLights() {
  state.simTimerIds.forEach((id) => clearTimeout(id));
  state.simTimerIds = [];
  ["pv-commit", "pv-contracts", "pv-gate", "pv-decision"].forEach((id) => {
    document.getElementById(id).classList.remove("active-step", "pass-step", "fail-step", "warn-step");
  });
  ["conn-1", "conn-2", "conn-3", "conn-4"].forEach((id) => {
    document.getElementById(id).classList.remove("lit", "lit-fail");
  });
  ["mini-red", "mini-amber", "mini-green"].forEach((id) =>
    document.getElementById(id).classList.remove("on")
  );
}

async function runLivePipeline(animateSteps = true) {
  if (!state.overview) return;
  const dataset = document.getElementById("pipe-target").value;
  const mode = document.getElementById("pipe-mode").value;
  const secMax = Number(document.getElementById("sl-sec").value);
  const critMax = Number(document.getElementById("sl-crit").value);
  const highMax = Number(document.getElementById("sl-high").value);
  const waiveSecret = document.getElementById("sl-waive-secret").checked;
  const nonRoot = document.getElementById("sl-non-root").checked;

  document.getElementById("sl-sec-val").textContent = secMax;
  document.getElementById("sl-crit-val").textContent = critMax;
  document.getElementById("sl-high-val").textContent = highMax;

  const waivers = waiveSecret ? [{ id: "aws-access-token", reason: "Interactive gate test", expires: "2027-12-31" }] : [];

  const resp = await fetch("/api/evaluate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      dataset,
      mode,
      secrets_max: secMax,
      vuln_critical: critMax,
      vuln_high: highMax,
      must_run_as_non_root: nonRoot,
      waivers,
      enabled_stages: Array.from(state.enabledStages),
    }),
  });
  const data = await resp.json();
  state.livePipeData = data;

  const gr = data.gate_result || {};
  const findings = data.findings || [];
  const stageCounts = countByStage(findings);
  const violations = gr.violations || [];

  clearPipelineLights();
  document.getElementById("pv-target-label").textContent = `demo-app/${dataset}`;

  renderDonutSvg(findings);
  renderPolicyGauges("chart-gauges", gr, findings, data.policy);
  renderViolationsList("pipe-violations", violations);

  const applyFinalVisuals = () => {
    renderStageChips(state.overview.stages || [], stageCounts);
    document.getElementById("pv-commit").classList.add("pass-step");
    document.getElementById("pv-contracts").classList.add("pass-step");
    ["conn-1", "conn-2", "conn-3"].forEach((id) => document.getElementById(id).classList.add("lit"));

    const gateNode = document.getElementById("pv-gate");
    const decNode = document.getElementById("pv-decision");
    const banner = document.getElementById("sim-banner");
    const globalPill = document.getElementById("global-decision-pill");
    const globalTxt = document.getElementById("global-decision-text");

    document.getElementById("pv-gate-sub").textContent = `${findings.length} findings checked`;

    if (data.exit_code === 0 && gr.decision === "pass") {
      document.getElementById("conn-4").classList.add("lit");
      gateNode.classList.add("pass-step");
      decNode.classList.add("pass-step");
      document.getElementById("mini-green").classList.add("on");
      document.getElementById("pv-decision-title").textContent = "ALLOWED";
      document.getElementById("pv-decision-sub").textContent = `Exit 0 | ${data.duration_s}s`;
      banner.className = "sim-banner pass";
      banner.textContent = `GATE PASS (Exit 0): ${findings.length} findings evaluated, 0 violations on demo-app/${dataset}.`;
      globalPill.className = "status-box pass";
      globalTxt.textContent = `demo-app/${dataset}: ALLOWED (Exit 0)`;
    } else if (data.exit_code === 0 && gr.mode === "audit") {
      document.getElementById("conn-4").classList.add("lit");
      gateNode.classList.add("warn-step");
      decNode.classList.add("warn-step");
      document.getElementById("mini-amber").classList.add("on");
      document.getElementById("pv-decision-title").textContent = "AUDIT PASS";
      document.getElementById("pv-decision-sub").textContent = `Exit 0 | ${violations.length} logged`;
      banner.className = "sim-banner warn";
      banner.textContent = `AUDIT MODE (Exit 0): ${violations.length} violation(s) logged, deploy permitted.`;
      globalPill.className = "status-box warn";
      globalTxt.textContent = `demo-app/${dataset}: AUDIT (${violations.length} logged)`;
    } else {
      document.getElementById("conn-4").classList.add("lit-fail");
      gateNode.classList.add("fail-step");
      decNode.classList.add("fail-step");
      document.getElementById("mini-red").classList.add("on");
      document.getElementById("pv-decision-title").textContent = "BLOCKED";
      document.getElementById("pv-decision-sub").textContent = `Exit 1 | ${violations.length} violations`;
      banner.className = "sim-banner fail";
      banner.textContent = `GATE BLOCKED (Exit 1): ${findings.length} findings triggered ${violations.length} policy violation(s).`;
      globalPill.className = "status-box fail";
      globalTxt.textContent = `demo-app/${dataset}: BLOCKED (Exit 1)`;
    }
  };

  if (!animateSteps) {
    applyFinalVisuals();
    return;
  }

  renderStageChips(state.overview.stages || [], null);
  const banner = document.getElementById("sim-banner");
  banner.className = "sim-banner";
  banner.textContent = `Running gate/run_gate.py on demo-app/${dataset}...`;

  const schedule = (ms, fn) => state.simTimerIds.push(setTimeout(fn, ms));
  schedule(80, () => {
    document.getElementById("pv-commit").classList.add("pass-step");
    document.getElementById("conn-1").classList.add("lit");
  });
  schedule(360, () => {
    document.getElementById("pv-contracts").classList.add("pass-step");
    document.getElementById("conn-2").classList.add("lit");
  });
  schedule(680, () => {
    renderStageChips(state.overview.stages || [], stageCounts);
    document.getElementById("conn-3").classList.add("lit");
    document.getElementById("pv-gate").classList.add("active-step");
  });
  schedule(1020, applyFinalVisuals);
}

function renderViolationsList(elId, violations) {
  const el = document.getElementById(elId);
  if (!violations || violations.length === 0) {
    el.innerHTML = `<li class="pass-text">0 policy violations: deployment permitted.</li>`;
    return;
  }
  el.innerHTML = violations
    .map(
      (v) =>
        `<li><span class="sev ${escHtml(v.severity || "High")}">${escHtml(
          v.category || "policy"
        )}</span> ${escHtml(v.message)}</li>`
    )
    .join("");
}

function renderGroupedBarSvg(vulnCounts, fixedCounts) {
  const sevs = ["Critical", "High", "Medium", "Low"];
  const maxVal = Math.max(1, ...sevs.map((s) => Math.max(vulnCounts[s] || 0, fixedCounts[s] || 0)));
  const w = 360;
  const h = 210;
  const baseY = 168;
  const chartH = 124;

  const groups = sevs
    .map((s, i) => {
      const gx = 32 + i * 82;
      const vVal = vulnCounts[s] || 0;
      const fVal = fixedCounts[s] || 0;
      const vH = (vVal / maxVal) * chartH;
      const fH = (fVal / maxVal) * chartH;
      return `
        <g class="svg-clickable" data-bar-sev="${s}">
          <rect x="${gx}" y="${baseY - vH}" width="24" height="${Math.max(vH, 3)}" rx="4" fill="#F28B82" />
          <text x="${gx + 12}" y="${baseY - vH - 5}" text-anchor="middle" fill="#F28B82" font-size="11" font-weight="600">${vVal}</text>
          <rect x="${gx + 28}" y="${baseY - fH}" width="24" height="${Math.max(fH, 3)}" rx="4" fill="#EAE6DC" />
          <text x="${gx + 40}" y="${baseY - fH - 5}" text-anchor="middle" fill="#EAE6DC" font-size="11" font-weight="600">${fVal}</text>
          <text x="${gx + 26}" y="${baseY + 18}" text-anchor="middle" fill="#F2F0E9" font-size="11" font-weight="600">${s}</text>
        </g>
      `;
    })
    .join("");

  const box = document.getElementById("chart-bar-svg");
  box.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="210">
      <line x1="18" y1="${baseY}" x2="${w - 14}" y2="${baseY}" stroke="rgba(242,240,233,0.16)" stroke-width="1.5" />
      ${groups}
      <rect x="75" y="6" width="12" height="12" rx="3" fill="#F28B82" />
      <text x="92" y="16" fill="#F2F0E9" font-size="11" font-weight="600">Vulnerable</text>
      <rect x="195" y="6" width="12" height="12" rx="3" fill="#EAE6DC" />
      <text x="212" y="16" fill="#F2F0E9" font-size="11" font-weight="600">Fixed</text>
    </svg>
  `;

  box.querySelectorAll("[data-bar-sev]").forEach((el) => {
    el.addEventListener("click", () => {
      jumpToFindings({
        dataset: document.getElementById("pipe-target").value,
        severity: el.getAttribute("data-bar-sev"),
      });
    });
  });
}

function renderDonutSvg(findings) {
  const counts = countByStage(findings);
  const palette = [
    ["container", "#EAE6DC"],
    ["sast", "#9BC4F8"],
    ["sca", "#F28B82"],
    ["iac", "#F6CA65"],
    ["secrets", "#B9F12F"],
  ];
  const total = palette.reduce((acc, [k]) => acc + (counts[k] || 0), 0);
  const denom = Math.max(1, total);
  const r = 56;
  const cx = 80;
  const cy = 80;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  const slices = palette
    .map(([key, color]) => {
      const val = counts[key] || 0;
      if (val === 0) return "";
      const dash = (val / denom) * circ;
      const seg = `<circle class="svg-clickable" data-slice-stage="${key}" cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${color}" stroke-width="20"
        stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${cx} ${cy})" />`;
      offset += dash;
      return seg;
    })
    .join("");

  const legend = palette
    .map(
      ([key, color]) => `
      <div class="legend-row" data-slice-stage="${key}">
        <span class="legend-swatch" style="background:${color}"></span>
        <span><strong>${escHtml(key)}</strong>: ${counts[key] || 0}</span>
      </div>`
    )
    .join("");

  const box = document.getElementById("chart-donut-svg");
  box.innerHTML = `
    <div class="donut-wrap">
      <svg viewBox="0 0 160 160" width="160" height="160">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#072030" stroke-width="20" />
        ${slices}
        <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="#F2F0E9" font-size="22" font-weight="800">${total}</text>
        <text x="${cx}" y="${cy + 15}" text-anchor="middle" fill="#B4C7D4" font-size="10" font-weight="600">Findings</text>
      </svg>
      <div class="donut-legend">${legend}</div>
    </div>
  `;

  box.querySelectorAll("[data-slice-stage]").forEach((el) => {
    el.addEventListener("click", () => {
      jumpToFindings({
        dataset: document.getElementById("pipe-target").value,
        stage: el.getAttribute("data-slice-stage"),
      });
    });
  });
}

function renderPolicyGauges(containerId, gateResult, findings, policy) {
  const unwaived = (findings || []).filter((f) => !f.waived);
  const secretsActual = unwaived.filter((f) => f.category === "secret").length;
  const vulnCats = new Set(["sast", "sca", "iac", "container", "dast"]);
  const critActual = unwaived.filter((f) => vulnCats.has(f.category) && f.severity === "Critical").length;
  const highActual = unwaived.filter((f) => vulnCats.has(f.category) && f.severity === "High").length;
  const rootViol = (gateResult.violations || []).some((v) => v.message.includes("must_run_as_non_root"));

  const secretsMax = policy?.secrets?.max_allowed ?? 0;
  const critMax = policy?.vulnerabilities?.critical;
  const highMax = policy?.vulnerabilities?.high;

  const rows = [
    {
      label: "Secrets",
      actual: secretsActual,
      max: secretsMax,
      ok: secretsActual <= secretsMax,
      text: `${secretsActual} / ${secretsMax} max`,
    },
    {
      label: "Critical Vulns",
      actual: critActual,
      max: critMax ?? "unlimited",
      ok: critMax === null || critMax === undefined ? true : critActual <= critMax,
      text: `${critActual} / ${critMax ?? "unlimited"} max`,
    },
    {
      label: "High Vulns",
      actual: highActual,
      max: highMax ?? "unlimited",
      ok: highMax === null || highMax === undefined ? true : highActual <= highMax,
      text: `${highActual} / ${highMax ?? "unlimited"} max`,
    },
    {
      label: "Container Non-Root",
      actual: rootViol ? 1 : 0,
      max: 0,
      ok: !rootViol,
      text: rootViol ? "ROOT (FAIL)" : "Non-Root (OK)",
    },
  ];

  document.getElementById(containerId).innerHTML = rows
    .map((r) => {
      const pct = r.ok
        ? Math.min(100, typeof r.max === "number" && r.max > 0 ? (r.actual / r.max) * 100 : r.actual === 0 ? 10 : 40)
        : 100;
      return `
      <div class="gauge-row">
        <div class="gauge-head">
          <span>${escHtml(r.label)}</span>
          <strong class="${r.ok ? "pass-text" : "fail-text"}">${escHtml(r.text)}</strong>
        </div>
        <div class="gauge-track">
          <div class="gauge-fill ${r.ok ? "ok" : "bad"}" style="width:${pct}%"></div>
        </div>
      </div>`;
    })
    .join("");
}

/* ── TAB 2: INDIVIDUAL STAGE RUNNER & EXPLORER ──────────────────────────────── */

function selectStageToRun(stageName) {
  state.selectedRunStage = stageName;
  document.querySelectorAll(".stage-run-item").forEach((el) => {
    el.classList.toggle("active", el.dataset.runStage === stageName);
  });
}

function renderStageRunnerList(stages) {
  const runnable = (stages || []).filter((s) => s.enabled);
  const box = document.getElementById("sr-stage-list");
  box.innerHTML = runnable
    .map(
      (s) => `
      <button type="button" class="stage-run-item ${s.name === state.selectedRunStage ? "active" : ""}" data-run-stage="${escHtml(s.name)}">
        <div>
          <strong>${escHtml(s.name)}</strong>
          <div class="muted small">${escHtml(s.tool || "")}</div>
        </div>
        <span class="tag neutral">${escHtml(s.owner)}</span>
      </button>`
    )
    .join("");

  box.querySelectorAll(".stage-run-item").forEach((el) => {
    el.addEventListener("click", () => selectStageToRun(el.dataset.runStage));
  });
}

async function executeSelectedStage() {
  const stage = state.selectedRunStage;
  const target = document.getElementById("sr-target").value;
  const btn = document.getElementById("sr-run-stage-btn");
  const badge = document.getElementById("sr-result-badge");
  const title = document.getElementById("sr-result-title");
  const sub = document.getElementById("sr-result-sub");
  const metrics = document.getElementById("sr-metrics");
  const tableWrap = document.getElementById("sr-findings-wrap");
  const tbody = document.getElementById("sr-findings-body");
  const sarifDet = document.getElementById("sr-sarif-details");
  const sarifPre = document.getElementById("sr-sarif-pre");
  const logPre = document.getElementById("sr-log-pre");

  btn.disabled = true;
  badge.className = "tag warn";
  badge.textContent = "Running...";
  title.textContent = `Running stage: ${stage}`;
  sub.textContent = `Executing real scanner on demo-app/${target}...`;
  metrics.classList.add("hidden");
  tableWrap.classList.add("hidden");
  sarifDet.classList.add("hidden");
  logPre.classList.add("hidden");

  try {
    const resp = await fetch("/api/run-stage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ stage, target }),
    });
    const data = await resp.json();

    if (!resp.ok) {
      badge.className = "tag fail";
      badge.textContent = "Error";
      sub.textContent = data.error || "Stage execution failed";
      return;
    }

    title.textContent = `Stage Analysis: ${data.stage} (${data.tool})`;
    sub.textContent = `Target: ${data.target} | Completed in ${data.duration_s}s`;
    badge.className = `tag ${data.ok && data.valid_sarif ? "pass" : "fail"}`;
    badge.textContent = data.valid_sarif ? "Exit 0 | SARIF Valid" : "Check Failed";

    const counts = data.counts || {};
    metrics.classList.remove("hidden");
    metrics.innerHTML = `
      <div class="metric-box"><div class="m-label">Findings</div><div class="m-val">${data.findings.length}</div></div>
      <div class="metric-box"><div class="m-label">Critical</div><div class="m-val fail-text">${counts.Critical || 0}</div></div>
      <div class="metric-box"><div class="m-label">High</div><div class="m-val">${counts.High || 0}</div></div>
      <div class="metric-box"><div class="m-label">Medium / Low</div><div class="m-val">${(counts.Medium || 0) + (counts.Low || 0)}</div></div>
      <div class="metric-box"><div class="m-label">Duration</div><div class="m-val">${data.duration_s}s</div></div>
    `;

    if (data.stage === "sbom" && data.sbom_summary) {
      tableWrap.classList.remove("hidden");
      tbody.innerHTML = `
        <tr>
          <td><span class="tag pass">Inventory</span></td>
          <td><code>CycloneDX ${escHtml(data.sbom_summary.spec_version)}</code></td>
          <td><code>${escHtml(data.target)}</code></td>
          <td>Generated SBOM with <strong>${escHtml(data.sbom_summary.component_count)}</strong> packages: ${escHtml((data.sbom_summary.packages || []).join(", "))}</td>
        </tr>`;
    } else if (data.findings.length > 0) {
      tableWrap.classList.remove("hidden");
      tbody.innerHTML = data.findings
        .sort((a, b) => sevOrder(a.severity) - sevOrder(b.severity))
        .map(
          (f) => `
          <tr>
            <td><span class="sev ${escHtml(f.severity)}">${escHtml(f.severity)}</span></td>
            <td><code>${escHtml(f.rule_id)}</code></td>
            <td><code>${escHtml(f.file)}:${escHtml(f.line)}</code></td>
            <td>
              <div>${escHtml(f.description)}</div>
              ${f.fix ? `<div class="pass-text small" style="margin-top:0.2rem">Fix: ${escHtml(f.fix)}</div>` : ""}
            </td>
          </tr>`
        )
        .join("");
    } else {
      tableWrap.classList.remove("hidden");
      tbody.innerHTML = `<tr><td colspan="4" class="pass-text">0 findings detected in this stage.</td></tr>`;
    }

    sarifDet.classList.remove("hidden");
    sarifPre.textContent = JSON.stringify(data.sarif_preview, null, 2);
  } finally {
    btn.disabled = false;
  }
}

async function runSuiteCheck(target) {
  const badge = document.getElementById("sr-result-badge");
  const title = document.getElementById("sr-result-title");
  const sub = document.getElementById("sr-result-sub");
  const metrics = document.getElementById("sr-metrics");
  const tableWrap = document.getElementById("sr-findings-wrap");
  const sarifDet = document.getElementById("sr-sarif-details");
  const logPre = document.getElementById("sr-log-pre");

  document.querySelectorAll(".run-check-btn").forEach((b) => (b.disabled = true));
  badge.className = "tag warn";
  badge.textContent = "Running...";
  title.textContent = `Running verification suite: ${target}`;
  sub.textContent = "Executing command...";
  metrics.classList.add("hidden");
  tableWrap.classList.add("hidden");
  sarifDet.classList.add("hidden");
  logPre.classList.remove("hidden");
  logPre.textContent = "Executing command, please wait...";

  try {
    const resp = await fetch("/api/run-check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await resp.json();
    const ok = data.exit_code === 0;
    title.textContent = `Verification Result: ${data.command}`;
    sub.textContent = `Completed in ${data.duration_s}s`;
    badge.className = `tag ${ok ? "pass" : "fail"}`;
    badge.textContent = `Exit ${data.exit_code} (${ok ? "PASS" : "FAIL"})`;
    logPre.textContent = [data.stdout, data.stderr].filter(Boolean).join("\n--- STDERR ---\n") || "(no output)";
  } finally {
    document.querySelectorAll(".run-check-btn").forEach((b) => (b.disabled = false));
  }
}

function jumpToFindings({ dataset = null, stage = null, severity = null, search = null }) {
  if (dataset) document.getElementById("f-dataset").value = dataset;
  document.getElementById("f-stage").value = stage || "all";
  document.getElementById("f-severity").value = severity || "all";
  document.getElementById("f-search").value = search || "";
  syncCustomSelects();
  renderFindingsTable();
  switchTab("stages");
}

function renderSbom(sbom, vulnFindings) {
  const pkgRisk = {};
  (vulnFindings || []).forEach((f) => {
    if (!f.package) return;
    const key = f.package.toLowerCase();
    if (!pkgRisk[key]) pkgRisk[key] = { count: 0, worst: "Low" };
    pkgRisk[key].count += 1;
    if (sevOrder(f.severity) < sevOrder(pkgRisk[key].worst)) pkgRisk[key].worst = f.severity;
  });

  document.getElementById("sbom-meta").textContent = `${sbom.format} ${sbom.spec_version} | ${sbom.components.length} packages`;
  const box = document.getElementById("sbom-cards");
  box.innerHTML = sbom.components
    .map((c) => {
      const risk = pkgRisk[(c.name || "").toLowerCase()];
      const cardCls = !risk ? "" : risk.worst === "Critical" ? "crit-pkg" : "vuln-pkg";
      const tagHtml = !risk
        ? `<span class="tag pass">0 CVEs</span>`
        : `<span class="tag ${risk.worst === "Critical" ? "fail" : "warn"}">${risk.count} CVE(s) | ${escHtml(risk.worst)}</span>`;
      return `
      <button type="button" class="sbom-card ${cardCls}" data-pkg="${escHtml(c.name)}">
        <div class="sbom-pkg-name">${escHtml(c.name)}</div>
        <div class="sbom-pkg-ver">v${escHtml(c.version)}</div>
        ${tagHtml}
      </button>`;
    })
    .join("");

  box.querySelectorAll(".sbom-card").forEach((card) => {
    card.addEventListener("click", () => {
      document.getElementById("f-dataset").value = "vulnerable";
      document.getElementById("f-stage").value = "all";
      document.getElementById("f-severity").value = "all";
      document.getElementById("f-search").value = card.dataset.pkg;
      syncCustomSelects();
      renderFindingsTable();
    });
  });
}

function renderFindingsTable() {
  if (!state.overview) return;
  const dsKey = document.getElementById("f-dataset").value;
  const stageFilter = document.getElementById("f-stage").value;
  const sevFilter = document.getElementById("f-severity").value;
  const search = document.getElementById("f-search").value.trim().toLowerCase();

  const list =
    dsKey === "vulnerable"
      ? state.overview.canonical.vulnerable.findings || []
      : state.overview.canonical.fixed.findings || [];

  const filtered = list
    .filter((f) => (stageFilter === "all" ? true : f.stage === stageFilter))
    .filter((f) => (sevFilter === "all" ? true : f.severity === sevFilter))
    .filter((f) => {
      if (!search) return true;
      return `${f.rule_id} ${f.file} ${f.description} ${f.package || ""} ${f.cve_id || ""} ${f.tool}`
        .toLowerCase()
        .includes(search);
    })
    .sort((a, b) => sevOrder(a.severity) - sevOrder(b.severity));

  document.getElementById("findings-count-label").textContent =
    `Showing ${filtered.length} of ${list.length} finding(s)`;

  const tbody = document.getElementById("findings-table-body");
  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No findings match the current filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((f, idx) => {
      const shortDesc = (f.description || "").slice(0, 130) + ((f.description || "").length > 130 ? "..." : "");
      const isExp = state.expandedFindingIdx === idx;
      const detailRow = isExp
        ? `<tr class="finding-detail-row"><td colspan="5">
             <div><strong>Full Description:</strong> ${escHtml(f.description)}</div>
             <div style="margin-top:0.35rem" class="muted">
               <strong>SHA-256 ID:</strong> <code>${escHtml(f.id)}</code>
               ${f.cwe ? ` | <strong>CWE:</strong> <code>${escHtml(f.cwe)}</code>` : ""}
               ${f.fixed_version ? ` | <strong>Fixed In:</strong> <code>${escHtml(f.fixed_version)}</code>` : ""}
             </div>
           </td></tr>`
        : "";
      return `
      <tr class="finding-row" data-fidx="${idx}">
        <td><span class="sev ${escHtml(f.severity)}">${escHtml(f.severity)}</span></td>
        <td><strong>${escHtml(f.stage)}</strong><br/><span class="muted small">${escHtml(f.tool)}</span></td>
        <td><code>${escHtml(f.rule_id)}</code></td>
        <td><code>${escHtml(f.file)}:${escHtml(f.line)}</code></td>
        <td>
          <div>${escHtml(shortDesc)}</div>
          ${f.fix ? `<div class="pass-text small" style="margin-top:0.2rem">Fix: ${escHtml(f.fix)}</div>` : ""}
        </td>
      </tr>${detailRow}`;
    })
    .join("");

  tbody.querySelectorAll(".finding-row").forEach((row) => {
    row.addEventListener("click", () => {
      const idx = Number(row.dataset.fidx);
      state.expandedFindingIdx = state.expandedFindingIdx === idx ? null : idx;
      renderFindingsTable();
    });
  });
}

/* ── TAB 3: BUGS VS FIXED ───────────────────────────────────────────────────── */

function renderAnatomy(overview) {
  const vulnRes = overview.canonical.vulnerable.gate_result || {};
  const fixedRes = overview.canonical.fixed.gate_result || {};
  const vCount = Object.values(vulnRes.counts || {}).reduce((a, b) => a + b, 0);
  const fCount = Object.values(fixedRes.counts || {}).reduce((a, b) => a + b, 0);

  document.getElementById("comp-badges").innerHTML = `
    <span class="tag fail">Vulnerable: ${vCount} findings | ${(vulnRes.violations || []).length} violations (BLOCKED)</span>
    <span class="tag pass">Fixed: ${fCount} findings | ${(fixedRes.violations || []).length} violations (ALLOWED)</span>
  `;

  const groups = {
    "config.py": { title: "config.py", sub: "App Settings and Secrets", items: [] },
    "app.py": { title: "app.py", sub: "Flask API Routes", items: [] },
    "requirements.txt": { title: "requirements.txt", sub: "Python Dependencies", items: [] },
    Dockerfile: { title: "Dockerfile", sub: "Container Definition", items: [] },
  };

  (overview.seeded_vulnerabilities || []).forEach((v) => {
    const fname = v.file.split("/").pop();
    if (groups[fname]) groups[fname].items.push(v);
  });

  document.getElementById("anatomy-grid").innerHTML = Object.values(groups)
    .map(
      (g) => `
      <div class="anatomy-card">
        <div class="anatomy-head">
          <div><strong><code>${escHtml(g.title)}</code></strong><div class="muted small">${escHtml(g.sub)}</div></div>
          <span class="tag fail">${g.items.length} flaws</span>
        </div>
        <div class="bug-pins">
          ${g.items
            .map(
              (item) => `
            <button type="button" class="bug-pin" data-file="${escHtml(g.title)}" data-line="${escHtml(item.line)}">
              <span class="bug-id">${escHtml(item.id)}</span>
              <div class="bug-pin-body">
                <div><strong>${escHtml(item.class)}</strong>: ${escHtml(item.description)}</div>
                <div class="bug-pin-meta">Line ${escHtml(item.line)} | Tool: <strong>${escHtml(item.expected_tool)}</strong></div>
              </div>
            </button>`
            )
            .join("")}
        </div>
      </div>`
    )
    .join("");

  document.querySelectorAll(".bug-pin").forEach((pin) => {
    pin.addEventListener("click", () => {
      const idx = state.codeDiffs.findIndex((d) => d.filename === pin.dataset.file);
      if (idx >= 0) {
        selectCodeDiff(idx, Number(pin.dataset.line));
        document.getElementById("code-diff-card").scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });
}

function renderHighlightedCode(text, hlLines, hlClass) {
  const hlSet = new Set(hlLines || []);
  return text
    .split(/\r?\n/)
    .map((line, i) => {
      const num = i + 1;
      const cls = hlSet.has(num) ? ` ${hlClass}` : "";
      return `<div class="code-line${cls}" data-line="${num}"><span class="ln">${num}</span><span>${escHtml(line || " ")}</span></div>`;
    })
    .join("");
}

function selectCodeDiff(idx, focusLine = null) {
  const item = state.codeDiffs[idx];
  if (!item) return;
  document.getElementById("diff-name-v").textContent = item.filename;
  document.getElementById("diff-name-f").textContent = item.filename;

  const vBox = document.getElementById("code-vuln");
  const fBox = document.getElementById("code-fixed");
  vBox.innerHTML = renderHighlightedCode(item.vulnerable, item.vuln_lines, "hl-vuln");
  fBox.innerHTML = renderHighlightedCode(item.fixed, item.fixed_lines, "hl-fixed");

  document.querySelectorAll("#diff-file-buttons button").forEach((b, i) => {
    b.classList.toggle("is-active", i === idx);
  });

  if (focusLine) {
    const targetLineEl = vBox.querySelector(`[data-line="${focusLine}"]`);
    if (targetLineEl) {
      vBox.scrollTop = Math.max(0, targetLineEl.offsetTop - vBox.offsetTop - 90);
    }
  }
}

function renderCodeDiffButtons(files) {
  const btnBox = document.getElementById("diff-file-buttons");
  btnBox.innerHTML = files
    .map(
      (f, idx) =>
        `<button type="button" class="btn small-btn teal-btn ${idx === 0 ? "is-active" : ""}" data-idx="${idx}">${escHtml(f.filename)}</button>`
    )
    .join("");

  btnBox.querySelectorAll("button").forEach((b) => {
    b.addEventListener("click", () => selectCodeDiff(Number(b.dataset.idx)));
  });

  if (files.length > 0) selectCodeDiff(0);
}

/* ── TAB 4: PROJECT BRIEF TABLE ─────────────────────────────────────────────── */

function renderBriefStages(stages) {
  document.getElementById("brief-stages-body").innerHTML = (stages || [])
    .map(
      (s) => `
      <tr>
        <td><code>${escHtml(s.name)}</code></td>
        <td>${escHtml(s.tool || "")}</td>
        <td>${escHtml(s.owner)}</td>
        <td><span class="tag ${s.enabled ? "pass" : "neutral"}">${s.enabled ? "Enabled" : "Disabled (Stretch)"}</span></td>
        <td>${escHtml(s.catches || "")}</td>
      </tr>`
    )
    .join("");
}

/* ── BOOTSTRAP ──────────────────────────────────────────────────────────────── */

async function bootstrap() {
  initTabs();
  initCustomSelects();

  document.getElementById("pipe-run-btn").addEventListener("click", () => runLivePipeline(true));
  document.getElementById("pipe-target").addEventListener("change", () => runLivePipeline(true));
  document.getElementById("pipe-mode").addEventListener("change", () => runLivePipeline(false));

  document.getElementById("enable-all-stages").addEventListener("click", () => {
    (state.overview?.stages || []).forEach((s) => {
      if (s.enabled) state.enabledStages.add(s.name);
    });
    runLivePipeline(false);
  });

  ["pv-commit", "pv-contracts", "pv-gate"].forEach((id) => {
    document.getElementById(id).addEventListener("click", () => {
      showNodeInspector(document.getElementById(id).dataset.node);
    });
  });

  ["sl-sec", "sl-crit", "sl-high"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => runLivePipeline(false));
  });
  ["sl-waive-secret", "sl-non-root"].forEach((id) => {
    document.getElementById(id).addEventListener("change", () => runLivePipeline(false));
  });

  document.getElementById("sr-run-stage-btn").addEventListener("click", executeSelectedStage);
  document.querySelectorAll(".run-check-btn").forEach((btn) => {
    btn.addEventListener("click", () => runSuiteCheck(btn.dataset.target));
  });

  ["f-dataset", "f-stage", "f-severity"].forEach((id) => {
    document.getElementById(id).addEventListener("change", () => {
      state.expandedFindingIdx = null;
      renderFindingsTable();
    });
  });
  document.getElementById("f-search").addEventListener("input", () => {
    state.expandedFindingIdx = null;
    renderFindingsTable();
  });
  document.getElementById("f-clear-btn").addEventListener("click", () => {
    document.getElementById("f-stage").value = "all";
    document.getElementById("f-severity").value = "all";
    document.getElementById("f-search").value = "";
    state.expandedFindingIdx = null;
    syncCustomSelects();
    renderFindingsTable();
  });

  const [ovResp, diffResp] = await Promise.all([
    fetch("/api/overview"),
    fetch("/api/code-diff"),
  ]);
  state.overview = await ovResp.json();
  state.codeDiffs = (await diffResp.json()).files || [];

  (state.overview.stages || []).forEach((s) => {
    if (s.enabled) state.enabledStages.add(s.name);
  });

  const vuln = state.overview.canonical.vulnerable;
  const fixed = state.overview.canonical.fixed;

  renderGroupedBarSvg(vuln.gate_result.counts || {}, fixed.gate_result.counts || {});
  renderStageRunnerList(state.overview.stages || []);
  renderAnatomy(state.overview);
  renderCodeDiffButtons(state.codeDiffs);
  renderSbom(
    state.overview.sbom || { format: "CycloneDX", spec_version: "", components: [] },
    vuln.findings || []
  );
  renderFindingsTable();
  renderBriefStages(state.overview.stages || []);

  await runLivePipeline(true);
}

bootstrap();
