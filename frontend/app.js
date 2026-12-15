const state = {
  mode: "text", // "text" | "profile"
  samples: {},
  lastRedactedText: "",
  checkedChecklistIds: new Set(),
};

const els = {
  apiPill: document.getElementById("api-status-pill"),
  apiStatusText: document.getElementById("api-status-text"),
  tabText: document.getElementById("tab-text"),
  tabProfile: document.getElementById("tab-profile"),
  scanLabel: document.getElementById("scan-label"),
  sourceTypeSelect: document.getElementById("source-type-select"),
  auditInput: document.getElementById("audit-input"),
  saveHistoryCheckbox: document.getElementById("save-history-checkbox"),
  clearBtn: document.getElementById("clear-btn"),
  runScanBtn: document.getElementById("run-scan-btn"),
  errorBanner: document.getElementById("error-banner"),
  severityBadge: document.getElementById("severity-badge"),
  exposureScore: document.getElementById("exposure-score"),
  scoreBarFill: document.getElementById("score-bar-fill"),
  categoryBreakdown: document.getElementById("category-breakdown"),
  redactedOutput: document.getElementById("redacted-output"),
  copyRedactedBtn: document.getElementById("copy-redacted-btn"),
  findingsCount: document.getElementById("findings-count"),
  findingsTbody: document.getElementById("findings-tbody"),
  resultMeta: document.getElementById("result-meta"),
  checklistList: document.getElementById("checklist-list"),
  refreshChecklistBtn: document.getElementById("refresh-checklist-btn"),
  historyList: document.getElementById("history-list"),
  refreshHistoryBtn: document.getElementById("refresh-history-btn"),
};

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function showError(message) {
  if (!message) {
    els.errorBanner.textContent = "";
    els.errorBanner.classList.add("hidden");
    return;
  }
  els.errorBanner.textContent = message;
  els.errorBanner.classList.remove("hidden");
}

function setMode(mode) {
  state.mode = mode;
  const isText = mode === "text";
  els.tabText.classList.toggle("active", isText);
  els.tabText.setAttribute("aria-selected", String(isText));
  els.tabProfile.classList.toggle("active", !isText);
  els.tabProfile.setAttribute("aria-selected", String(!isText));
  els.sourceTypeSelect.disabled = !isText;
  els.auditInput.placeholder = isText
    ? "Paste bio, resume text, markdown, or config notes here..."
    : 'Paste JSON object, e.g. {\n  "username": "amercer",\n  "email": "user@example.org"\n}';
  showError("");
}

function tierClass(tier) {
  const normalized = String(tier || "Clean").toLowerCase();
  return `tier-${normalized}`;
}

function barColor(tier) {
  switch (String(tier || "").toLowerCase()) {
    case "critical": return "var(--critical)";
    case "high": return "var(--high)";
    case "medium": return "var(--medium)";
    case "low": return "var(--low)";
    default: return "var(--clean)";
  }
}

function highlightRedactedTokens(redactedText) {
  const escaped = escapeHtml(redactedText || "");
  return escaped.replace(
    /\[REDACTED_[A-Z0-9_]+\]/g,
    (match) => `<span class="redacted-token">${match}</span>`
  );
}

function renderAuditResult(data) {
  const score = data.exposure_score ?? 0;
  const tier = data.severity_tier || "Clean";
  els.exposureScore.textContent = String(score);
  els.scoreBarFill.style.width = `${Math.min(100, Math.max(0, score))}%`;
  els.scoreBarFill.style.background = barColor(tier);

  els.severityBadge.textContent = tier.toUpperCase();
  els.severityBadge.className = `tier-badge ${tierClass(tier)}`;

  const digestShort = data.input_sha256 ? data.input_sha256.slice(0, 12) : "n/a";
  els.resultMeta.textContent = `${data.input_label} (${data.source_type}) • ${data.char_count} chars • SHA-256: ${digestShort}...`;

  const breakdown = data.category_breakdown || {};
  const entries = Object.entries(breakdown);
  if (entries.length === 0) {
    els.categoryBreakdown.innerHTML = `<span class="pill">No exposures detected</span>`;
  } else {
    els.categoryBreakdown.innerHTML = entries
      .map(([cat, count]) => `<span class="pill">${escapeHtml(cat)}: <strong>${count}</strong></span>`)
      .join("");
  }

  const redacted = data.redacted_text ?? data.redacted_preview ?? "";
  state.lastRedactedText = redacted;
  els.redactedOutput.innerHTML = redacted
    ? highlightRedactedTokens(redacted)
    : '<span class="muted">No redacted output available.</span>';
  els.copyRedactedBtn.disabled = !redacted;

  const findings = data.findings || [];
  els.findingsCount.textContent = String(findings.length);
  if (findings.length === 0) {
    els.findingsTbody.innerHTML = `<tr><td colspan="5" class="empty-cell">Clean input — zero PII, secrets, or path exposures found.</td></tr>`;
  } else {
    els.findingsTbody.innerHTML = findings
      .map(
        (f) => `
        <tr>
          <td><span class="tier-badge ${tierClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
          <td>${escapeHtml(f.category)}</td>
          <td class="mono">${escapeHtml(f.field_path)}</td>
          <td class="mono">${escapeHtml(f.masked_value)}</td>
          <td>${escapeHtml(f.remediation_tip)}</td>
        </tr>`
      )
      .join("");
  }

  renderChecklist(data.checklist || []);
}

function renderChecklist(items) {
  if (!items.length) {
    els.checklistList.innerHTML = `<li class="empty-cell">No remediation items needed.</li>`;
    return;
  }

  els.checklistList.innerHTML = items
    .map((item) => {
      const checked = state.checkedChecklistIds.has(item.id);
      const priorityClass = String(item.priority || "P3").toLowerCase();
      return `
        <li class="checklist-item ${checked ? "checked" : ""}">
          <input type="checkbox" data-checklist-id="${escapeHtml(item.id)}" ${checked ? "checked" : ""} />
          <div>
            <div class="checklist-title">
              <span class="priority-tag ${escapeHtml(priorityClass)}">${escapeHtml(item.priority)}</span>
              ${escapeHtml(item.title)}
            </div>
            <p class="checklist-action">${escapeHtml(item.action)}</p>
            <p class="checklist-rationale">${escapeHtml(item.rationale)}</p>
          </div>
        </li>`;
    })
    .join("");
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, options);
  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!response.ok) {
    const detail = data?.detail
      ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail))
      : `Request failed with status ${response.status}`;
    throw new Error(detail);
  }
  return data;
}

async function checkHealth() {
  try {
    await fetchJson("/api/health");
    els.apiPill.classList.add("online");
    els.apiStatusText.textContent = "API Online (Local)";
  } catch {
    els.apiPill.classList.remove("online");
    els.apiStatusText.textContent = "API Offline";
  }
}

async function loadSamples() {
  try {
    const data = await fetchJson("/api/samples");
    for (const sample of data.samples || []) {
      state.samples[sample.id] = sample;
    }
  } catch {
    // Non-fatal if samples unavailable.
  }
}

async function loadBaselineChecklist() {
  try {
    const data = await fetchJson("/api/checklist");
    renderChecklist(data.items || []);
  } catch (err) {
    showError(err.message);
  }
}

async function loadHistory() {
  try {
    const records = await fetchJson("/api/audits?limit=25");
    if (!records.length) {
      els.historyList.innerHTML = `<div class="empty-cell">No stored audits yet. Run a scan with history enabled.</div>`;
      return;
    }

    els.historyList.innerHTML = records
      .map((rec) => {
        const ts = new Date(rec.created_at).toLocaleString();
        return `
          <div class="history-item">
            <div class="history-main">
              <div class="history-title">
                <span class="tier-badge ${tierClass(rec.severity_tier)}">${escapeHtml(rec.severity_tier)}</span>
                <span>${escapeHtml(rec.input_label)}</span>
                <span class="pill">Score: ${rec.exposure_score}</span>
              </div>
              <div class="history-meta">${escapeHtml(rec.source_type)} • ${rec.finding_count} findings • ${escapeHtml(ts)} • SHA: ${escapeHtml(rec.input_sha256.slice(0, 10))}...</div>
            </div>
            <div class="history-actions">
              <button type="button" class="btn btn-ghost btn-xs" data-inspect-id="${rec.id}">Inspect</button>
              <button type="button" class="btn btn-ghost btn-xs" data-delete-id="${rec.id}">Delete</button>
            </div>
          </div>`;
      })
      .join("");
  } catch (err) {
    els.historyList.innerHTML = `<div class="empty-cell">Failed to load history: ${escapeHtml(err.message)}</div>`;
  }
}

async function runAudit() {
  showError("");
  const raw = els.auditInput.value;
  if (!raw.trim()) {
    showError("Please enter text or JSON content before running an audit.");
    return;
  }

  const label = els.scanLabel.value.trim() || "Untitled Scan";
  const saveHistory = els.saveHistoryCheckbox.checked;

  els.runScanBtn.disabled = true;
  els.runScanBtn.textContent = "Scanning...";

  try {
    let result;
    if (state.mode === "profile") {
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch (parseErr) {
        throw new Error(`Invalid JSON profile: ${parseErr.message}`);
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Profile JSON must be a top-level JSON object ({ ... }).");
      }
      result = await fetchJson("/api/audit/profile", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          profile: parsed,
          label,
          save_history: saveHistory,
        }),
      });
    } else {
      result = await fetchJson("/api/audit/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content: raw,
          source_type: els.sourceTypeSelect.value,
          label,
          save_history: saveHistory,
        }),
      });
    }

    renderAuditResult(result);
    if (saveHistory) {
      await loadHistory();
    }
  } catch (err) {
    showError(err.message);
  } finally {
    els.runScanBtn.disabled = false;
    els.runScanBtn.textContent = "Run Privacy Audit";
  }
}

function applySample(sampleId) {
  const sample = state.samples[sampleId];
  if (!sample) return;
  showError("");
  els.scanLabel.value = sample.title;
  if (sample.mode === "profile") {
    setMode("profile");
    els.auditInput.value = JSON.stringify(sample.profile, null, 2);
  } else {
    setMode("text");
    els.sourceTypeSelect.value = sample.source_type || "text";
    els.auditInput.value = sample.content || "";
  }
}

// Event bindings
els.tabText.addEventListener("click", () => setMode("text"));
els.tabProfile.addEventListener("click", () => setMode("profile"));
els.runScanBtn.addEventListener("click", runAudit);
els.clearBtn.addEventListener("click", () => {
  els.auditInput.value = "";
  showError("");
});

els.copyRedactedBtn.addEventListener("click", async () => {
  if (!state.lastRedactedText) return;
  try {
    await navigator.clipboard.writeText(state.lastRedactedText);
    els.copyRedactedBtn.textContent = "Copied!";
    setTimeout(() => {
      els.copyRedactedBtn.textContent = "Copy Redacted";
    }, 1500);
  } catch {
    showError("Clipboard permission denied by browser.");
  }
});

document.getElementById("sample-buttons").addEventListener("click", (event) => {
  const btn = event.target.closest("[data-sample]");
  if (btn) applySample(btn.getAttribute("data-sample"));
});

els.checklistList.addEventListener("change", (event) => {
  const box = event.target.closest("input[type='checkbox'][data-checklist-id]");
  if (!box) return;
  const id = box.getAttribute("data-checklist-id");
  if (box.checked) state.checkedChecklistIds.add(id);
  else state.checkedChecklistIds.delete(id);
  box.closest(".checklist-item")?.classList.toggle("checked", box.checked);
});

els.historyList.addEventListener("click", async (event) => {
  const inspectBtn = event.target.closest("[data-inspect-id]");
  if (inspectBtn) {
    const id = inspectBtn.getAttribute("data-inspect-id");
    try {
      const detail = await fetchJson(`/api/audits/${id}`);
      const breakdown = {};
      for (const f of detail.findings || []) {
        breakdown[f.category] = (breakdown[f.category] || 0) + 1;
      }
      renderAuditResult({
        ...detail,
        category_breakdown: breakdown,
        redacted_text: detail.redacted_preview,
      });
    } catch (err) {
      showError(err.message);
    }
    return;
  }

  const deleteBtn = event.target.closest("[data-delete-id]");
  if (deleteBtn) {
    const id = deleteBtn.getAttribute("data-delete-id");
    try {
      await fetchJson(`/api/audits/${id}`, { method: "DELETE" });
      await loadHistory();
    } catch (err) {
      showError(err.message);
    }
  }
});

els.refreshHistoryBtn.addEventListener("click", loadHistory);
els.refreshChecklistBtn.addEventListener("click", loadBaselineChecklist);

// Initial load
(async function init() {
  await Promise.all([checkHealth(), loadSamples(), loadBaselineChecklist(), loadHistory()]);
})();
