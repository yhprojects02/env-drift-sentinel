const state = {
  presets: [],
  activePresetId: null,
  lastScan: null,
  severityFilter: 'all',
  history: [],
};

const els = {
  storageBadge: document.getElementById('storageBadge'),
  motionToggle: document.getElementById('motionToggle'),
  verdictStamp: document.getElementById('verdictStamp'),
  verdictProject: document.getElementById('verdictProject'),
  kpiTotal: document.getElementById('kpiTotal'),
  kpiLeaks: document.getElementById('kpiLeaks'),
  kpiMissing: document.getElementById('kpiMissing'),
  kpiDrift: document.getElementById('kpiDrift'),
  kpiUndoc: document.getElementById('kpiUndoc'),
  presetCount: document.getElementById('presetCount'),
  presetList: document.getElementById('presetList'),
  projectLabel: document.getElementById('projectLabel'),
  scanBtn: document.getElementById('scanBtn'),
  editorScanBtn: document.getElementById('editorScanBtn'),
  inputTemplate: document.getElementById('inputTemplate'),
  inputStaging: document.getElementById('inputStaging'),
  inputProduction: document.getElementById('inputProduction'),
  findingsList: document.getElementById('findingsList'),
  matrixBody: document.getElementById('matrixBody'),
  patchDotEnv: document.getElementById('patchDotEnv'),
  patchDocker: document.getElementById('patchDocker'),
  patchJson: document.getElementById('patchJson'),
  historyBody: document.getElementById('historyBody'),
  refreshHistoryBtn: document.getElementById('refreshHistoryBtn'),
  badgeFindings: document.getElementById('badgeFindings'),
  badgeMatrix: document.getElementById('badgeMatrix'),
  badgeHistory: document.getElementById('badgeHistory'),
};

function esc(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function setTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `panel-${tabName}`);
  });
}

function renderPresets() {
  els.presetCount.textContent = `${state.presets.length} PRESETS`;
  els.presetList.innerHTML = state.presets
    .map(
      (p) => `
      <button type="button" class="preset-item ${p.id === state.activePresetId ? 'active' : ''}" data-id="${esc(p.id)}">
        <div class="preset-top">
          <span class="preset-name">${esc(p.label)}</span>
          <span class="preset-fmt">${esc(p.format)}</span>
        </div>
        <div class="preset-desc">${esc(p.summary)}</div>
      </button>`
    )
    .join('');

  els.presetList.querySelectorAll('.preset-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = state.presets.find((x) => x.id === btn.dataset.id);
      if (preset) selectPreset(preset, true);
    });
  });
}

function selectPreset(preset, autoScan) {
  state.activePresetId = preset.id;
  els.projectLabel.value = preset.label;
  els.inputTemplate.value = preset.templateText;
  els.inputStaging.value = preset.stagingText;
  els.inputProduction.value = preset.productionText;
  renderPresets();
  if (autoScan) runScan();
}

function renderScan(res) {
  state.lastScan = res;

  els.verdictStamp.textContent = res.verdict;
  els.verdictStamp.className = 'verdict-stamp';
  if (res.verdict === 'BLOCK_DEPLOY') els.verdictStamp.classList.add('verdict-block');
  else if (res.verdict === 'WARN_DRIFT') els.verdictStamp.classList.add('verdict-warn');
  else els.verdictStamp.classList.add('verdict-safe');

  els.verdictProject.textContent = `${res.projectLabel} · ${res.counts.totalKeys} keys audited`;
  els.kpiTotal.textContent = res.counts.totalKeys;
  els.kpiLeaks.textContent = res.counts.secretLeaks;
  els.kpiMissing.textContent = res.counts.missingKeys;
  els.kpiDrift.textContent = res.counts.driftWarnings;
  els.kpiUndoc.textContent = res.counts.undocumentedKeys;

  els.badgeFindings.textContent = res.findings.length;
  els.badgeMatrix.textContent = res.matrix.length;

  renderFindings();
  renderMatrix(res.matrix);

  els.patchDotEnv.textContent = res.dotEnvPatch;
  els.patchDocker.textContent = res.dockerEnvFlags;
  els.patchJson.textContent = res.appsettingsPatch;
}

function renderFindings() {
  const res = state.lastScan;
  if (!res) return;

  const list =
    state.severityFilter === 'all'
      ? res.findings
      : res.findings.filter((f) => f.severity === state.severityFilter);

  if (list.length === 0) {
    els.findingsList.innerHTML = `
      <div class="empty-state">
        <strong>NO ISSUES IN THIS VIEW</strong>
        All checked keys pass release safety invariants.
      </div>`;
    return;
  }

  els.findingsList.innerHTML = list
    .map(
      (f) => `
      <div class="finding-row">
        <div class="finding-sev">
          <span class="sev-pill sev-${esc(f.severity)}">${esc(f.severity)}</span>
        </div>
        <div class="finding-body">
          <div class="finding-meta">
            <span class="finding-key">${esc(f.key)}</span>
            <span class="finding-rule">${esc(f.rule)}</span>
            <span class="finding-env">${esc(f.environment)}</span>
            <span class="finding-val">${esc(f.maskedValue)}</span>
          </div>
          <p class="finding-msg">${esc(f.impact)}</p>
          <p class="finding-fix"><strong>Fix</strong>${esc(f.remediation)}</p>
        </div>
      </div>`
    )
    .join('');
}

function statusPill(status) {
  if (status === 'leak' || status === 'missing') return `<span class="sev-pill sev-critical">${esc(status)}</span>`;
  if (status === 'drift') return `<span class="sev-pill sev-warning">${esc(status)}</span>`;
  if (status === 'undocumented') return `<span class="sev-pill sev-info">stray</span>`;
  return `<span class="sev-pill sev-safe">synced</span>`;
}

function renderMatrix(rows) {
  els.matrixBody.innerHTML = rows
    .map(
      (r) => `
      <tr>
        <td class="cell-mono"><strong>${esc(r.key)}</strong></td>
        <td>${statusPill(r.status)}</td>
        <td class="${r.inTemplate ? 'cell-mono' : 'cell-missing'}">${esc(r.templatePreview)}</td>
        <td class="${r.inStaging ? 'cell-mono' : 'cell-missing'}">${esc(r.stagingPreview)}</td>
        <td class="${r.inProduction ? 'cell-mono' : 'cell-missing'}">${esc(r.productionPreview)}</td>
      </tr>`
    )
    .join('');
}

function renderHistory(rows) {
  state.history = rows;
  els.badgeHistory.textContent = rows.length;
  if (!rows.length) {
    els.historyBody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--ink-3);padding:24px;">No scans recorded yet.</td></tr>`;
    return;
  }

  els.historyBody.innerHTML = rows
    .map((h) => {
      const pillCls =
        h.verdict === 'BLOCK_DEPLOY' ? 'sev-critical' : h.verdict === 'WARN_DRIFT' ? 'sev-warning' : 'sev-safe';
      const ts = new Date(h.createdAt).toISOString().replace('T', ' ').slice(0, 19);
      return `
        <tr>
          <td class="cell-mono">${esc(ts)}</td>
          <td>${esc(h.projectLabel)}</td>
          <td><span class="sev-pill ${pillCls}">${esc(h.verdict)}</span></td>
          <td class="cell-mono">${h.totalKeys}</td>
          <td class="cell-mono">${h.secretLeaks}</td>
          <td class="cell-mono">${h.missingKeys}</td>
          <td class="cell-mono">${h.driftWarnings}</td>
        </tr>`;
    })
    .join('');
}

async function loadHealth() {
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    const label =
      data.storageMode === 'postgres'
        ? `PostgreSQL · ${data.schema || 'env_drift_sentinel'}`
        : 'In-Memory fallback';
    els.storageBadge.textContent = `Storage: ${label}`;
  } catch {
    els.storageBadge.textContent = 'Storage: offline';
  }
}

async function loadHistory() {
  try {
    const res = await fetch('/api/history');
    const data = await res.json();
    renderHistory(data.audits || data.items || []);
  } catch (err) {
    console.error('Failed to load history', err);
  }
}

async function runScan() {
  els.scanBtn.disabled = true;
  try {
    const payload = {
      projectLabel: els.projectLabel.value.trim() || 'Untitled Release',
      presetId: state.activePresetId || 'custom',
      templateText: els.inputTemplate.value,
      stagingText: els.inputStaging.value,
      productionText: els.inputProduction.value,
    };
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    renderScan(data);
    loadHistory();
  } catch (err) {
    console.error('Scan failed', err);
  } finally {
    els.scanBtn.disabled = false;
  }
}

function bindEvents() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => setTab(btn.dataset.tab));
  });

  document.querySelectorAll('#severityFilters .filter-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.severityFilter = chip.dataset.sev;
      document.querySelectorAll('#severityFilters .filter-chip').forEach((c) => {
        c.classList.toggle('active', c === chip);
      });
      renderFindings();
    });
  });

  els.scanBtn.addEventListener('click', runScan);
  els.editorScanBtn.addEventListener('click', () => {
    setTab('findings');
    runScan();
  });
  els.refreshHistoryBtn.addEventListener('click', loadHistory);

  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = document.getElementById(btn.dataset.copy);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent);
        const orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => {
          btn.textContent = orig;
        }, 1200);
      } catch {
        btn.textContent = 'Select manually';
      }
    });
  });

  els.motionToggle.addEventListener('click', () => {
    const reduced = document.body.classList.toggle('reduced-motion');
    els.motionToggle.textContent = reduced ? 'Motion: Reduced' : 'Motion: On';
    els.motionToggle.setAttribute('aria-pressed', String(reduced));
  });

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      runScan();
    }
  });
}

async function init() {
  bindEvents();
  await loadHealth();
  const res = await fetch('/api/presets');
  const presetData = await res.json();
  state.presets = Array.isArray(presetData) ? presetData : (presetData.presets || []);
  if (state.presets.length > 0) {
    selectPreset(state.presets[0], true);
  } else {
    loadHistory();
  }
}

init();
