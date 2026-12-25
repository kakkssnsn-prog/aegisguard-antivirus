'use strict';

(() => {
  const RING_CIRCUMFERENCE = 2 * Math.PI * 68; // 427.26

  const state = {
    view: 'dashboard',
    mode: 'full',
    results: [],
    filter: 'all',
    search: '',
    speedSamples: [],
    peakSpeedBps: 0,
    activeScan: null,
    currentExplorerPath: '',
    currentParentPath: null,
    history: [],
  };

  // ---- Utilities ----
  const $ = (id) => document.getElementById(id);

  function fmtBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    const v = bytes / Math.pow(1024, i);
    return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(2)} ${units[i]}`;
  }

  function fmtSpeed(bps) {
    if (!bps || bps <= 0) return '0 MB/s';
    const mb = bps / (1024 * 1024);
    if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB/s`;
    if (mb >= 10) return `${mb.toFixed(0)} MB/s`;
    if (mb >= 1) return `${mb.toFixed(1)} MB/s`;
    return `${(bps / 1024).toFixed(0)} KB/s`;
  }

  function fmtDuration(ms) {
    if (!ms || ms < 1000) return `${Math.max(1, Math.round(ms || 0))} ms`;
    const s = ms / 1000;
    if (s < 60) return `${s.toFixed(1)}s`;
    const m = Math.floor(s / 60);
    const rem = Math.round(s % 60);
    return `${m}m ${rem}s`;
  }

  function fmtDate(iso) {
    if (!iso) return '—';
    try {
      return new Date(iso).toLocaleString('pt-BR');
    } catch {
      return iso;
    }
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function toast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    $('toastContainer').appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(10px)';
      el.style.transition = 'all 0.25s';
      setTimeout(() => el.remove(), 260);
    }, 3800);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Erro HTTP ${res.status}`);
    return data;
  }

  // ---- Navigation ----
  const VIEW_META = {
    dashboard: ['Painel de Proteção', 'Análise em streaming O(1) RAM para arquivos de qualquer tamanho'],
    scanner: ['Verificação em Tempo Real', 'Acompanhe telemetria, throughput MB/s e inspeção estrutural ao vivo'],
    quarantine: ['Cofre de Quarentena', 'Gerencie, restaure ou exclua permanentemente ameaças isoladas'],
    history: ['Histórico & Relatórios', 'Registro completo de auditoria das verificações anteriores'],
    rules: ['Assinaturas & Laboratório', 'Regras compiladas no motor DFA e gerador seguro de testes'],
  };

  function switchView(viewName) {
    state.view = viewName;
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    const [title, sub] = VIEW_META[viewName] || VIEW_META.dashboard;
    $('pageTitle').textContent = title;
    $('pageSubtitle').textContent = sub;

    if (viewName === 'quarantine') loadQuarantine();
    if (viewName === 'history') loadHistory();
    if (viewName === 'rules') {
      loadRules();
      loadIntel();
      loadIntegration();
    }
  }

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  document.querySelectorAll('[data-goto]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.goto));
  });

  // Mode toggle
  document.querySelectorAll('.mode-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.mode = btn.dataset.mode;
      document.querySelectorAll('.mode-btn').forEach((b) => b.classList.toggle('active', b === btn));
      toast(
        state.mode === 'turbo'
          ? 'Modo Turbo ativado: arquivos >128MB usam análise estrutural + amostragem estratificada.'
          : 'Modo Completo 100% ativado: leitura integral byte-a-byte com SHA-256.',
        'info'
      );
    });
  });

  // ---- Live Speed Sparkline Canvas ----
  function drawSparkline() {
    const canvas = $('speedChart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    // Subtle horizontal grid lines
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.1)';
    ctx.lineWidth = 1;
    for (let y = 20; y < h; y += 26) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const samples = state.speedSamples;
    if (samples.length < 2) {
      ctx.fillStyle = 'rgba(148, 163, 184, 0.35)';
      ctx.font = '11px Segoe UI';
      ctx.fillText('Aguardando telemetria de leitura...', 12, h / 2 + 4);
      return;
    }

    const maxVal = Math.max(10 * 1024 * 1024, ...samples) * 1.15;
    const stepX = w / (samples.length - 1);

    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, 'rgba(0, 229, 255, 0.38)');
    grad.addColorStop(1, 'rgba(0, 229, 255, 0.0)');

    ctx.beginPath();
    samples.forEach((v, idx) => {
      const x = idx * stepX;
      const y = h - 6 - (v / maxVal) * (h - 14);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = '#00e5ff';
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
  }

  // ---- Ring & Theme Updates ----
  function setRingProgress(el, pct) {
    const clamped = Math.max(0, Math.min(100, pct || 0));
    const offset = RING_CIRCUMFERENCE * (1 - clamped / 100);
    el.style.strokeDashoffset = offset.toFixed(2);
  }

  function updateThemeState(snap) {
    let theme = 'safe';
    if (snap && (snap.state === 'scanning' || snap.state === 'preparing' || snap.state === 'paused')) {
      theme = snap.infectedCount > 0 ? 'infected' : 'scanning';
    } else if (snap && snap.infectedCount > 0) {
      theme = 'infected';
    } else if (snap && snap.suspiciousCount > 0) {
      theme = 'suspicious';
    }
    document.body.setAttribute('data-theme-state', theme);
  }

  function renderScanProgress(snap) {
    state.activeScan = snap;
    updateThemeState(snap);

    const isRunning = snap.state === 'scanning' || snap.state === 'preparing';
    const isPaused = snap.state === 'paused';
    const isActive = isRunning || isPaused;

    $('navScanPulse').classList.toggle('hidden', !isActive);
    $('pauseScanBtn').classList.toggle('hidden', !isRunning);
    $('resumeScanBtn').classList.toggle('hidden', !isPaused);
    $('cancelScanBtn').classList.toggle('hidden', !isActive);

    // Scanner ring
    $('scanRadar').classList.toggle('scanning', isRunning);
    setRingProgress($('scanRingFill'), snap.percent);
    $('scanPct').textContent = `${Math.round(snap.percent || 0)}%`;
    $('scanStateMini').textContent =
      snap.state === 'scanning' ? 'ANALISANDO' :
      snap.state === 'preparing' ? 'MAPEANDO' :
      snap.state === 'paused' ? 'PAUSADO' :
      snap.state === 'cancelled' ? 'CANCELADO' :
      snap.infectedCount > 0 ? 'AMEAÇA!' :
      snap.suspiciousCount > 0 ? 'SUSPEITO' : 'LIMPO';

    // Dashboard Hero ring sync
    $('heroRadar').classList.toggle('scanning', isRunning);
    if (isActive) {
      setRingProgress($('heroRingFill'), snap.percent);
      $('heroShieldIcon').classList.add('hidden');
      $('heroPct').classList.remove('hidden');
      $('heroPct').textContent = `${Math.round(snap.percent || 0)}%`;
      $('heroStatusTag').className = 'status-tag scanning';
      $('heroStatusTag').textContent = isPaused ? 'VERIFICAÇÃO PAUSADA' : 'VERIFICAÇÃO EM ANDAMENTO';
      $('heroTitle').textContent = snap.label || 'Analisando arquivos...';
      $('heroDesc').textContent = snap.currentFile
        ? `${snap.currentFile.phase || 'Varrendo'} — ${snap.currentFile.fileName} (${fmtSpeed(snap.speedBps)})`
        : `Processando ${snap.scannedFiles}/${snap.totalFiles} arquivos...`;
    } else {
      setRingProgress($('heroRingFill'), 100);
      $('heroShieldIcon').classList.remove('hidden');
      $('heroPct').classList.add('hidden');
      if (snap.infectedCount > 0) {
        $('heroStatusTag').className = 'status-tag infected';
        $('heroStatusTag').textContent = `${snap.infectedCount} AMEAÇA(S) DETECTADA(S)`;
        $('heroTitle').textContent = 'Ação recomendada: revise ou mova para a quarentena';
      } else if (snap.suspiciousCount > 0) {
        $('heroStatusTag').className = 'status-tag suspicious';
        $('heroStatusTag').textContent = `${snap.suspiciousCount} ARQUIVO(S) SUSPEITO(S)`;
        $('heroTitle').textContent = 'Anomalias heurísticas encontradas na última verificação';
      } else {
        $('heroStatusTag').className = 'status-tag safe';
        $('heroStatusTag').textContent = 'SISTEMA PROTEGIDO';
        $('heroTitle').textContent = 'Nenhuma ameaça detectada na última verificação';
      }
      $('heroDesc').textContent = `${snap.scannedFiles} arquivo(s) (${fmtBytes(snap.scannedBytes)}) verificados em ${fmtDuration(snap.elapsedMs)} à média de ${fmtSpeed(snap.avgSpeedBps)}.`;
    }

    // Scanner metadata
    $('scanJobTitle').textContent = snap.label || 'Verificação';
    const phaseText = snap.currentFile?.phase || (snap.state === 'completed' ? 'Verificação concluída com sucesso' : snap.state === 'cancelled' ? 'Verificação cancelada pelo usuário' : 'Preparando...');
    $('scanPhasePill').textContent = phaseText;

    if (snap.currentFile) {
      $('cfName').textContent = snap.currentFile.filePath || snap.currentFile.fileName;
      $('cfBytes').textContent = `${fmtBytes(snap.currentFile.bytesDone)} / ${fmtBytes(snap.currentFile.fileSize)}`;
      $('cfProgressBar').style.width = `${Math.min(100, snap.currentFile.percent || 0)}%`;
    } else {
      $('cfName').textContent = snap.state === 'completed'
        ? `Concluído: ${snap.scannedFiles} arquivo(s) inspecionado(s)`
        : 'Pronto';
      $('cfBytes').textContent = `${fmtBytes(snap.scannedBytes)} / ${fmtBytes(snap.totalBytes)}`;
      $('cfProgressBar').style.width = `${snap.state === 'completed' ? 100 : (snap.percent || 0)}%`;
    }

    $('teleSpeed').textContent = fmtSpeed(snap.speedBps);
    $('teleBytes').textContent = fmtBytes(snap.scannedBytes);
    $('teleFiles').textContent = `${snap.scannedFiles} / ${snap.totalFiles}`;
    $('teleTime').textContent = isRunning && snap.etaSeconds > 0
      ? `${fmtDuration(snap.elapsedMs)} • ETA ${snap.etaSeconds}s`
      : fmtDuration(snap.elapsedMs);
    $('teleClean').textContent = String(snap.cleanCount || 0);
    $('teleThreats').textContent = String((snap.infectedCount || 0) + (snap.suspiciousCount || 0));

    if (snap.speedBps > state.peakSpeedBps) state.peakSpeedBps = snap.speedBps;
    $('sparkPeak').textContent = `Pico: ${fmtSpeed(Math.max(state.peakSpeedBps, snap.peakSpeedBps || 0))}`;

    if (isRunning && snap.speedBps > 0) {
      state.speedSamples.push(snap.speedBps);
      if (state.speedSamples.length > 48) state.speedSamples.shift();
      drawSparkline();
    }
  }

  // ---- Results Table Rendering ----
  function statusBadgeHtml(status) {
    const map = {
      clean: ['badge-clean', '✓ Limpo'],
      suspicious: ['badge-suspicious', '⚠ Suspeito'],
      infected: ['badge-infected', '☠ Ameaça'],
      whitelisted: ['badge-whitelisted', '★ Permitido'],
      error: ['badge-error', '! Erro'],
    };
    const [cls, label] = map[status] || map.error;
    return `<span class="badge ${cls}">${label}</span>`;
  }

  function renderResultsTable() {
    const all = state.results;
    const infected = all.filter((r) => r.status === 'infected');
    const suspicious = all.filter((r) => r.status === 'suspicious');
    const clean = all.filter((r) => r.status === 'clean' || r.status === 'whitelisted');

    $('cntAll').textContent = all.length;
    $('cntInfected').textContent = infected.length;
    $('cntSuspicious').textContent = suspicious.length;
    $('cntClean').textContent = clean.length;

    const q = state.search.trim().toLowerCase();
    const filtered = all.filter((r) => {
      if (state.filter === 'infected' && r.status !== 'infected') return false;
      if (state.filter === 'suspicious' && r.status !== 'suspicious') return false;
      if (state.filter === 'clean' && r.status !== 'clean' && r.status !== 'whitelisted') return false;
      if (q) {
        const hay = `${r.fileName} ${r.filePath} ${r.primaryThreat || ''} ${r.magic?.label || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    // Show threats first, then most recent
    filtered.sort((a, b) => (b.score || 0) - (a.score || 0));

    const tbody = $('resultsTableBody');
    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">Nenhum resultado corresponde ao filtro atual.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .slice(0, 250)
      .map((r) => {
        const idx = state.results.indexOf(r);
        const riskColor = r.score >= 60 ? '#ef4444' : r.score >= 25 ? '#f59e0b' : '#10b981';
        const canQuarantine = !r.isStreamUpload && (r.status === 'infected' || r.status === 'suspicious') && !r._quarantined;

        const displayEnt = (r.peInfo && r.peInfo.maxSectionEntropy != null && r.peInfo.maxSectionEntropy > 0)
          ? r.peInfo.maxSectionEntropy
          : r.entropy;
        const entTitle = (r.peInfo && r.peInfo.maxSectionEntropy != null)
          ? `Entropia máx. por seção: ${r.peInfo.maxSectionEntropy.toFixed(2)}/8 | Global: ${(r.entropy || 0).toFixed(2)}/8`
          : `Entropia global: ${(r.entropy || 0).toFixed(2)}/8`;

        return `
          <tr class="clickable-row" data-row-inspect="${idx}">
            <td>${statusBadgeHtml(r.status)}</td>
            <td>
              <div class="file-cell-name" title="${escapeHtml(r.fileName)}">${escapeHtml(r.fileName)}</div>
              <div class="file-cell-path mono" title="${escapeHtml(r.filePath)}">${escapeHtml(r.filePath)}</div>
            </td>
            <td class="mono" style="white-space:nowrap">${fmtBytes(r.size)}</td>
            <td class="mono col-entropy" style="white-space:nowrap" title="${escapeHtml(entTitle)}">${displayEnt != null ? `${displayEnt.toFixed(2)}/8` : '—'}</td>
            <td>
              <div class="risk-bar">
                <div class="risk-track"><div class="risk-fill" style="width:${r.score || 0}%;background:${riskColor}"></div></div>
                <span class="mono">${r.score || 0}</span>
              </div>
            </td>
            <td>
              <div class="detect-cell" title="${escapeHtml(r.primaryThreat || r.magic?.label || r.error || 'Limpo')}" style="font-weight:600;color:${r.primaryThreat ? '#fca5a5' : 'var(--text-secondary)'}">
                ${escapeHtml(r.primaryThreat || r.magic?.label || r.error || 'Limpo')}
              </div>
              <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(r.scanCoverage || '')}${r.findings && r.findings.length > 1 ? ` • ${r.findings.length} alertas` : ''}</div>
            </td>
            <td class="mono col-speed" style="white-space:nowrap">${fmtSpeed(r.speedBps)}<br/><span style="font-size:10.5px;color:var(--text-muted)">${fmtDuration(r.durationMs)}</span></td>
            <td class="actions-cell">
              <div style="display:flex;gap:5px;align-items:center;">
                <button class="btn btn-secondary btn-xs" data-inspect="${idx}">Detalhes</button>
                ${canQuarantine ? `<button class="btn btn-danger btn-xs" data-quarantine="${idx}" title="Mover para Quarentena">🔒</button>` : ''}
                ${r._quarantined ? `<span class="badge badge-whitelisted">Isolado</span>` : ''}
              </div>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  $('resultFilters').addEventListener('click', (e) => {
    const btn = e.target.closest('.filter-tab');
    if (!btn) return;
    state.filter = btn.dataset.filter;
    document.querySelectorAll('.filter-tab').forEach((b) => b.classList.toggle('active', b === btn));
    renderResultsTable();
  });

  $('resultSearchInput').addEventListener('input', (e) => {
    state.search = e.target.value;
    renderResultsTable();
  });

  $('resultsTableBody').addEventListener('click', async (e) => {
    const qBtn = e.target.closest('[data-quarantine]');
    if (qBtn) {
      e.stopPropagation();
      const r = state.results[Number(qBtn.dataset.quarantine)];
      if (r) await moveResultToQuarantine(r);
      return;
    }
    const inspBtn = e.target.closest('[data-inspect]');
    if (inspBtn) {
      e.stopPropagation();
      const r = state.results[Number(inspBtn.dataset.inspect)];
      if (r) openInspector(r);
      return;
    }
    const row = e.target.closest('[data-row-inspect]');
    if (row) {
      const r = state.results[Number(row.dataset.rowInspect)];
      if (r) openInspector(r);
    }
  });

  // ---- File Inspector Modal ----
  function openInspector(r) {
    $('inspBadgeWrap').innerHTML = statusBadgeHtml(r.status);
    $('inspTitle').textContent = r.fileName;
    $('inspPath').textContent = r.filePath;

    const entropyBarsHtml = (r.entropyProfile && r.entropyProfile.length > 0)
      ? `<div class="entropy-bars">${r.entropyProfile
          .map((v) => {
            const pct = Math.max(8, (v / 8) * 100);
            const col = v >= 7.3 ? '#ef4444' : v >= 6.2 ? '#f59e0b' : '#00e5ff';
            return `<div class="entropy-bar" style="height:${pct}%;background:${col}" title="Entropia do bloco: ${v.toFixed(2)} / 8.0"></div>`;
          })
          .join('')}</div>`
      : '';

    const allCracked = (r.crackedArtifacts && r.crackedArtifacts.length > 0)
      ? r.crackedArtifacts
      : (r.peInfo && r.peInfo.crackedArtifacts ? r.peInfo.crackedArtifacts : []);

    const cryptoHtml = allCracked.length > 0
      ? `
        <div>
          <h4 style="margin-bottom:8px;font-size:13px;color:#f87171;">🔓 Criptoanálise Automática — Cargas Cifradas Quebradas (${allCracked.length})</h4>
          <div style="display:flex;flex-direction:column;gap:6px;">
            ${allCracked.map((a) => `
              <div class="finding-card">
                <div class="finding-head">
                  <span class="finding-name">${escapeHtml(a.label)}</span>
                  <span class="mono" style="font-size:11px;color:var(--cyan)">${escapeHtml(a.cipher)} Chave ${escapeHtml(a.key)} • Offset 0x${(a.offset || 0).toString(16).toUpperCase()}</span>
                </div>
                <div class="finding-desc mono">Texto decifrado: "${escapeHtml(a.decoded)}"</div>
              </div>
            `).join('')}
          </div>
        </div>
      `
      : '';

    const hiddenApisHtml = (r.peInfo && r.peInfo.hiddenDynamicApis && r.peInfo.hiddenDynamicApis.length > 0)
      ? `
        <div>
          <h4 style="margin-bottom:6px;font-size:13px;color:#fbbf24;">🕵️ APIs Dinâmicas Ocultas da IAT (${r.peInfo.hiddenDynamicApis.length})</h4>
          <div style="display:flex;flex-wrap:wrap;gap:6px;">
            ${r.peInfo.hiddenDynamicApis.map((apiName) => `<span class="badge badge-suspicious mono">${escapeHtml(apiName)}</span>`).join('')}
          </div>
        </div>
      `
      : '';

    const peHtml = r.peInfo
      ? `
        <div>
          <h4 style="margin-bottom:8px;font-size:13px;">Análise Estrutural PE (Windows Executável)</h4>
          <div class="insp-grid">
            <div class="insp-stat"><div class="insp-stat-label">Arquitetura</div><div class="insp-stat-val">${escapeHtml(r.peInfo.architecture)}</div></div>
            <div class="insp-stat"><div class="insp-stat-label">Subsistema</div><div class="insp-stat-val">${escapeHtml(r.peInfo.subsystem)}</div></div>
            <div class="insp-stat"><div class="insp-stat-label">Assinatura / Evasão</div><div class="insp-stat-val">${r.peInfo.hasAuthenticode ? 'Assinado (Authenticode)' : 'Não Assinado'}${r.peInfo.importless ? ' • ⚠ SEM IMPORTS' : ''}${r.peInfo.hasTls ? ' • ⚠ TLS' : ''}</div></div>
            <div class="insp-stat"><div class="insp-stat-label">Seções / APIs IAT</div><div class="insp-stat-val">${r.peInfo.sections.length} seções • ${r.peInfo.importedApiCount} APIs (${r.peInfo.importedDllCount} DLLs)</div></div>
            <div class="insp-stat"><div class="insp-stat-label">EntryPoint</div><div class="insp-stat-val mono">${escapeHtml(r.peInfo.entryPointRva)}${r.peInfo.entryPointSection ? ` (${escapeHtml(r.peInfo.entryPointSection)})` : ''}</div></div>
            <div class="insp-stat"><div class="insp-stat-label">Overlay Extra</div><div class="insp-stat-val mono">${fmtBytes(r.peInfo.overlaySize)}</div></div>
          </div>
          <div class="table-wrap" style="margin-top:8px;">
            <table class="data-table">
              <thead><tr><th>Seção</th><th>Tam. Raw</th><th>Entropia Útil</th><th>Pico 128B/256B</th><th>Data-Flow</th><th>Permissões</th></tr></thead>
              <tbody>
                ${r.peInfo.sections.map((s) => {
                  let dfBadge = '—';
                  if (s.dataFlow) {
                    if (!s.dataFlow.referenced) {
                      dfBadge = '<span class="badge badge-infected">0% (Não lida)</span>';
                    } else if (s.dataFlow.isInertCarrier) {
                      dfBadge = `<span class="badge badge-infected">Inerte (${s.dataFlow.estimatedBytesConsumed}B / ${s.dataFlow.consumptionPercent}%)</span>`;
                    } else {
                      dfBadge = `<span class="badge badge-clean">Consumida (${s.dataFlow.hasLoop ? 'Loop' : 'Bloco'})</span>`;
                    }
                  }
                  return `
                  <tr>
                    <td class="mono">${escapeHtml(s.name)}</td>
                    <td class="mono">${fmtBytes(s.rawSize)}</td>
                    <td class="mono">${(s.trimmedEntropy ?? s.entropy).toFixed(2)}/8</td>
                    <td class="mono">${s.peak256 ? `${s.peak256.toFixed(2)}/8` : s.peak128 ? `${s.peak128.toFixed(2)}/7` : '—'}</td>
                    <td>${dfBadge}</td>
                    <td>${s.rwx ? '<span class="badge badge-infected">RWX (Anômalo)</span>' : (s.executable ? 'RX (Código)' : s.writable ? 'RW (Dados)' : 'R')}</td>
                  </tr>
                `;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>
      `
      : '';

    const archiveHtml = r.archiveInfo
      ? `
        <div>
          <h4 style="margin-bottom:8px;font-size:13px;">Análise de Contêiner Compactado (ZIP / Office)</h4>
          <div class="insp-grid">
            <div class="insp-stat"><div class="insp-stat-label">Entradas</div><div class="insp-stat-val">${r.archiveInfo.totalEntries} arquivos internos</div></div>
            <div class="insp-stat"><div class="insp-stat-label">Razão Compressão</div><div class="insp-stat-val mono">${r.archiveInfo.compressionRatio}x</div></div>
            <div class="insp-stat"><div class="insp-stat-label">Macros VBA</div><div class="insp-stat-val">${r.archiveInfo.hasMacros ? '⚠ Detectado' : 'Não detectado'}</div></div>
          </div>
        </div>
      `
      : '';

    const findingsHtml = (r.findings && r.findings.length > 0)
      ? `
        <div>
          <h4 style="margin-bottom:8px;font-size:13px;">Evidências & Detecções (${r.findings.length})</h4>
          <div style="display:flex;flex-direction:column;gap:8px;">
            ${r.findings.map((f) => `
              <div class="finding-card ${f.severity}">
                <div class="finding-head">
                  <span class="finding-name">${escapeHtml(f.name)}</span>
                  <span class="mono" style="font-size:11px;color:var(--text-muted)">${escapeHtml(f.id)} • +${f.score} pts • Offset 0x${(f.offset || 0).toString(16).toUpperCase()}</span>
                </div>
                <div class="finding-desc">${escapeHtml(f.description)}</div>
              </div>
            `).join('')}
          </div>
        </div>
      `
      : `<div class="finding-card low" style="border-left-color:var(--safe);"><div class="finding-name">Nenhuma assinatura maliciosa ou anomalia detectada.</div><div class="finding-desc">O arquivo passou por todas as camadas do motor AegisGuard sem alertas.</div></div>`;

    $('inspectorBody').innerHTML = `
      <div class="insp-grid">
        <div class="insp-stat"><div class="insp-stat-label">Pontuação de Risco</div><div class="insp-stat-val">${r.score || 0} / 100</div></div>
        <div class="insp-stat"><div class="insp-stat-label">Tamanho / Cobertura</div><div class="insp-stat-val">${fmtBytes(r.size)} (${escapeHtml(r.scanCoverage || '100%')})</div></div>
        <div class="insp-stat"><div class="insp-stat-label">Velocidade / Tempo</div><div class="insp-stat-val mono">${fmtSpeed(r.speedBps)} • ${fmtDuration(r.durationMs)}</div></div>
        <div class="insp-stat"><div class="insp-stat-label">Tipo Real (Magic)</div><div class="insp-stat-val">${escapeHtml(r.magic?.label || 'Desconhecido')}</div></div>
        <div class="insp-stat"><div class="insp-stat-label">Entropia Global / Pico</div><div class="insp-stat-val mono">${r.entropy != null ? `${r.entropy.toFixed(3)} / ${r.peakEntropy?.toFixed(3)}` : '—'}</div></div>
        <div class="insp-stat"><div class="insp-stat-label">MD5</div><div class="insp-stat-val mono" style="font-size:11px;">${escapeHtml(r.md5 || 'N/D (Modo Turbo)')}</div></div>
      </div>
      ${r.sha256 ? `<div class="insp-stat"><div class="insp-stat-label">SHA-256</div><div class="insp-stat-val mono" style="font-size:11.5px;">${escapeHtml(r.sha256)}</div></div>` : ''}
      ${entropyBarsHtml ? `<div><h4 style="margin-bottom:6px;font-size:13px;">Perfil de Entropia por Bloco (0.0 – 8.0 bits/byte)</h4>${entropyBarsHtml}</div>` : ''}
      ${findingsHtml}
      ${cryptoHtml}
      ${hiddenApisHtml}
      ${peHtml}
      ${archiveHtml}
    `;

    const canQuarantine = !r.isStreamUpload && !r._quarantined && r.status !== 'clean';
    const canWhitelist = !r.isStreamUpload;
    $('inspectorFooter').innerHTML = `
      ${canWhitelist ? `<button class="btn btn-secondary btn-sm" id="inspWhitelistBtn">Permitir (Whitelist)</button>` : ''}
      ${canQuarantine ? `<button class="btn btn-danger btn-sm" id="inspQuarantineBtn">Mover para Quarentena</button>` : ''}
      <button class="btn btn-primary btn-sm" id="inspCloseOkBtn">Fechar</button>
    `;

    $('inspCloseOkBtn').onclick = () => $('inspectorModal').classList.add('hidden');
    if ($('inspQuarantineBtn')) {
      $('inspQuarantineBtn').onclick = async () => {
        await moveResultToQuarantine(r);
        $('inspectorModal').classList.add('hidden');
      };
    }
    if ($('inspWhitelistBtn')) {
      $('inspWhitelistBtn').onclick = async () => {
        try {
          await api('/api/whitelist/add', {
            method: 'POST',
            body: JSON.stringify({ filePath: r.filePath, sha256: r.sha256, note: r.fileName }),
          });
          toast(`"${r.fileName}" adicionado à Whitelist.`, 'safe');
          $('inspectorModal').classList.add('hidden');
        } catch (err) {
          toast(err.message, 'danger');
        }
      };
    }

    $('inspectorModal').classList.remove('hidden');
  }

  $('closeInspectorBtn').addEventListener('click', () => $('inspectorModal').classList.add('hidden'));

  async function moveResultToQuarantine(r) {
    try {
      await api('/api/quarantine/move', {
        method: 'POST',
        body: JSON.stringify({
          filePath: r.filePath,
          threatName: r.primaryThreat || 'Ameaça Detectada',
          score: r.score,
          sha256: r.sha256,
          findings: r.findings,
        }),
      });
      r._quarantined = true;
      renderResultsTable();
      loadStatus();
      toast(`"${r.fileName}" isolado com segurança no cofre de quarentena.`, 'safe');
    } catch (err) {
      toast(err.message, 'danger');
    }
  }

  // ---- Starting Scans ----
  async function startDiskScan(payload) {
    try {
      state.results = [];
      state.speedSamples = [];
      state.peakSpeedBps = 0;
      renderResultsTable();
      drawSparkline();
      switchView('scanner');

      await api('/api/scan/start', {
        method: 'POST',
        body: JSON.stringify({ ...payload, mode: state.mode }),
      });
    } catch (err) {
      toast(err.message, 'danger');
    }
  }

  async function pickNativeAndScan(kind) {
    try {
      toast(kind === 'folder' ? 'Abrindo seletor de pasta do Windows...' : 'Abrindo seletor de arquivos do Windows...', 'info');
      const res = await api('/api/dialog/pick', {
        method: 'POST',
        body: JSON.stringify({ kind }),
      });
      if (res.paths && res.paths.length > 0) {
        await startDiskScan({ targets: res.paths });
      }
    } catch (err) {
      toast(`Não foi possível abrir o seletor nativo (${err.message}). Use o Explorador de Disco.`, 'amber');
      openExplorerModal();
    }
  }

  // Stream Drag & Drop files directly over HTTP without buffering!
  async function streamUploadedFiles(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    state.results = [];
    state.speedSamples = [];
    state.peakSpeedBps = 0;
    renderResultsTable();
    switchView('scanner');

    for (const file of files) {
      try {
        const res = await fetch('/api/scan/stream', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-File-Name': encodeURIComponent(file.name),
            'X-File-Size': String(file.size),
          },
          body: file,
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Erro no streaming');
      } catch (err) {
        toast(`Erro ao analisar ${file.name}: ${err.message}`, 'danger');
      }
    }
  }

  // Wire buttons
  $('topQuickScanBtn').addEventListener('click', () => startDiskScan({ preset: 'quick' }));
  $('chipQuickScan').addEventListener('click', () => startDiskScan({ preset: 'quick' }));
  $('chipLabScan').addEventListener('click', () => startDiskScan({ preset: 'samples' }));
  $('chipGoLab').addEventListener('click', () => switchView('rules'));

  $('dashPickFileBtn').addEventListener('click', () => pickNativeAndScan('file'));
  $('dashPickFolderBtn').addEventListener('click', () => pickNativeAndScan('folder'));
  $('scannerPickFileBtn').addEventListener('click', () => pickNativeAndScan('file'));
  $('scannerPickFolderBtn').addEventListener('click', () => pickNativeAndScan('folder'));

  $('dashOpenExplorerBtn').addEventListener('click', () => openExplorerModal());
  $('scannerExplorerBtn').addEventListener('click', () => openExplorerModal());

  $('scanDirectPathBtn').addEventListener('click', () => {
    const val = $('directPathInput').value.trim().replace(/^"|"$/g, '');
    if (!val) return toast('Digite ou cole um caminho de arquivo ou pasta.', 'amber');
    startDiskScan({ targets: [val] });
  });
  $('directPathInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') $('scanDirectPathBtn').click();
  });

  // Pause / Resume / Cancel
  $('pauseScanBtn').addEventListener('click', () => api('/api/scan/pause', { method: 'POST' }));
  $('resumeScanBtn').addEventListener('click', () => api('/api/scan/resume', { method: 'POST' }));
  $('cancelScanBtn').addEventListener('click', () => api('/api/scan/cancel', { method: 'POST' }));

  // Drag & Drop handlers
  const dropzone = $('dashDropzone');
  const hiddenInput = $('hiddenFileInput');

  $('dropzoneBrowseBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    hiddenInput.click();
  });
  dropzone.addEventListener('click', () => hiddenInput.click());
  hiddenInput.addEventListener('change', (e) => {
    if (e.target.files?.length) streamUploadedFiles(e.target.files);
    hiddenInput.value = '';
  });

  ['dragenter', 'dragover'].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
  });
  ['dragleave', 'drop'].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
    });
  });
  dropzone.addEventListener('drop', (e) => {
    if (e.dataTransfer?.files?.length) {
      streamUploadedFiles(e.dataTransfer.files);
    }
  });

  // ---- Built-in Disk File Explorer Modal ----
  async function loadExplorerDir(targetPath = '') {
    try {
      const data = await api(`/api/fs/list${targetPath ? `?path=${encodeURIComponent(targetPath)}` : ''}`);
      state.currentExplorerPath = data.currentPath;
      state.currentParentPath = data.parentPath;
      $('explorerPathInput').value = data.currentPath;

      const pills = [
        ...(data.shortcuts || []).map((s) => `<button class="chip" data-exp-dir="${escapeHtml(s.path)}">📁 ${escapeHtml(s.label)}</button>`),
        ...(data.drives || []).map((d) => `<button class="chip" data-exp-dir="${escapeHtml(d)}">💽 ${escapeHtml(d)}</button>`),
      ];
      $('explorerDrives').innerHTML = pills.join('');

      if (!data.items || data.items.length === 0) {
        $('explorerList').innerHTML = `<div class="empty-mini">Esta pasta está vazia.</div>`;
        return;
      }

      $('explorerList').innerHTML = data.items
        .map((it) => `
          <div class="exp-row" data-path="${escapeHtml(it.path)}" data-isdir="${it.isDir ? '1' : '0'}">
            <div class="exp-left">
              <span>${it.isDir ? '📁' : '📄'}</span>
              <span class="exp-name">${escapeHtml(it.name)}</span>
            </div>
            <div style="display:flex;align-items:center;gap:10px;flex-shrink:0;">
              <span class="mono" style="font-size:11.5px;color:var(--text-muted)">${it.isDir ? 'Pasta' : fmtBytes(it.size)}</span>
              <button class="btn btn-primary btn-xs" data-exp-scan="${escapeHtml(it.path)}">Verificar</button>
            </div>
          </div>
        `)
        .join('');
    } catch (err) {
      toast(err.message, 'danger');
    }
  }

  function openExplorerModal() {
    $('explorerModal').classList.remove('hidden');
    loadExplorerDir(state.currentExplorerPath || '');
  }

  $('closeExplorerBtn').addEventListener('click', () => $('explorerModal').classList.add('hidden'));
  $('explorerUpBtn').addEventListener('click', () => {
    if (state.currentParentPath) loadExplorerDir(state.currentParentPath);
  });
  $('explorerGoBtn').addEventListener('click', () => loadExplorerDir($('explorerPathInput').value.trim()));
  $('explorerPathInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') loadExplorerDir($('explorerPathInput').value.trim());
  });
  $('explorerScanCurrentBtn').addEventListener('click', () => {
    if (!state.currentExplorerPath) return;
    $('explorerModal').classList.add('hidden');
    startDiskScan({ targets: [state.currentExplorerPath] });
  });
  $('explorerDrives').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-exp-dir]');
    if (btn) loadExplorerDir(btn.dataset.expDir);
  });
  $('explorerList').addEventListener('click', (e) => {
    const scanBtn = e.target.closest('[data-exp-scan]');
    if (scanBtn) {
      e.stopPropagation();
      $('explorerModal').classList.add('hidden');
      startDiskScan({ targets: [scanBtn.dataset.expScan] });
      return;
    }
    const row = e.target.closest('.exp-row');
    if (row && row.dataset.isdir === '1') {
      loadExplorerDir(row.dataset.path);
    }
  });

  // ---- Quarantine View ----
  async function loadQuarantine() {
    try {
      const { items } = await api('/api/quarantine');
      const badge = $('navQuarantineCount');
      badge.textContent = items.length;
      badge.classList.toggle('has-items', items.length > 0);
      $('kpiQuarantine').textContent = items.length;

      const tbody = $('quarantineTableBody');
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">A quarentena está vazia. Nenhuma ameaça isolada.</td></tr>`;
        return;
      }

      tbody.innerHTML = items
        .map((q) => `
          <tr>
            <td style="font-weight:600">${escapeHtml(q.fileName)}</td>
            <td><span class="badge badge-infected">${escapeHtml(q.threatName)}</span></td>
            <td class="mono" style="font-size:11.5px;color:var(--text-secondary);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(q.originalPath)}">${escapeHtml(q.originalPath)}</td>
            <td class="mono">${fmtBytes(q.size)}</td>
            <td style="font-size:12px;color:var(--text-secondary)">${fmtDate(q.quarantinedAt)}</td>
            <td>
              <div style="display:flex;gap:6px;">
                <button class="btn btn-safe btn-xs" data-q-restore="${escapeHtml(q.id)}">Restaurar</button>
                <button class="btn btn-danger btn-xs" data-q-delete="${escapeHtml(q.id)}">Excluir</button>
              </div>
            </td>
          </tr>
        `)
        .join('');
    } catch (err) {
      toast(err.message, 'danger');
    }
  }

  $('quarantineTableBody').addEventListener('click', async (e) => {
    const rBtn = e.target.closest('[data-q-restore]');
    if (rBtn) {
      try {
        const res = await api('/api/quarantine/restore', { method: 'POST', body: JSON.stringify({ id: rBtn.dataset.qRestore }) });
        toast(`Arquivo restaurado em: ${res.restoredPath}`, 'safe');
        loadQuarantine();
      } catch (err) { toast(err.message, 'danger'); }
      return;
    }
    const dBtn = e.target.closest('[data-q-delete]');
    if (dBtn) {
      try {
        await api('/api/quarantine/delete', { method: 'POST', body: JSON.stringify({ id: dBtn.dataset.qDelete }) });
        toast('Arquivo excluído permanentemente da quarentena.', 'info');
        loadQuarantine();
      } catch (err) { toast(err.message, 'danger'); }
    }
  });

  $('purgeQuarantineBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/quarantine/purge', { method: 'POST' });
      toast(`${res.removed} item(ns) removido(s) permanentemente.`, 'info');
      loadQuarantine();
    } catch (err) { toast(err.message, 'danger'); }
  });

  // ---- History View ----
  async function loadHistory() {
    try {
      const { history } = await api('/api/history');
      state.history = history || [];

      const tbody = $('historyTableBody');
      if (!state.history.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">Nenhum histórico salvo ainda.</td></tr>`;
      } else {
        tbody.innerHTML = state.history
          .map((h) => {
            const threats = (h.infectedCount || 0) + (h.suspiciousCount || 0);
            const badge = h.infectedCount > 0
              ? `<span class="badge badge-infected">${h.infectedCount} Ameaça(s)</span>`
              : h.suspiciousCount > 0
                ? `<span class="badge badge-suspicious">${h.suspiciousCount} Suspeito(s)</span>`
                : `<span class="badge badge-clean">Limpo</span>`;
            return `
              <tr>
                <td style="font-size:12px;">${fmtDate(h.finishedAt)}</td>
                <td style="font-weight:600;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(h.label)}">${escapeHtml(h.label)}</td>
                <td><span class="hint-tag">${h.mode === 'turbo' ? 'Turbo' : 'Completo'}</span></td>
                <td class="mono">${h.scannedFiles}</td>
                <td class="mono">${fmtBytes(h.scannedBytes)}</td>
                <td class="mono text-cyan">${fmtSpeed(h.avgSpeedBps)}</td>
                <td class="mono">${fmtDuration(h.elapsedMs)}</td>
                <td>${badge}${threats > 0 ? '' : ''}</td>
              </tr>
            `;
          })
          .join('');
      }

      // Dashboard recent list
      const dashList = $('dashRecentList');
      if (!state.history.length) {
        dashList.innerHTML = `<div class="empty-mini">Nenhuma verificação realizada ainda.</div>`;
      } else {
        dashList.innerHTML = state.history
          .slice(0, 4)
          .map((h) => `
            <div class="recent-item">
              <div>
                <div class="recent-title" title="${escapeHtml(h.label)}">${escapeHtml(h.label)}</div>
                <div class="recent-meta">${fmtDate(h.finishedAt)} • ${h.scannedFiles} arq. • ${fmtBytes(h.scannedBytes)} • ${fmtSpeed(h.avgSpeedBps)}</div>
              </div>
              ${h.infectedCount > 0
                ? `<span class="badge badge-infected">${h.infectedCount} Ameaça</span>`
                : h.suspiciousCount > 0
                  ? `<span class="badge badge-suspicious">${h.suspiciousCount} Suspeito</span>`
                  : `<span class="badge badge-clean">Limpo</span>`}
            </div>
          `)
          .join('');
      }
    } catch (err) {
      toast(err.message, 'danger');
    }
  }

  $('clearHistoryBtn').addEventListener('click', async () => {
    await api('/api/history/clear', { method: 'POST' });
    toast('Histórico limpo.', 'info');
    loadHistory();
    loadStatus();
  });

  $('exportHistoryBtn').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(state.history, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `aegisguard-relatorio-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  // ---- Rules & Test Lab ----
  async function loadRules() {
    try {
      const data = await api('/api/rules');
      $('rulesCountTag').textContent = `${data.totalSignatures} assinaturas + ${data.totalHashes} hashes (${data.dfaStates} estados DFA)`;

      const items = [
        ...data.customHashes.map((h) => ({ ...h, _kind: 'HASH (Custom)' })),
        ...data.customSignatures.map((s) => ({ ...s, _kind: `${s.type.toUpperCase()} (Custom)` })),
        ...data.builtinHashes.map((h) => ({ ...h, _kind: 'HASH' })),
        ...data.builtinSignatures.map((s) => ({ ...s, _kind: s.type.toUpperCase() })),
      ];

      $('rulesList').innerHTML = items
        .map((r) => `
          <div class="rule-row">
            <div style="min-width:0">
              <div class="rule-row-name">${escapeHtml(r.name)}</div>
              <div class="rule-row-meta">${escapeHtml(r.id)} • ${escapeHtml(r._kind)} • ${escapeHtml(r.category)} • +${r.score} pts</div>
            </div>
            ${r.custom
              ? `<button class="btn btn-danger btn-xs" data-del-rule="${escapeHtml(r.id)}">Remover</button>`
              : `<span class="badge ${r.severity === 'critical' ? 'badge-infected' : r.severity === 'high' ? 'badge-suspicious' : 'badge-whitelisted'}">${escapeHtml(r.severity)}</span>`}
          </div>
        `)
        .join('');
    } catch (err) {
      toast(err.message, 'danger');
    }
  }

  $('ruleKind').addEventListener('change', (e) => {
    const v = e.target.value;
    const labels = { hash: 'Hash SHA-256 ou MD5', hex: 'Sequência Hexadecimal', hexmask: 'Hexadecimal com Curingas' };
    const holders = {
      hash: '64 caracteres hex (SHA-256) ou 32 (MD5)',
      hex: 'Ex: 4D 5A 90 00 03 00',
      hexmask: 'Ex: 4D 5A ?? 90 5? 00',
    };
    $('rulePatternLabel').textContent = labels[v] || 'Padrão de Texto';
    $('rulePattern').placeholder = holders[v] || 'Ex: MALICIOUS_PAYLOAD_MARKER';
  });

  $('customRuleForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const kindSel = $('ruleKind').value;
    const sev = $('ruleSeverity').value;
    const score = sev === 'critical' ? 100 : sev === 'high' ? 75 : 45;
    const payload = kindSel === 'hash'
      ? { kind: 'hash', name: $('ruleName').value.trim(), hash: $('rulePattern').value.trim(), severity: sev, score, category: $('ruleCategory').value.trim() }
      : { kind: 'signature', type: kindSel === 'hex' || kindSel === 'hexmask' ? kindSel : 'text', name: $('ruleName').value.trim(), pattern: $('rulePattern').value.trim(), severity: sev, score, category: $('ruleCategory').value.trim() };

    try {
      await api('/api/rules/add', { method: 'POST', body: JSON.stringify(payload) });
      toast('Regra compilada no autômato Aho-Corasick com sucesso!', 'safe');
      $('ruleName').value = '';
      $('rulePattern').value = '';
      loadRules();
      loadStatus();
    } catch (err) {
      toast(err.message, 'danger');
    }
  });

  $('rulesList').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-del-rule]');
    if (!btn) return;
    await api('/api/rules/delete', { method: 'POST', body: JSON.stringify({ id: btn.dataset.delRule }) });
    toast('Regra personalizada removida.', 'info');
    loadRules();
    loadStatus();
  });

  async function loadIntel() {
    try {
      const data = await api('/api/intel');
      const packs = data.packs || [];
      const counts = data.counts || {};
      $('intelCountTag').textContent = `${packs.length} packs • ${counts.intelSignatures || 0} sigs • ${counts.intelHashes || 0} hashes`;
      const rep = data.report;
      const parts = [];
      if (rep && rep.providers) {
        parts.push(`última atualização: ${fmtDate(rep.updatedAt)}`);
        for (const p of rep.providers) {
          if (p.skipped) parts.push(`${p.id}: pulado (${p.reason || 'sem chave'})`);
          else if (!p.ok) parts.push(`${p.id}: erro (${p.error || 'falha'})`);
          else if (p.count !== undefined) parts.push(`${p.id}: ${p.count} regra(s)`);
        }
      } else {
        parts.push('nenhuma atualização de feed registrada ainda');
      }
      const packInfo = packs
        .map((p) => `${p.file}: ${p.hashes + p.signatures}${p.skipped && p.skipped.length ? ` (${p.skipped.length} ignorado(s))` : ''}`)
        .join(' • ');
      $('intelStatus').textContent = `${parts.join(' | ')}${packInfo ? ` — packs: ${packInfo}` : ''}`;
    } catch {
      $('intelStatus').textContent = 'Não foi possível carregar o status dos feeds.';
    }
  }

  $('intelUpdateBtn').addEventListener('click', async () => {
    const btn = $('intelUpdateBtn');
    btn.disabled = true;
    btn.textContent = 'Atualizando...';
    try {
      const res = await api('/api/intel/update', { method: 'POST' });
      const okProviders = (res.report.providers || []).filter((p) => p.ok && p.count > 0).length;
      toast(`Feeds atualizados: ${okProviders} provedor(es) com regras novas.`, 'safe');
      await loadIntel();
      loadRules();
      loadStatus();
    } catch (err) {
      toast(`Erro ao atualizar feeds: ${err.message}`, 'danger');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Atualizar feeds agora';
    }
  });

  $('intelReloadBtn').addEventListener('click', async () => {
    try {
      await api('/api/intel/reload', { method: 'POST' });
      toast('Packs locais recompilados no motor.', 'safe');
      await loadIntel();
      loadRules();
      loadStatus();
    } catch (err) {
      toast(`Erro ao recarregar packs: ${err.message}`, 'danger');
    }
  });

  // ---- No-admin Windows Integration ----
  function renderIntegration(data) {
    if (!data) return;
    const badge = $('winIntBadge');
    const ctx = data.contextMenu && data.contextMenu.installed;
    const auto = data.autoStart && data.autoStart.installed;
    if (data.platform !== 'win32') {
      badge.textContent = 'SOMENTE WINDOWS';
      badge.classList.remove('rt-on');
      badge.classList.add('rt-off');
      $('winIntStatus').textContent = 'Integração disponível apenas no Windows.';
      return;
    }
    badge.textContent = ctx || auto ? 'INTEGRADO' : 'NÃO INSTALADO';
    badge.classList.remove('rt-on', 'rt-off');
    badge.classList.add(ctx || auto ? 'rt-on' : 'rt-off');
    const parts = [
      `Menu de contexto: ${ctx ? 'instalado' : 'não instalado'}`,
      `Início automático: ${auto ? 'ativo' : 'inativo'}`,
    ];
    if (ctx && data.contextMenu.fileCommand) parts.push(`comando: ${data.contextMenu.fileCommand}`);
    if (auto && data.autoStart.command) parts.push(`autostart: ${data.autoStart.command}`);
    $('winIntStatus').textContent = parts.join(' • ');
  }

  async function loadIntegration() {
    try {
      const data = await api('/api/integration');
      renderIntegration(data);
    } catch {
      $('winIntStatus').textContent = 'Não foi possível ler a integração com o Windows.';
    }
  }

  async function integrationAction(path, okMsg) {
    try {
      const res = await api(path, { method: 'POST' });
      renderIntegration(res.integration);
      toast(okMsg, 'safe');
    } catch (err) {
      toast(`Erro: ${err.message}`, 'danger');
    }
  }

  $('winCtxInstallBtn').addEventListener('click', () =>
    integrationAction('/api/integration/context-menu/install', 'Menu de contexto instalado no Explorer.')
  );
  $('winCtxUninstallBtn').addEventListener('click', () =>
    integrationAction('/api/integration/context-menu/uninstall', 'Menu de contexto removido.')
  );
  $('winAutoInstallBtn').addEventListener('click', () =>
    integrationAction('/api/integration/autostart/install', 'Início automático ativado (HKCU\\Run).')
  );
  $('winAutoUninstallBtn').addEventListener('click', () =>
    integrationAction('/api/integration/autostart/uninstall', 'Início automático desativado.')
  );

  // Safe Test Lab buttons
  document.querySelectorAll('[data-lab]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const kind = btn.dataset.lab;
      const sizeMb = Number(btn.dataset.size) || 256;
      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Gerando amostra...';
      try {
        const res = await api('/api/lab/generate', {
          method: 'POST',
          body: JSON.stringify({ kind, sizeMb }),
        });
        toast(`Amostra criada (${fmtBytes(res.sample.size)}): ${res.sample.fileName}. Iniciando verificação!`, 'info');
        await startDiskScan({ targets: [res.sample.filePath], label: `Teste Lab: ${res.sample.fileName}` });
      } catch (err) {
        toast(err.message, 'danger');
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });
  });

  // ---- Initial Status & Live SSE Stream ----
  async function loadStatus() {
    try {
      const data = await api('/api/status');
      $('sidebarEngineMeta').textContent = `${data.engine.totalSignatures + data.engine.totalHashes} regras • ${data.engine.dfaStates} estados`;
      $('kpiTotalScanned').textContent = data.stats.totalFilesEverScanned;
      $('kpiTotalThreats').textContent = data.stats.totalThreatsEverFound;
      $('kpiQuarantine').textContent = data.stats.quarantineCount;
      $('kpiSignatures').textContent = data.engine.totalSignatures + data.engine.totalHashes;
      $('kpiDfaInfo').textContent = `DFA ${data.engine.dfaStates} estados • Buffer ${data.engine.chunkSizeMb}MB`;

      const badge = $('navQuarantineCount');
      badge.textContent = data.stats.quarantineCount;
      badge.classList.toggle('has-items', data.stats.quarantineCount > 0);

      if (data.activeResults && data.activeResults.length > 0 && state.results.length === 0) {
        state.results = data.activeResults;
        renderResultsTable();
      }
      if (data.activeScan) {
        renderScanProgress(data.activeScan);
      }
    } catch {
      // retry silently
    }
  }

  async function loadRealtime() {
    try {
      const rt = await api('/api/realtime');
      renderRealtime(rt);
      return rt;
    } catch {
      return null;
    }
  }

  function renderRealtime(rt) {
    if (!rt) return;
    state.realtime = rt;
    const badge = $('rtStatusBadge');
    badge.textContent = rt.running ? 'PROTEÇÃO ATIVA' : 'PARADA';
    badge.classList.remove('rt-on', 'rt-off');
    badge.classList.add(rt.running ? 'rt-on' : 'rt-off');
    $('rtToggleBtn').textContent = rt.running ? 'Pausar proteção' : 'Ativar proteção';
    $('rtAutoQuarantineBtn').textContent = `Auto-quarentena: ${rt.config.autoQuarantine ? 'ON' : 'OFF'}`;

    const list = $('rtPathsList');
    const paths = rt.config.paths || [];
    if (paths.length === 0) {
      list.innerHTML = '<div class="empty-mini">Nenhuma pasta monitorada.</div>';
    } else {
      list.innerHTML = paths
        .map(
          (p) =>
            `<div class="rt-path-row"><span>${escapeHtml(p)}</span><button class="link-btn rt-remove" data-path="${escapeHtml(p)}">Remover</button></div>`
        )
        .join('');
    }
    const s = rt.stats || {};
    $('rtStats').textContent = `${s.filesScanned || 0} arquivos verificados • ${s.threatsDetected || 0} ameaças bloqueadas • ${s.filesQuarantined || 0} em quarentena`;
  }

  $('rtToggleBtn').addEventListener('click', async () => {
    try {
      const running = Boolean(state.realtime && state.realtime.running);
      const res = await api(running ? '/api/realtime/stop' : '/api/realtime/start', { method: 'POST' });
      renderRealtime(res.realtime);
      toast(res.realtime.running ? 'Proteção em tempo real ativada.' : 'Proteção em tempo real pausada.', res.realtime.running ? 'safe' : 'amber');
    } catch (err) {
      toast(`Erro: ${err.message}`, 'danger');
    }
  });

  $('rtAutoQuarantineBtn').addEventListener('click', async () => {
    try {
      const current = Boolean(state.realtime && state.realtime.config && state.realtime.config.autoQuarantine);
      const res = await api('/api/realtime/config', {
        method: 'POST',
        body: JSON.stringify({ autoQuarantine: !current }),
      });
      renderRealtime(res.realtime);
    } catch (err) {
      toast(`Erro: ${err.message}`, 'danger');
    }
  });

  $('rtAddPathBtn').addEventListener('click', async () => {
    try {
      const picked = await api('/api/dialog/pick', { method: 'POST', body: JSON.stringify({ kind: 'folder' }) });
      const dir = picked.paths && picked.paths[0];
      if (!dir) return;
      const res = await api('/api/realtime/paths/add', { method: 'POST', body: JSON.stringify({ path: dir }) });
      renderRealtime(res.realtime);
      toast('Pasta adicionada ao monitoramento em tempo real.', 'safe');
    } catch (err) {
      toast(`Erro: ${err.message}`, 'danger');
    }
  });

  $('rtPathsList').addEventListener('click', async (e) => {
    const btn = e.target.closest('.rt-remove');
    if (!btn) return;
    try {
      const res = await api('/api/realtime/paths/remove', { method: 'POST', body: JSON.stringify({ path: btn.dataset.path }) });
      renderRealtime(res.realtime);
    } catch (err) {
      toast(`Erro: ${err.message}`, 'danger');
    }
  });

  // ---- Scheduled Automatic Protection ----
  async function loadSchedule() {
    try {
      const sched = await api('/api/schedule');
      renderSchedule(sched);
      return sched;
    } catch {
      return null;
    }
  }

  function renderSchedule(sched) {
    if (!sched) return;
    state.schedule = sched;
    const enabled = Boolean(sched.config && sched.config.enabled);
    const badge = $('schedStatusBadge');
    badge.textContent = sched.busy ? 'VERIFICANDO...' : enabled ? 'AGENDADA' : 'DESATIVADA';
    badge.classList.remove('rt-on', 'rt-off');
    badge.classList.add(enabled ? 'rt-on' : 'rt-off');
    $('schedToggleBtn').textContent = enabled ? 'Pausar agendamento' : 'Ativar agendamento';
    $('schedStartupBtn').textContent = `Na inicialização: ${sched.config.scanOnStartup ? 'ON' : 'OFF'}`;
    $('schedAutoQBtn').textContent = `Auto-quarentena: ${sched.config.autoQuarantine ? 'ON' : 'OFF'}`;
    const sel = $('schedInterval');
    const iv = String(sched.config.intervalHours);
    if ([...sel.options].some((o) => o.value === iv)) sel.value = iv;

    const parts = [];
    if (enabled && sched.nextRunAt) parts.push(`próxima: ${fmtDate(sched.nextRunAt)}`);
    if (sched.started && sched.startupScanPending) parts.push('varredura de inicialização agendada');
    if (sched.lastRun) {
      const lr = sched.lastRun;
      if (lr.ok) {
        parts.push(`última (${fmtDate(lr.at)}, ${lr.reason}): ${lr.scannedFiles || 0} arquivo(s), ${lr.infectedCount || 0} ameaça(s), ${lr.quarantinedCount || 0} em quarentena`);
      } else if (lr.skipped) {
        parts.push(`última (${fmtDate(lr.at)}): pulada (${lr.reason || 'ocupado'})`);
      } else {
        parts.push(`última falhou: ${lr.error || 'erro'}`);
      }
    }
    $('schedStats').textContent = parts.join(' • ') || 'Nenhuma execução registrada ainda.';
  }

  async function updateScheduleConfig(patch) {
    try {
      const res = await api('/api/schedule/config', { method: 'POST', body: JSON.stringify(patch) });
      renderSchedule(res.schedule);
    } catch (err) {
      toast(`Erro: ${err.message}`, 'danger');
    }
  }

  $('schedToggleBtn').addEventListener('click', () => {
    const enabled = Boolean(state.schedule && state.schedule.config && state.schedule.config.enabled);
    updateScheduleConfig({ enabled: !enabled });
  });
  $('schedStartupBtn').addEventListener('click', () => {
    const cur = Boolean(state.schedule && state.schedule.config && state.schedule.config.scanOnStartup);
    updateScheduleConfig({ scanOnStartup: !cur });
  });
  $('schedAutoQBtn').addEventListener('click', () => {
    const cur = Boolean(state.schedule && state.schedule.config && state.schedule.config.autoQuarantine);
    updateScheduleConfig({ autoQuarantine: !cur });
  });
  $('schedInterval').addEventListener('change', (e) => {
    updateScheduleConfig({ intervalHours: Number(e.target.value) });
  });
  $('schedRunNowBtn').addEventListener('click', async () => {
    const btn = $('schedRunNowBtn');
    btn.disabled = true;
    btn.textContent = 'Verificando...';
    try {
      const res = await api('/api/schedule/run', { method: 'POST' });
      if (res.result && res.result.skipped) {
        toast(`Verificação agendada pulada: ${res.result.reason === 'scan_active' ? 'já existe uma verificação em andamento' : res.result.reason}`, 'amber');
      } else {
        toast(`Verificação automática concluída: ${res.result.infectedCount || 0} ameaça(s), ${res.result.quarantinedCount || 0} em quarentena.`, (res.result.infectedCount || 0) > 0 ? 'danger' : 'safe');
      }
      renderSchedule(res.schedule);
      loadStatus();
    } catch (err) {
      toast(`Erro: ${err.message}`, 'danger');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Verificar agora';
    }
  });

  function connectSSE() {
    const es = new EventSource('/api/events');
    es.addEventListener('connected', () => {
      $('sseDot').classList.add('online');
    });
    es.addEventListener('scan_progress', (e) => {
      const snap = JSON.parse(e.data);
      renderScanProgress(snap);
    });
    es.addEventListener('file_result', (e) => {
      const { result, snapshot } = JSON.parse(e.data);
      state.results.push(result);
      renderResultsTable();
      if (snapshot) renderScanProgress(snapshot);
      if (result.status === 'infected') {
        toast(`☠ Ameaça detectada em ${result.fileName}: ${result.primaryThreat}`, 'danger');
      }
    });
    es.addEventListener('scan_complete', (e) => {
      const report = JSON.parse(e.data);
      renderScanProgress(report);
      loadStatus();
      loadHistory();
      if (report.state === 'cancelled') {
        toast('Verificação cancelada.', 'amber');
      } else if (report.infectedCount > 0) {
        toast(`Verificação concluída: ${report.infectedCount} ameaça(s) encontrada(s)!`, 'danger');
      } else if (report.suspiciousCount > 0) {
        toast(`Verificação concluída: ${report.suspiciousCount} arquivo(s) suspeito(s).`, 'amber');
      } else {
        toast(`Verificação concluída! ${report.scannedFiles} arquivo(s) limpo(s) a ${fmtSpeed(report.avgSpeedBps)}.`, 'safe');
      }
    });
    es.addEventListener('realtime_event', (e) => {
      let ev;
      try {
        ev = JSON.parse(e.data);
      } catch {
        return;
      }
      if (ev.kind === 'threat') {
        toast(`Proteção em tempo real: ${ev.primaryThreat || 'ameaça'} em ${ev.fileName || ev.path}`, 'danger');
        loadRealtime();
        loadStatus();
      } else if (ev.kind === 'started' || ev.kind === 'stopped') {
        loadRealtime();
      }
    });
    es.addEventListener('schedule_event', (e) => {
      let ev;
      try {
        ev = JSON.parse(e.data);
      } catch {
        return;
      }
      if (ev.kind === 'quarantined') {
        toast(`Verificação automática isolou ${ev.threat || 'ameaça'} (${ev.fileName}) na quarentena.`, 'danger');
        loadStatus();
      } else if (ev.kind === 'run_complete' || ev.kind === 'run_error') {
        loadSchedule();
      }
    });
    es.onerror = () => {
      $('sseDot').classList.remove('online');
    };
  }

  // Boot
  drawSparkline();
  loadStatus();
  loadHistory();
  loadRealtime();
  loadSchedule();
  connectSSE();
})();
