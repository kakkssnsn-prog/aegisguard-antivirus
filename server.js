'use strict';

const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const os = require('os');
const { execFile } = require('child_process');
const { URL } = require('url');

const { SignatureDatabase } = require('./engine/signatures');
const { ScanJob, scanReadableStream } = require('./engine/scanner');
const { SecurityStore } = require('./engine/quarantine');
const { RealtimeGuard } = require('./engine/realtime');
const { ScanScheduler } = require('./engine/scheduler');
const windowsIntegration = require('./engine/windowsIntegration');
const { runFeedUpdate, readLastFeedReport, isFeedUpdateStale } = require('./engine/feedUpdater');

const PORT = Number(process.env.AEGIS_PORT) || 47890;
const HOST = '127.0.0.1';
const PUBLIC_DIR = path.join(__dirname, 'public');

const sigDb = new SignatureDatabase();
const store = new SecurityStore();
const realtimeGuard = new RealtimeGuard({
  sigDb,
  store,
  onEvent: (event, payload) => broadcastSSE(event, payload),
});
const scheduler = new ScanScheduler({
  onRun: runScheduledScan,
  onEvent: (event, payload) => broadcastSSE(event, payload),
});

let activeJob = null;
const sseClients = new Set();

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function broadcastSSE(event, payload) {
  const data = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(data);
    } catch {
      sseClients.delete(res);
    }
  }
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error('Corpo da requisição excede o limite permitido.'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('JSON inválido na requisição.'));
      }
    });
    req.on('error', reject);
  });
}

function getQuickScanTargets() {
  const home = os.homedir();
  const candidates = [
    path.join(home, 'Downloads'),
    path.join(home, 'Desktop'),
    path.join(home, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
    store.getSamplesDir(),
  ];
  return candidates.filter((p) => fs.existsSync(p));
}

function getWindowsDrives() {
  const drives = [];
  if (process.platform === 'win32') {
    for (let code = 65; code <= 90; code++) {
      const letter = `${String.fromCharCode(code)}:\\`;
      try {
        if (fs.existsSync(letter)) drives.push(letter);
      } catch {
        // ignore inaccessible drive
      }
    }
  } else {
    drives.push('/');
  }
  return drives;
}

/**
 * Open a native Windows File or Folder selection dialog via PowerShell STA.
 * Returns selected file/folder paths directly from disk with zero upload copy!
 */
function openNativeDialog(kind = 'file') {
  return new Promise((resolve, reject) => {
    if (process.platform !== 'win32') {
      resolve({ paths: [], unsupported: true });
      return;
    }

    const psScript =
      kind === 'folder'
        ? [
            'Add-Type -AssemblyName System.Windows.Forms',
            '$dlg = New-Object System.Windows.Forms.FolderBrowserDialog',
            '$dlg.Description = "Selecione uma pasta para verificar no AegisGuard Antivirus"',
            '$dlg.ShowNewFolderButton = $false',
            '$form = New-Object System.Windows.Forms.Form',
            '$form.TopMost = $true',
            '$res = $dlg.ShowDialog($form)',
            'if ($res -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output $dlg.SelectedPath }',
          ].join('; ')
        : [
            'Add-Type -AssemblyName System.Windows.Forms',
            '$dlg = New-Object System.Windows.Forms.OpenFileDialog',
            '$dlg.Title = "Selecione um ou mais arquivos para verificar no AegisGuard Antivirus"',
            '$dlg.Multiselect = $true',
            '$dlg.Filter = "Todos os arquivos (*.*)|*.*"',
            '$form = New-Object System.Windows.Forms.Form',
            '$form.TopMost = $true',
            '$res = $dlg.ShowDialog($form)',
            'if ($res -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; foreach ($f in $dlg.FileNames) { Write-Output $f } }',
          ].join('; ');

    execFile(
      'powershell.exe',
      ['-NoProfile', '-STA', '-Command', psScript],
      { encoding: 'utf8', maxBuffer: 1024 * 1024 },
      (err, stdout) => {
        if (err) {
          reject(err);
          return;
        }
        const paths = stdout
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        resolve({ paths });
      }
    );
  });
}

function startNewScanJob({ targets, mode = 'full', label }) {
  if (activeJob && (activeJob.state === 'preparing' || activeJob.state === 'scanning' || activeJob.state === 'paused')) {
    throw new Error('Já existe uma verificação em andamento. Aguarde ou cancele antes de iniciar outra.');
  }

  const validTargets = [];
  for (const t of targets) {
    const resolved = path.resolve(String(t || '').trim());
    if (resolved && fs.existsSync(resolved)) {
      validTargets.push(resolved);
    }
  }
  if (validTargets.length === 0) {
    throw new Error('Nenhum arquivo ou pasta válido encontrado nos caminhos informados.');
  }

  const jobId = `SCAN-${Date.now().toString(36).toUpperCase()}`;
  const job = new ScanJob({
    id: jobId,
    label: label || (validTargets.length === 1 ? path.basename(validTargets[0]) || validTargets[0] : `${validTargets.length} alvos selecionados`),
    targets: validTargets,
    mode: mode === 'turbo' ? 'turbo' : 'full',
    sigDb,
    whitelist: store,
    excludedDirs: [store.getQuarantineDir(), __dirname],
  });

  activeJob = job;

  let lastProgressBroadcast = 0;
  job.on('progress', (snap) => {
    const now = Date.now();
    if (now - lastProgressBroadcast >= 65 || snap.state !== 'scanning') {
      lastProgressBroadcast = now;
      broadcastSSE('scan_progress', snap);
    }
  });

  job.on('state', (snap) => {
    broadcastSSE('scan_progress', snap);
  });

  job.on('fileResult', (payload) => {
    broadcastSSE('file_result', payload);
  });

  job.on('complete', (report) => {
    store.recordHistory(report);
    broadcastSSE('scan_complete', report);
  });

  // Launch asynchronously
  job.run().catch((err) => {
    job.state = 'error';
    broadcastSSE('scan_error', { id: job.id, error: err.message });
  });

  return job.getSnapshot();
}

async function runScheduledScan(reason, cfg = {}) {
  if (activeJob && (activeJob.state === 'preparing' || activeJob.state === 'scanning' || activeJob.state === 'paused')) {
    return { skipped: true, reason: 'scan_active' };
  }
  // Scheduled runs auto-quarantine, so never sweep the intentional test-lab samples folder.
  const samplesDir = path.resolve(store.getSamplesDir()).toLowerCase();
  const targets = getQuickScanTargets().filter((p) => path.resolve(p).toLowerCase() !== samplesDir);
  if (targets.length === 0) return { skipped: true, reason: 'no_targets' };

  const label =
    reason === 'startup'
      ? 'Verificação Automática (inicialização)'
      : reason === 'manual'
        ? 'Verificação Automática (manual)'
        : 'Verificação Automática Agendada';

  startNewScanJob({ targets, mode: cfg.mode === 'turbo' ? 'turbo' : 'full', label });
  const job = activeJob;
  const report = await new Promise((resolve) => {
    job.once('complete', resolve);
  });

  const infected = (report.results || []).filter((r) => r.status === 'infected');
  const quarantined = [];
  if (cfg.autoQuarantine !== false) {
    for (const r of infected) {
      try {
        if (!fs.existsSync(r.filePath)) continue;
        const record = await store.quarantineFile({
          filePath: r.filePath,
          threatName: r.primaryThreat,
          score: r.score,
          sha256: r.sha256,
          findings: r.findings,
        });
        quarantined.push({ id: record.id, path: r.filePath, threat: record.threatName });
        broadcastSSE('schedule_event', { kind: 'quarantined', id: record.id, fileName: record.fileName, threat: record.threatName });
      } catch {
        // keep the scan report even if a file could not be quarantined (locked/removed)
      }
    }
  }

  return {
    scannedFiles: report.scannedFiles || 0,
    infectedCount: report.infectedCount || 0,
    suspiciousCount: report.suspiciousCount || 0,
    quarantinedCount: quarantined.length,
    quarantined,
    state: report.state,
  };
}

async function handleApi(req, res, urlObj) {
  const pathname = urlObj.pathname;
  const method = req.method;

  // 1. Live Server-Sent Events (SSE) Telemetry Stream
  if (pathname === '/api/events' && method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, time: Date.now() })}\n\n`);
    if (activeJob) {
      res.write(`event: scan_progress\ndata: ${JSON.stringify(activeJob.getSnapshot())}\n\n`);
    }
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
    return;
  }

  // 2. System & Engine Status Overview
  if (pathname === '/api/status' && method === 'GET') {
    const sigSummary = sigDb.getSummary();
    const history = store.listHistory();
    const lastScan = history[0] || null;
    const totalFilesEverScanned = history.reduce((acc, h) => acc + (h.scannedFiles || 0), 0);
    const totalThreatsEverFound = history.reduce((acc, h) => acc + (h.infectedCount || 0) + (h.suspiciousCount || 0), 0);

    return sendJson(res, 200, {
      engine: {
        name: 'AegisGuard Engine',
        version: '1.0.1',
        dbVersion: sigSummary.version,
        totalHashes: sigSummary.totalHashes,
        totalSignatures: sigSummary.totalSignatures,
        dfaStates: sigSummary.dfaStates,
        chunkSizeMb: 4,
      },
      system: {
        platform: process.platform,
        arch: process.arch,
        cpus: os.cpus().length,
        hostname: os.hostname(),
        homeDir: os.homedir(),
        workspaceDir: __dirname,
        samplesDir: store.getSamplesDir(),
        drives: getWindowsDrives(),
      },
      stats: {
        quarantineCount: store.listQuarantine().length,
        historyCount: history.length,
        totalFilesEverScanned,
        totalThreatsEverFound,
        lastScan,
      },
      activeScan: activeJob ? activeJob.getSnapshot() : null,
      activeResults: activeJob ? activeJob.results : [],
      realtime: realtimeGuard.getStatus(),
      schedule: scheduler.getStatus(),
    });
  }

  // 3. Built-in Fast File Explorer API (browse any disk path with zero upload)
  if (pathname === '/api/fs/list' && method === 'GET') {
    const requestedPath = urlObj.searchParams.get('path') || os.homedir();
    const resolved = path.resolve(requestedPath);
    try {
      const entries = await fsp.readdir(resolved, { withFileTypes: true });
      const items = [];
      for (const entry of entries) {
        const full = path.join(resolved, entry.name);
        let size = 0;
        let mtime = null;
        try {
          const st = await fsp.stat(full);
          size = st.size;
          mtime = st.mtime.toISOString();
        } catch {
          // Skip locked metadata
        }
        items.push({
          name: entry.name,
          path: full,
          isDir: entry.isDirectory(),
          size,
          mtime,
        });
      }
      // Directories first, then alphabetical
      items.sort((a, b) => {
        if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
        return a.name.localeCompare(b.name, 'pt-BR', { sensitivity: 'base' });
      });

      const parent = path.dirname(resolved);
      return sendJson(res, 200, {
        currentPath: resolved,
        parentPath: parent !== resolved ? parent : null,
        drives: getWindowsDrives(),
        shortcuts: [
          { label: 'Downloads', path: path.join(os.homedir(), 'Downloads') },
          { label: 'Área de Trabalho', path: path.join(os.homedir(), 'Desktop') },
          { label: 'Documentos', path: path.join(os.homedir(), 'Documents') },
          { label: 'Amostras de Teste', path: store.getSamplesDir() },
        ].filter((s) => fs.existsSync(s.path)),
        items,
      });
    } catch (err) {
      return sendJson(res, 400, { error: `Não foi possível listar a pasta: ${err.message}` });
    }
  }

  // 4. Native Windows File / Folder Picker Dialog
  if (pathname === '/api/dialog/pick' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const kind = body.kind === 'folder' ? 'folder' : 'file';
      const result = await openNativeDialog(kind);
      return sendJson(res, 200, result);
    } catch (err) {
      return sendJson(res, 500, { error: `Falha ao abrir seletor nativo: ${err.message}` });
    }
  }

  // 5. Start Disk Scan (File, Multiple Files, Folder, or Quick Scan)
  if (pathname === '/api/scan/start' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      let targets = Array.isArray(body.targets) ? body.targets : [];
      let label = body.label;

      if (body.preset === 'quick') {
        targets = getQuickScanTargets();
        label = 'Verificação Rápida (Downloads, Desktop, Inicialização)';
      } else if (body.preset === 'samples') {
        targets = [store.getSamplesDir()];
        label = 'Verificação do Laboratório de Testes';
      }

      const snap = startNewScanJob({
        targets,
        mode: body.mode || 'full',
        label,
      });
      return sendJson(res, 200, { ok: true, scan: snap });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // 6. Direct Zero-Buffer Streaming Upload Scan (Drag & Drop of ANY file size!)
  if (pathname === '/api/scan/stream' && method === 'POST') {
    const rawName = req.headers['x-file-name'] ? decodeURIComponent(String(req.headers['x-file-name'])) : 'arquivo_enviado.bin';
    const declaredSize = Number(req.headers['x-file-size'] || req.headers['content-length'] || 0);
    const streamJobId = `STREAM-${Date.now().toString(36).toUpperCase()}`;
    const startedAt = Date.now();

    try {
      let lastBroadcast = 0;
      const result = await scanReadableStream(
        req,
        { fileName: rawName, declaredSize },
        sigDb,
        (progress) => {
          const now = Date.now();
          if (now - lastBroadcast >= 60) {
            lastBroadcast = now;
            const elapsedMs = Math.max(1, now - startedAt);
            const remaining = Math.max(0, (declaredSize || progress.bytesDone) - progress.bytesDone);
            broadcastSSE('scan_progress', {
              id: streamJobId,
              label: `Streaming: ${rawName}`,
              mode: 'full',
              state: 'scanning',
              totalFiles: 1,
              scannedFiles: 0,
              totalBytes: declaredSize || progress.bytesDone,
              scannedBytes: progress.bytesDone,
              percent: Number(progress.percent.toFixed(1)),
              speedBps: progress.speedBps,
              avgSpeedBps: Math.round((progress.bytesDone / elapsedMs) * 1000),
              etaSeconds: progress.speedBps > 0 ? Math.ceil(remaining / progress.speedBps) : 0,
              elapsedMs,
              cleanCount: 0,
              suspiciousCount: 0,
              infectedCount: 0,
              currentFile: progress,
            });
          }
        }
      );

      const report = {
        id: streamJobId,
        label: `Verificação Direta: ${rawName}`,
        mode: 'full',
        state: 'completed',
        targets: [result.filePath],
        startedAt,
        finishedAt: Date.now(),
        elapsedMs: result.durationMs,
        totalFiles: 1,
        scannedFiles: 1,
        totalBytes: result.size,
        scannedBytes: result.size,
        percent: 100,
        avgSpeedBps: result.speedBps,
        peakSpeedBps: result.speedBps,
        speedBps: result.speedBps,
        etaSeconds: 0,
        cleanCount: result.status === 'clean' ? 1 : 0,
        suspiciousCount: result.status === 'suspicious' ? 1 : 0,
        infectedCount: result.status === 'infected' ? 1 : 0,
        errorCount: result.status === 'error' ? 1 : 0,
        threats: result.status === 'infected' || result.status === 'suspicious' ? [result] : [],
        results: [result],
      };

      store.recordHistory(report);
      broadcastSSE('file_result', { result, snapshot: report });
      broadcastSSE('scan_complete', report);
      return sendJson(res, 200, { ok: true, result, report });
    } catch (err) {
      return sendJson(res, 500, { error: `Erro durante streaming: ${err.message}` });
    }
  }

  // 7. Scan Control: Pause / Resume / Cancel
  if (pathname === '/api/scan/pause' && method === 'POST') {
    if (activeJob) activeJob.pause();
    return sendJson(res, 200, { ok: true, scan: activeJob ? activeJob.getSnapshot() : null });
  }
  if (pathname === '/api/scan/resume' && method === 'POST') {
    if (activeJob) activeJob.resume();
    return sendJson(res, 200, { ok: true, scan: activeJob ? activeJob.getSnapshot() : null });
  }
  if (pathname === '/api/scan/cancel' && method === 'POST') {
    if (activeJob) activeJob.cancel();
    return sendJson(res, 200, { ok: true, scan: activeJob ? activeJob.getSnapshot() : null });
  }

  // 8. Quarantine Endpoints
  if (pathname === '/api/quarantine' && method === 'GET') {
    return sendJson(res, 200, { items: store.listQuarantine() });
  }
  if (pathname === '/api/quarantine/move' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const record = await store.quarantineFile(body);
      return sendJson(res, 200, { ok: true, record });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/quarantine/restore' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const result = await store.restoreQuarantine(body.id);
      return sendJson(res, 200, { ok: true, ...result });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/quarantine/delete' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const item = await store.deleteQuarantine(body.id);
      return sendJson(res, 200, { ok: true, item });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/quarantine/purge' && method === 'POST') {
    const removed = await store.purgeAllQuarantine();
    return sendJson(res, 200, { ok: true, removed });
  }

  // 9. Whitelist Endpoints
  if (pathname === '/api/whitelist' && method === 'GET') {
    return sendJson(res, 200, store.getWhitelist());
  }
  if (pathname === '/api/whitelist/add' && method === 'POST') {
    const body = await readJsonBody(req);
    return sendJson(res, 200, { ok: true, whitelist: store.addWhitelist(body) });
  }
  if (pathname === '/api/whitelist/remove' && method === 'POST') {
    const body = await readJsonBody(req);
    return sendJson(res, 200, { ok: true, whitelist: store.removeWhitelist(body) });
  }

  // 10. History Endpoints
  if (pathname === '/api/history' && method === 'GET') {
    return sendJson(res, 200, { history: store.listHistory() });
  }
  if (pathname === '/api/history/clear' && method === 'POST') {
    store.clearHistory();
    return sendJson(res, 200, { ok: true });
  }

  // 11. Signatures & Custom Rules Endpoints
  if (pathname === '/api/rules' && method === 'GET') {
    return sendJson(res, 200, sigDb.getSummary());
  }
  if (pathname === '/api/rules/add' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const added = sigDb.addCustomRule(body);
      return sendJson(res, 200, { ok: true, rule: added, summary: sigDb.getSummary() });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/rules/delete' && method === 'POST') {
    const body = await readJsonBody(req);
    const deleted = sigDb.deleteCustomRule(body.id);
    return sendJson(res, 200, { ok: deleted, summary: sigDb.getSummary() });
  }

  // 11b. On-Access Realtime Guard Endpoints
  if (pathname === '/api/realtime' && method === 'GET') {
    return sendJson(res, 200, realtimeGuard.getStatus());
  }
  if (pathname === '/api/realtime/start' && method === 'POST') {
    return sendJson(res, 200, { ok: true, realtime: realtimeGuard.start() });
  }
  if (pathname === '/api/realtime/stop' && method === 'POST') {
    return sendJson(res, 200, { ok: true, realtime: realtimeGuard.stop() });
  }
  if (pathname === '/api/realtime/config' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      return sendJson(res, 200, { ok: true, realtime: realtimeGuard.updateConfig(body) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/realtime/paths/add' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      return sendJson(res, 200, { ok: true, realtime: realtimeGuard.addPath(body.path) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/realtime/paths/remove' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      return sendJson(res, 200, { ok: true, realtime: realtimeGuard.removePath(body.path) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // 11c. Threat-Intel Packs: manual reload + feed update (data/threat_intel/*.json|txt|yar)
  if (pathname === '/api/intel' && method === 'GET') {
    const summary = sigDb.getSummary();
    return sendJson(res, 200, {
      packs: summary.intelPacks,
      counts: {
        intelHashes: summary.intelHashes.length,
        intelSignatures: summary.intelSignatures.length,
        maskedSkipped: sigDb.patternEngine.skippedMasked || [],
      },
      report: readLastFeedReport(),
    });
  }
  if (pathname === '/api/intel/reload' && method === 'POST') {
    try {
      const summary = sigDb.reloadThreatIntel();
      return sendJson(res, 200, { ok: true, summary });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/intel/update' && method === 'POST') {
    try {
      const report = await runFeedUpdate();
      const summary = sigDb.reloadThreatIntel();
      return sendJson(res, 200, { ok: true, report, summary });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // 11d. Scheduled Automatic Protection Endpoints
  if (pathname === '/api/schedule' && method === 'GET') {
    return sendJson(res, 200, scheduler.getStatus());
  }
  if (pathname === '/api/schedule/config' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      return sendJson(res, 200, { ok: true, schedule: scheduler.updateConfig(body) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname === '/api/schedule/run' && method === 'POST') {
    try {
      const result = await scheduler.trigger('manual');
      return sendJson(res, 200, { ok: result.ok, result, schedule: scheduler.getStatus() });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // 11e. No-Admin Windows Integration (HKCU context menu + autostart)
  if (pathname === '/api/integration' && method === 'GET') {
    try {
      return sendJson(res, 200, windowsIntegration.getIntegrationStatus());
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname.startsWith('/api/integration/') && method === 'POST') {
    try {
      let result;
      if (pathname === '/api/integration/context-menu/install') result = windowsIntegration.installContextMenu();
      else if (pathname === '/api/integration/context-menu/uninstall') result = windowsIntegration.uninstallContextMenu();
      else if (pathname === '/api/integration/autostart/install') result = windowsIntegration.installAutoStart();
      else if (pathname === '/api/integration/autostart/uninstall') result = windowsIntegration.uninstallAutoStart();
      else return sendJson(res, 404, { error: 'Endpoint não encontrado.' });
      return sendJson(res, 200, { ok: true, integration: result });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // 12. Safe Test Lab Sample Generator
  if (pathname === '/api/lab/generate' && method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const sample = await store.generateSample(body.kind, body.sizeMb);
      return sendJson(res, 200, { ok: true, sample });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  return sendJson(res, 404, { error: 'Endpoint não encontrado.' });
}

function serveStatic(req, res, urlObj) {
  let relPath = urlObj.pathname === '/' ? '/index.html' : urlObj.pathname;
  relPath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, relPath);

  if (!fullPath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.stat(fullPath, (err, st) => {
    if (err || !st.isFile()) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Content-Length': st.size,
      'Cache-Control': 'no-cache',
    });
    fs.createReadStream(fullPath).pipe(res);
  });
}

const server = http.createServer((req, res) => {
  const urlObj = new URL(req.url, `http://${HOST}:${PORT}`);
  if (urlObj.pathname.startsWith('/api/')) {
    handleApi(req, res, urlObj).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: err.message || 'Erro interno no servidor.' });
      }
    });
  } else {
    serveStatic(req, res, urlObj);
  }
});

// Disable default request timeout so multi-GB streaming uploads never time out!
server.requestTimeout = 0;
server.headersTimeout = 60000;

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log('');
    console.log('  ╔══════════════════════════════════════════════════════════╗');
    console.log('  ║              AEGISGUARD ANTIVIRUS v1.0.1                 ║');
    console.log('  ╠══════════════════════════════════════════════════════════╣');
    console.log(`  ║  Interface Web:  http://${HOST}:${PORT}                    ║`);
    console.log(`  ║  Assinaturas:    ${String(sigDb.getSummary().totalSignatures).padEnd(4)} padrões DFA (${sigDb.getSummary().dfaStates} estados)       ║`);
    console.log(`  ║  Hashes DB:      ${String(sigDb.getSummary().totalHashes).padEnd(4)} hashes SHA-256 / MD5              ║`);
    console.log(`  ║  Intel packs:    ${String(sigDb.getSummary().intelPacks.length).padEnd(4)} pacotes carregados               ║`);
    console.log('  ╚══════════════════════════════════════════════════════════╝');
    console.log('');
    if (realtimeGuard.config.enabled) {
      const rt = realtimeGuard.start();
      console.log(`  [Realtime] Proteção on-access ativa em ${rt.watchedDirs} pasta(s), auto-quarentena=${rt.config.autoQuarantine ? 'on' : 'off'}`);
    }
    if (isFeedUpdateStale()) {
      console.log('  [Intel] Atualizando feeds de ameaças em segundo plano...');
      runFeedUpdate()
        .then((report) => {
          sigDb.reloadThreatIntel();
          const okCount = report.providers.filter((p) => p.ok && p.count > 0).length;
          console.log(`  [Intel] Feeds atualizados: ${okCount} provedor(es) com novas regras.`);
        })
        .catch((err) => console.log(`  [Intel] Atualização de feeds falhou: ${err.message}`));
    }
    const sched = scheduler.start();
    if (sched.config.enabled) {
      console.log(`  [Schedule] Verificação automática a cada ${sched.config.intervalHours}h (próxima: ${sched.nextRunAt}), inicialização=${sched.config.scanOnStartup ? 'on' : 'off'}, auto-quarentena=${sched.config.autoQuarantine ? 'on' : 'off'}`);
    }
  });
}

module.exports = { server, sigDb, store, realtimeGuard, scheduler, PORT, HOST };
