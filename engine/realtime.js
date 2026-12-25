'use strict';

/**
 * AegisGuard On-Access Realtime Guard.
 *
 * Watches user folders with fs.watch (recursive on Windows), debounces write bursts,
 * waits until a file stops growing, scans it with the streaming engine and optionally
 * quarantines infected files on the spot.
 *
 * Hard limits: one scan at a time, skip our own workspace/quarantine, dedupe events by
 * (size, mtimeMs) so editor save storms cannot loop the scanner.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const { scanFileOnDisk } = require('./scanner');

const DATA_DIR = path.join(__dirname, '..', 'data');
const CONFIG_PATH = path.join(DATA_DIR, 'realtime.json');
const WORKSPACE_DIR = path.join(__dirname, '..');

const DEBOUNCE_MS = 350;
const STABLE_POLL_MS = 120;
const STABLE_POLL_MAX = 4;
const DEDUPE_TTL_MS = 15000;
const MAX_SCAN_SIZE = 2 * 1024 * 1024 * 1024; // 2 GB safety cap per watched file

function defaultWatchPaths() {
  const home = os.homedir();
  return [
    path.join(home, 'Downloads'),
    path.join(home, 'Desktop'),
    path.join(home, 'Documents'),
  ].filter((p) => {
    try {
      return fs.existsSync(p) && fs.statSync(p).isDirectory();
    } catch {
      return false;
    }
  });
}

class RealtimeGuard {
  constructor({ sigDb, store, onEvent = null, configPath = CONFIG_PATH, persistConfig = true }) {
    this.sigDb = sigDb;
    this.store = store;
    this.onEvent = typeof onEvent === 'function' ? onEvent : () => {};
    this.configPath = configPath;
    this.persistConfig = persistConfig;

    this.config = this._loadConfig();
    this.watchers = new Map(); // resolvedDir -> FSWatcher
    this.timers = new Map(); // resolvedFile -> Timeout
    this.seen = new Map(); // resolvedFile -> { size, mtimeMs, at }
    this.running = false;
    this.queue = Promise.resolve();
    this.activeFile = null;

    this.stats = {
      filesScanned: 0,
      cleanFiles: 0,
      threatsDetected: 0,
      filesQuarantined: 0,
      errors: 0,
      lastEvent: null,
      lastThreat: null,
      startedAt: null,
    };
  }

  _loadConfig() {
    const fallback = {
      enabled: true,
      autoQuarantine: true,
      paths: defaultWatchPaths(),
    };
    try {
      if (fs.existsSync(this.configPath)) {
        const raw = JSON.parse(fs.readFileSync(this.configPath, 'utf8'));
        return {
          enabled: raw.enabled !== false,
          autoQuarantine: raw.autoQuarantine !== false,
          paths: Array.isArray(raw.paths) && raw.paths.length > 0 ? raw.paths : fallback.paths,
        };
      }
    } catch {
      // corrupted config — use defaults below
    }
    return fallback;
  }

  _saveConfig() {
    if (!this.persistConfig) return;
    try {
      const dir = path.dirname(this.configPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(this.configPath, JSON.stringify(this.config, null, 2), 'utf8');
    } catch {
      // non-fatal: keep running with in-memory config
    }
  }

  _isExcluded(filePath) {
    const lower = path.resolve(filePath).toLowerCase();
    const excluded = [
      WORKSPACE_DIR,
      this.store.getQuarantineDir(),
      this.store.getSamplesDir(),
    ];
    for (const dir of excluded) {
      const base = path.resolve(dir).toLowerCase();
      if (lower === base || lower.startsWith(base + path.sep)) return true;
    }
    const baseName = path.basename(lower);
    if (baseName.endsWith('.tmp') || baseName.endsWith('.agq')) return true;
    return false;
  }

  _emit(kind, payload) {
    const event = {
      kind,
      at: new Date().toISOString(),
      ...payload,
    };
    this.stats.lastEvent = event;
    if (kind === 'threat' || kind === 'quarantined') {
      this.stats.lastThreat = event;
    }
    this.onEvent('realtime_event', event);
  }

  start() {
    if (this.running) return this.getStatus();
    this.running = true;
    this.stats.startedAt = new Date().toISOString();
    this._syncWatchers();
    this.config.enabled = true;
    this._saveConfig();
    this._emit('started', { paths: this.config.paths });
    return this.getStatus();
  }

  stop() {
    this.running = false;
    for (const watcher of this.watchers.values()) {
      try {
        watcher.close();
      } catch {
        // ignore
      }
    }
    this.watchers.clear();
    for (const timer of this.timers.values()) clearTimeout(timer);
    this.timers.clear();
    this.config.enabled = false;
    this._saveConfig();
    this._emit('stopped', {});
    return this.getStatus();
  }

  _syncWatchers() {
    const wanted = new Set();
    for (const p of this.config.paths) {
      try {
        if (!fs.existsSync(p) || !fs.statSync(p).isDirectory()) continue;
        const resolved = path.resolve(p);
        wanted.add(resolved);
        if (this.watchers.has(resolved)) continue;
        const watcher = fs.watch(resolved, { recursive: true }, (eventType, filename) => {
          if (!filename) return;
          const full = path.join(resolved, String(filename));
          this._scheduleFile(full);
        });
        watcher.on('error', (err) => {
          this.stats.errors++;
          this._emit('error', { path: resolved, error: err.message });
        });
        this.watchers.set(resolved, watcher);
      } catch (err) {
        this.stats.errors++;
        this._emit('error', { path: p, error: err.message });
      }
    }
    for (const [dir, watcher] of Array.from(this.watchers.entries())) {
      if (!wanted.has(dir)) {
        try {
          watcher.close();
        } catch {
          // ignore
        }
        this.watchers.delete(dir);
      }
    }
  }

  _scheduleFile(filePath) {
    if (!this.running) return;
    const resolved = path.resolve(filePath);
    if (this._isExcluded(resolved)) return;

    const existing = this.timers.get(resolved);
    if (existing) clearTimeout(existing);
    const timer = setTimeout(() => {
      this.timers.delete(resolved);
      this._enqueue(resolved);
    }, DEBOUNCE_MS);
    this.timers.set(resolved, timer);
  }

  _enqueue(filePath) {
    this.queue = this.queue
      .then(() => this._processFile(filePath))
      .catch((err) => {
        this.stats.errors++;
        this._emit('error', { path: filePath, error: err.message });
      });
  }

  async _waitUntilStable(filePath) {
    let lastSize = -1;
    let lastMtime = -1;
    for (let attempt = 0; attempt < STABLE_POLL_MAX; attempt++) {
      let st;
      try {
        st = await fs.promises.stat(filePath);
      } catch {
        return null;
      }
      if (!st.isFile()) return null;
      if (st.size === lastSize && st.mtimeMs === lastMtime) {
        return st;
      }
      lastSize = st.size;
      lastMtime = st.mtimeMs;
      if (attempt < STABLE_POLL_MAX - 1) {
        await new Promise((resolve) => setTimeout(resolve, STABLE_POLL_MS));
      }
    }
    return null; // still being written — a later fs event will reschedule
  }

  async _processFile(filePath) {
    if (this._isExcluded(filePath)) return;
    if (this.store.isPathWhitelisted(filePath)) return;

    const st = await this._waitUntilStable(filePath);
    if (!st) return;
    if (st.size === 0 || st.size > MAX_SCAN_SIZE) return;

    const now = Date.now();
    const prev = this.seen.get(filePath);
    if (prev && prev.size === st.size && prev.mtimeMs === st.mtimeMs && now - prev.at < DEDUPE_TTL_MS) {
      return;
    }
    this.seen.set(filePath, { size: st.size, mtimeMs: st.mtimeMs, at: now });
    if (this.seen.size > 4096) {
      const cutoff = now - DEDUPE_TTL_MS * 4;
      for (const [k, v] of this.seen) {
        if (v.at < cutoff) this.seen.delete(k);
      }
    }

    this.activeFile = filePath;
    try {
      const result = await scanFileOnDisk(filePath, this.sigDb, {
        mode: 'full',
        whitelist: this.store,
      });
      this.stats.filesScanned++;

      if (result.status === 'error') {
        this.stats.errors++;
        this._emit('error', { path: filePath, error: result.error || 'falha ao ler arquivo' });
        return;
      }

      if (result.status !== 'infected') {
        this.stats.cleanFiles++;
        return;
      }

      this.stats.threatsDetected++;
      const threatEvent = {
        path: filePath,
        fileName: path.basename(filePath),
        score: result.score,
        primaryThreat: result.primaryThreat,
        sha256: result.sha256,
        quarantine: null,
      };

      if (this.config.autoQuarantine) {
        try {
          const record = await this.store.quarantineFile({
            filePath,
            threatName: result.primaryThreat,
            score: result.score,
            sha256: result.sha256,
            findings: result.findings,
          });
          this.stats.filesQuarantined++;
          threatEvent.quarantine = record;
        } catch (err) {
          threatEvent.quarantineError = err.message;
        }
      }

      this._emit('threat', threatEvent);
    } finally {
      this.activeFile = null;
    }
  }

  addPath(dirPath) {
    const resolved = path.resolve(String(dirPath || ''));
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
      throw new Error('Pasta inválida para monitoramento em tempo real.');
    }
    if (!this.config.paths.some((p) => path.resolve(p).toLowerCase() === resolved.toLowerCase())) {
      this.config.paths.push(resolved);
    }
    this._saveConfig();
    if (this.running) this._syncWatchers();
    return this.getStatus();
  }

  removePath(dirPath) {
    const resolved = path.resolve(String(dirPath || '')).toLowerCase();
    this.config.paths = this.config.paths.filter((p) => path.resolve(p).toLowerCase() !== resolved);
    this._saveConfig();
    if (this.running) this._syncWatchers();
    return this.getStatus();
  }

  updateConfig({ enabled, autoQuarantine }) {
    if (typeof autoQuarantine === 'boolean') {
      this.config.autoQuarantine = autoQuarantine;
      this._saveConfig();
    }
    if (typeof enabled === 'boolean') {
      if (enabled && !this.running) this.start();
      else if (!enabled && this.running) this.stop();
    }
    return this.getStatus();
  }

  getStatus() {
    return {
      running: this.running,
      config: {
        enabled: this.config.enabled,
        autoQuarantine: this.config.autoQuarantine,
        paths: [...this.config.paths],
      },
      stats: { ...this.stats },
      watchedDirs: this.watchers.size,
      activeFile: this.activeFile,
      pendingEvents: this.timers.size,
    };
  }
}

module.exports = {
  RealtimeGuard,
  defaultWatchPaths,
};
