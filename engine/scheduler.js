'use strict';

/**
 * AegisGuard Scheduled Protection.
 *
 * Runs automatic quick scans on a fixed interval and optionally on server startup.
 * The actual scan execution is injected by server.js (onRun) so this module only
 * owns timing, persisted config and run telemetry.
 */

const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', 'data');
const CONFIG_PATH = path.join(DATA_DIR, 'schedule.json');

const DEFAULTS = {
  enabled: true,
  intervalHours: 12,
  scanOnStartup: true,
  autoQuarantine: true,
  mode: 'full',
};

function clampInterval(hours) {
  const n = Number(hours);
  if (!Number.isFinite(n)) return DEFAULTS.intervalHours;
  return Math.min(168, Math.max(0.5, n));
}

class ScanScheduler {
  constructor({ onRun, onEvent = null, configPath = CONFIG_PATH, persistConfig = true, startupDelayMs = 45000 }) {
    this.onRun = onRun;
    this.onEvent = typeof onEvent === 'function' ? onEvent : () => {};
    this.configPath = configPath;
    this.persistConfig = persistConfig;
    this.startupDelayMs = startupDelayMs;

    this.started = false;
    this.busy = false;
    this.nextRunAt = null;
    this.lastRun = null;
    this.intervalTimer = null;
    this.startupTimer = null;
    this.config = this._loadConfig();
  }

  _loadConfig() {
    try {
      if (fs.existsSync(this.configPath)) {
        const raw = JSON.parse(fs.readFileSync(this.configPath, 'utf8'));
        return {
          enabled: raw.enabled !== false,
          intervalHours: clampInterval(raw.intervalHours),
          scanOnStartup: raw.scanOnStartup !== false,
          autoQuarantine: raw.autoQuarantine !== false,
          mode: raw.mode === 'turbo' ? 'turbo' : 'full',
        };
      }
    } catch {
      // corrupted config — fall through to defaults
    }
    return { ...DEFAULTS };
  }

  _saveConfig() {
    if (!this.persistConfig) return;
    try {
      const dir = path.dirname(this.configPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(this.configPath, JSON.stringify(this.config, null, 2), 'utf8');
    } catch {
      // non-fatal
    }
  }

  start() {
    if (this.started) return this.getStatus();
    this.started = true;
    if (this.config.enabled) {
      this._scheduleNext();
      if (this.config.scanOnStartup) {
        this.startupTimer = setTimeout(() => {
          this.startupTimer = null;
          this.trigger('startup');
        }, this.startupDelayMs);
        if (this.startupTimer.unref) this.startupTimer.unref();
      }
    }
    return this.getStatus();
  }

  stop() {
    this.started = false;
    if (this.intervalTimer) clearTimeout(this.intervalTimer);
    if (this.startupTimer) clearTimeout(this.startupTimer);
    this.intervalTimer = null;
    this.startupTimer = null;
    this.nextRunAt = null;
    return this.getStatus();
  }

  _clearTimers() {
    if (this.intervalTimer) clearTimeout(this.intervalTimer);
    if (this.startupTimer) clearTimeout(this.startupTimer);
    this.intervalTimer = null;
    this.startupTimer = null;
    this.nextRunAt = null;
  }

  _scheduleNext() {
    if (this.intervalTimer) clearTimeout(this.intervalTimer);
    this.intervalTimer = null;
    if (!this.started || !this.config.enabled) {
      this.nextRunAt = null;
      return;
    }
    const ms = Math.round(this.config.intervalHours * 3600 * 1000);
    this.nextRunAt = new Date(Date.now() + ms).toISOString();
    this.intervalTimer = setTimeout(() => {
      this.intervalTimer = null;
      this.trigger('interval');
    }, ms);
    if (this.intervalTimer.unref) this.intervalTimer.unref();
  }

  async trigger(reason = 'manual') {
    if (this.busy) {
      return { ok: false, skipped: true, reason: 'busy' };
    }
    this.busy = true;
    const startedAt = Date.now();
    this.onEvent('schedule_event', { kind: 'run_started', reason, at: new Date(startedAt).toISOString() });
    try {
      const result = await this.onRun(reason, { ...this.config });
      this.lastRun = {
        at: new Date(startedAt).toISOString(),
        reason,
        ok: !(result && result.skipped),
        durationMs: Date.now() - startedAt,
        ...(result || {}),
      };
      this.onEvent('schedule_event', { kind: 'run_complete', ...this.lastRun });
      return { ok: true, ...(result || {}) };
    } catch (err) {
      this.lastRun = {
        at: new Date(startedAt).toISOString(),
        reason,
        ok: false,
        durationMs: Date.now() - startedAt,
        error: err.message,
      };
      this.onEvent('schedule_event', { kind: 'run_error', ...this.lastRun });
      return { ok: false, error: err.message };
    } finally {
      this.busy = false;
      if (this.started && this.config.enabled) this._scheduleNext();
    }
  }

  updateConfig(patch = {}) {
    let changed = false;
    if (typeof patch.enabled === 'boolean') {
      this.config.enabled = patch.enabled;
      changed = true;
    }
    if (typeof patch.scanOnStartup === 'boolean') {
      this.config.scanOnStartup = patch.scanOnStartup;
      changed = true;
    }
    if (typeof patch.autoQuarantine === 'boolean') {
      this.config.autoQuarantine = patch.autoQuarantine;
      changed = true;
    }
    if (patch.mode === 'full' || patch.mode === 'turbo') {
      this.config.mode = patch.mode;
      changed = true;
    }
    if (patch.intervalHours !== undefined) {
      this.config.intervalHours = clampInterval(patch.intervalHours);
      changed = true;
    }
    if (changed) this._saveConfig();
    if (this.started) {
      if (!this.config.enabled) {
        this._clearTimers();
      } else {
        this._scheduleNext();
        if (!this.config.scanOnStartup && this.startupTimer) {
          clearTimeout(this.startupTimer);
          this.startupTimer = null;
        }
      }
    }
    return this.getStatus();
  }

  getStatus() {
    return {
      started: this.started,
      busy: this.busy,
      config: { ...this.config },
      nextRunAt: this.nextRunAt,
      startupScanPending: Boolean(this.startupTimer),
      lastRun: this.lastRun,
    };
  }
}

module.exports = {
  ScanScheduler,
  DEFAULTS,
};
