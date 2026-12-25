'use strict';

/**
 * AegisGuard Feed Updater.
 *
 * Pulls open threat-intel feeds and writes normalized packs into data/threat_intel:
 *   - feodo-c2      : abuse.ch Feodo Tracker botnet C2 IP blocklist (no auth)
 *   - sslbl-c2      : abuse.ch SSLBL botnet C2 IP blacklist (no auth)
 *   - malwarebazaar : abuse.ch MalwareBazaar recent hashes (needs ABUSECH_AUTH_KEY env)
 *   - custom feeds  : data/threat_intel/feeds.json (any URL: hashlist, json, yar)
 *
 * Every provider is isolated: a failing/empty feed keeps the previous generated pack
 * on disk and records the error in data/feed_report.json.
 *
 * CLI: node engine/feedUpdater.js
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const { URL } = require('url');

const DATA_DIR = path.join(__dirname, '..', 'data');
const INTEL_DIR = path.join(DATA_DIR, 'threat_intel');
const REPORT_PATH = path.join(DATA_DIR, 'feed_report.json');
const FEEDS_CONFIG_PATH = path.join(DATA_DIR, 'feeds.json');

const FETCH_TIMEOUT_MS = 20000;
const MAX_FETCH_BYTES = 8 * 1024 * 1024;
const MAX_REDIRECTS = 4;

function fetchBuffer(url, options = {}) {
  return new Promise((resolve, reject) => {
    let redirects = 0;

    const attempt = (currentUrl) => {
      let u;
      try {
        u = new URL(currentUrl);
      } catch {
        reject(new Error(`URL inválida: ${currentUrl}`));
        return;
      }
      const mod = u.protocol === 'http:' ? http : https;
      const req = mod.request(
        {
          protocol: u.protocol,
          hostname: u.hostname,
          port: u.port || undefined,
          path: u.pathname + u.search,
          method: options.method || 'GET',
          headers: {
            'User-Agent': 'AegisGuard/1.0 (+https://localhost)',
            Accept: '*/*',
            ...(options.headers || {}),
          },
        },
        (res) => {
          if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
            res.resume();
            if (++redirects > MAX_REDIRECTS) {
              reject(new Error('Muitos redirecionamentos'));
              return;
            }
            attempt(new URL(res.headers.location, currentUrl).toString());
            return;
          }
          const chunks = [];
          let total = 0;
          res.on('data', (c) => {
            total += c.length;
            if (total > MAX_FETCH_BYTES) {
              req.destroy(new Error(`Resposta excede ${MAX_FETCH_BYTES} bytes`));
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            resolve({ status: res.statusCode, headers: res.headers, buffer: Buffer.concat(chunks) });
          });
          res.on('error', reject);
        }
      );
      req.setTimeout(FETCH_TIMEOUT_MS, () => req.destroy(new Error('Timeout ao buscar feed')));
      req.on('error', reject);
      if (options.body) req.write(options.body);
      req.end();
    };

    attempt(url);
  });
}

function unquote(v) {
  const s = String(v || '').trim();
  if (s.startsWith('"') && s.endsWith('"')) return s.slice(1, -1);
  return s;
}

function parseCsv(text) {
  const rows = [];
  let header = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const cells = line.split(',').map(unquote);
    if (!header) {
      header = cells.map((c) => c.toLowerCase());
      continue;
    }
    if (cells.length < 2) continue;
    const row = {};
    for (let i = 0; i < header.length; i++) row[header[i]] = cells[i];
    rows.push(row);
  }
  return rows;
}

const IP_RE = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{2,39}$/;

function writePackAtomic(fileName, data) {
  const target = path.join(INTEL_DIR, fileName);
  const tmp = `${target}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, data, 'utf8');
  fs.renameSync(tmp, target);
  return target;
}

function makeC2Signatures(rows, source) {
  const seen = new Set();
  const signatures = [];
  for (const row of rows) {
    const ip = String(row.dst_ip || row.dstip || row.ip || '').trim();
    if (!ip || !IP_RE.test(ip) || seen.has(ip)) continue;
    seen.add(ip);
    const malware = String(row.malware || 'Botnet').trim() || 'Botnet';
    const status = String(row.c2_status || row.status || '').trim();
    signatures.push({
      name: `C2.${source}.${malware}.${ip}`,
      type: 'text',
      pattern: ip,
      caseInsensitive: false,
      severity: 'high',
      score: 65,
      category: 'C2-Infrastructure',
      scope: 'any',
      description: `IP de C2 conhecido (${source}${status ? ' / ' + status : ''}): ${malware}.`,
    });
  }
  return signatures;
}

async function updateFeodo() {
  const url = 'https://feodotracker.abuse.ch/downloads/ipblocklist.csv';
  const res = await fetchBuffer(url);
  if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
  const rows = parseCsv(res.buffer.toString('utf8'));
  const signatures = makeC2Signatures(rows, 'Feodo');
  if (signatures.length === 0) return { count: 0, bytes: res.buffer.length, note: 'feed sem entradas válidas' };
  writePackAtomic('_auto_feodo_c2.json', JSON.stringify({ hashes: [], signatures }, null, 2));
  return { count: signatures.length, bytes: res.buffer.length, file: '_auto_feodo_c2.json' };
}

async function updateSslbl() {
  const url = 'https://sslbl.abuse.ch/blacklist/sslipblacklist.csv';
  const res = await fetchBuffer(url);
  if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
  const text = res.buffer.toString('utf8');
  const rows = parseCsv(text);
  const signatures = makeC2Signatures(rows, 'SSLBL');
  if (signatures.length === 0) return { count: 0, bytes: res.buffer.length, note: 'feed vazio (lista descontinuada)' };
  writePackAtomic('_auto_sslbl_c2.json', JSON.stringify({ hashes: [], signatures }, null, 2));
  return { count: signatures.length, bytes: res.buffer.length, file: '_auto_sslbl_c2.json' };
}

async function updateMalwareBazaar() {
  const key = (process.env.ABUSECH_AUTH_KEY || '').trim();
  if (!key) return { skipped: true, reason: 'ABUSECH_AUTH_KEY não definida' };
  const body = 'query=get_recent&selector=1000';
  const res = await fetchBuffer('https://mb-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: {
      'Auth-Key': key,
      'Content-Type': 'application/x-www-form-urlencoded',
      'Content-Length': Buffer.byteLength(body),
    },
    body,
  });
  if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
  const json = JSON.parse(res.buffer.toString('utf8'));
  if (json.query_status !== 'ok' || !Array.isArray(json.data)) {
    throw new Error(`MalwareBazaar respondeu ${json.query_status || 'formato inesperado'}`);
  }
  const hashes = [];
  const seen = new Set();
  for (const entry of json.data) {
    const sig = entry.signature || 'Unknown';
    const sha256 = String(entry.sha256_hash || '').toLowerCase();
    const md5 = String(entry.md5_hash || '').toLowerCase();
    const tags = Array.isArray(entry.tags) ? entry.tags.join(',') : '';
    if (/^[0-9a-f]{64}$/.test(sha256) && !seen.has(sha256)) {
      seen.add(sha256);
      hashes.push({
        name: `MalwareBazaar.${sig}.${sha256.slice(0, 12)}`,
        hashType: 'sha256',
        hash: sha256,
        severity: 'critical',
        score: 100,
        category: sig,
        description: `Amostra recente do MalwareBazaar${tags ? ' [' + tags + ']' : ''}.`,
      });
    }
    if (/^[0-9a-f]{32}$/.test(md5) && !seen.has(md5)) {
      seen.add(md5);
      hashes.push({
        name: `MalwareBazaar.${sig}.${md5.slice(0, 8)}.md5`,
        hashType: 'md5',
        hash: md5,
        severity: 'critical',
        score: 100,
        category: sig,
        description: `Amostra recente do MalwareBazaar (MD5)${tags ? ' [' + tags + ']' : ''}.`,
      });
    }
  }
  if (hashes.length === 0) return { count: 0, bytes: res.buffer.length, note: 'sem hashes na resposta' };
  writePackAtomic('_auto_malwarebazaar_hashes.json', JSON.stringify({ hashes, signatures: [] }, null, 2));
  return { count: hashes.length, bytes: res.buffer.length, file: '_auto_malwarebazaar_hashes.json' };
}

function readCustomFeeds() {
  try {
    if (!fs.existsSync(FEEDS_CONFIG_PATH)) return [];
    const raw = JSON.parse(fs.readFileSync(FEEDS_CONFIG_PATH, 'utf8'));
    return Array.isArray(raw.feeds) ? raw.feeds : [];
  } catch {
    return [];
  }
}

function slugify(s) {
  return String(s || 'feed').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'feed';
}

async function updateCustomFeeds() {
  const feeds = readCustomFeeds();
  const results = [];
  for (const feed of feeds) {
    const name = slugify(feed.name || feed.url);
    const id = `custom:${name}`;
    const started = Date.now();
    try {
      if (!feed.url) throw new Error('feed sem url');
      const format = String(feed.format || 'hashlist').toLowerCase();
      const res = await fetchBuffer(feed.url, { headers: feed.headers || {} });
      if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
      const text = res.buffer.toString('utf8');
      if (format === 'json') {
        const parsed = JSON.parse(text);
        if (!parsed || (!Array.isArray(parsed.hashes) && !Array.isArray(parsed.signatures))) {
          throw new Error('JSON precisa conter arrays "hashes" e/ou "signatures"');
        }
        writePackAtomic(`_auto_custom_${name}.json`, JSON.stringify(parsed, null, 2));
      } else if (format === 'yar' || format === 'yara') {
        writePackAtomic(`_auto_custom_${name}.yar`, text);
      } else {
        writePackAtomic(`_auto_custom_${name}.txt`, text);
      }
      results.push({ id, ok: true, bytes: res.buffer.length, file: `_auto_custom_${name}.${format === 'yar' || format === 'yara' ? 'yar' : format === 'json' ? 'json' : 'txt'}`, durationMs: Date.now() - started });
    } catch (err) {
      results.push({ id, ok: false, error: err.message, durationMs: Date.now() - started });
    }
  }
  return results;
}

async function runFeedUpdate() {
  if (!fs.existsSync(INTEL_DIR)) fs.mkdirSync(INTEL_DIR, { recursive: true });
  const startedAt = new Date().toISOString();
  const providers = [];

  const runOne = async (id, fn) => {
    const t0 = Date.now();
    try {
      const r = await fn();
      providers.push({ id, ok: !r.skipped, ...r, durationMs: Date.now() - t0 });
    } catch (err) {
      providers.push({ id, ok: false, error: err.message, durationMs: Date.now() - t0 });
    }
  };

  await runOne('feodo-c2', updateFeodo);
  await runOne('sslbl-c2', updateSslbl);
  await runOne('malwarebazaar', updateMalwareBazaar);

  try {
    const custom = await updateCustomFeeds();
    if (custom.length === 0) {
      providers.push({ id: 'custom-feeds', ok: true, count: 0, note: 'nenhum feed em feeds.json' });
    } else {
      for (const c of custom) providers.push(c);
    }
  } catch (err) {
    providers.push({ id: 'custom-feeds', ok: false, error: err.message });
  }

  const report = {
    updatedAt: new Date().toISOString(),
    startedAt,
    durationMs: Date.now() - Date.parse(startedAt),
    providers,
  };
  try {
    const tmp = `${REPORT_PATH}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(report, null, 2), 'utf8');
    fs.renameSync(tmp, REPORT_PATH);
  } catch {
    // non-fatal
  }
  return report;
}

function readLastFeedReport() {
  try {
    if (fs.existsSync(REPORT_PATH)) return JSON.parse(fs.readFileSync(REPORT_PATH, 'utf8'));
  } catch {
    // ignore
  }
  return null;
}

function isFeedUpdateStale(maxAgeMs = 12 * 60 * 60 * 1000) {
  const rep = readLastFeedReport();
  if (!rep || !rep.updatedAt) return true;
  const t = Date.parse(rep.updatedAt);
  return !Number.isFinite(t) || Date.now() - t > maxAgeMs;
}

if (require.main === module) {
  runFeedUpdate()
    .then((report) => {
      for (const p of report.providers) {
        const status = p.skipped ? 'SKIP' : p.ok ? 'OK' : 'FAIL';
        console.log(`[${status}] ${p.id}${p.count !== undefined ? ` count=${p.count}` : ''}${p.file ? ` -> ${p.file}` : ''}${p.note ? ` (${p.note})` : ''}${p.reason ? ` (${p.reason})` : ''}${p.error ? ` (${p.error})` : ''}`);
      }
      console.log(`Relatório salvo em ${REPORT_PATH}`);
    })
    .catch((err) => {
      console.error('Feed update falhou:', err.message);
      process.exit(1);
    });
}

module.exports = {
  runFeedUpdate,
  readLastFeedReport,
  isFeedUpdateStale,
  fetchBuffer,
  parseCsv,
  makeC2Signatures,
};
