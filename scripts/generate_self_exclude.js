#!/usr/bin/env node
'use strict';

/**
 * Regenerates data/self_exclude.json: SHA-256 allowlist (hash-pinned self-exclusion)
 * of files tracked in git. archiveAnalyzer skips inner signature scanning for ZIP
 * entries whose bytes match one of these hashes exactly, so the AegisGuard release
 * zip does not flag its own signature packs / test fixtures.
 *
 * Run after changing tracked files:  node scripts/generate_self_exclude.js
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const OUT = path.join(ROOT, 'data', 'self_exclude.json');

const raw = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 });
const files = raw.toString('utf8').split('\0').filter(Boolean);
const map = {};

for (const rel of files) {
  if (rel === 'data/self_exclude.json') continue;
  let content;
  try {
    content = execFileSync('git', ['show', `:${rel}`], { cwd: ROOT, maxBuffer: 32 * 1024 * 1024 });
  } catch {
    continue;
  }
  const sha256 = crypto.createHash('sha256').update(content).digest('hex');
  map[sha256] = rel;
}

const out = {
  description:
    'SHA-256 allowlist of AegisGuard own distribution files (hash-pinned self-exclusion for archive scanning). Regenerate with node scripts/generate_self_exclude.js',
  files: map,
};
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, `${JSON.stringify(out, null, 2)}\n`, 'utf8');
console.log(`self_exclude: ${Object.keys(map).length} files -> ${OUT}`);
