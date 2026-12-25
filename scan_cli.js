#!/usr/bin/env node
'use strict';

/**
 * AegisGuard CLI scanner (used by the Explorer context menu and standalone).
 *
 * Usage:
 *   node scan_cli.js <file-or-folder> [more targets...] [--json] [--quarantine] [--pause]
 *
 * Exit codes: 0 = clean, 2 = infected found, 1 = usage/error.
 */

const fs = require('fs');
const path = require('path');
const { SignatureDatabase } = require('./engine/signatures');
const { SecurityStore } = require('./engine/quarantine');
const { scanFileOnDisk, collectFiles } = require('./engine/scanner');

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const targets = args.filter((a) => !a.startsWith('--'));
const asJson = flags.has('--json');
const doQuarantine = flags.has('--quarantine');
const pauseAtEnd = flags.has('--pause');

function pauseIfRequested(code) {
  if (!pauseAtEnd) return process.exit(code);
  process.stdout.write('\nPressione Enter para fechar...');
  if (!process.stdin.isTTY) return process.exit(code);
  process.stdin.resume();
  process.stdin.once('data', () => process.exit(code));
  setTimeout(() => process.exit(code), 60000).unref();
}

async function main() {
  if (targets.length === 0) {
    console.error('Uso: node scan_cli.js <arquivo|pasta> [...] [--json] [--quarantine] [--pause]');
    return 1;
  }

  const sigDb = new SignatureDatabase();
  const store = new SecurityStore();
  const resolvedTargets = [];
  for (const t of targets) {
    const r = path.resolve(t);
    if (!fs.existsSync(r)) {
      if (!asJson) console.error(`Alvo não encontrado: ${t}`);
      continue;
    }
    resolvedTargets.push(r);
  }
  if (resolvedTargets.length === 0) return 1;

  const files = [];
  for (const target of resolvedTargets) {
    const st = fs.statSync(target);
    if (st.isDirectory()) {
      const collected = await collectFiles([target], [store.getQuarantineDir(), __dirname]);
      files.push(...collected.files.map((f) => f.path));
    } else if (st.isFile()) {
      files.push(target);
    }
  }

  const startedAt = Date.now();
  const results = [];
  let infectedCount = 0;
  let suspiciousCount = 0;
  let errorCount = 0;
  let quarantinedCount = 0;

  for (const filePath of files) {
    const r = await scanFileOnDisk(filePath, sigDb, { mode: 'full', whitelist: store });
    if (r.status === 'infected') infectedCount++;
    else if (r.status === 'suspicious') suspiciousCount++;
    else if (r.status === 'error') errorCount++;

    const row = {
      filePath,
      status: r.status,
      score: r.score,
      primaryThreat: r.primaryThreat || null,
      findings: (r.findings || []).slice(0, 5).map((f) => ({ id: f.id, name: f.name, score: f.score })),
    };

    if (r.status === 'infected' && doQuarantine) {
      try {
        const rec = await store.quarantineFile({
          filePath,
          threatName: r.primaryThreat,
          score: r.score,
          sha256: r.sha256,
          findings: r.findings,
        });
        row.quarantined = { id: rec.id, fileName: rec.fileName };
        quarantinedCount++;
      } catch (err) {
        row.quarantineError = err.message;
      }
    }
    results.push(row);

    if (!asJson && (r.status === 'infected' || r.status === 'suspicious' || r.status === 'error')) {
      const icon = r.status === 'infected' ? '[AMEAÇA]' : r.status === 'suspicious' ? '[SUSPEITO]' : '[ERRO]';
      console.log(`${icon} ${filePath}`);
      if (r.primaryThreat) console.log(`   ${r.primaryThreat} (score ${r.score})`);
      if (row.quarantined) console.log(`   -> quarentena: ${row.quarantined.id}`);
    }
  }

  const summary = {
    aegisguard: true,
    scannedFiles: files.length,
    infectedCount,
    suspiciousCount,
    errorCount,
    quarantinedCount,
    durationMs: Date.now() - startedAt,
    results: results.filter((r) => r.status !== 'clean' || asJson),
  };

  if (asJson) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(`\nAegisGuard: ${summary.scannedFiles} arquivo(s) em ${summary.durationMs} ms | ${infectedCount} ameaça(s) | ${suspiciousCount} suspeito(s) | ${quarantinedCount} em quarentena`);
  }
  return infectedCount > 0 ? 2 : 0;
}

main()
  .then((code) => pauseIfRequested(code))
  .catch((err) => {
    if (asJson) console.log(JSON.stringify({ aegisguard: true, error: err.message }));
    else console.error('Erro:', err.message);
    pauseIfRequested(1);
  });
