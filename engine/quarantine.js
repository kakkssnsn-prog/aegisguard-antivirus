'use strict';

const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');

const ROOT_DIR = path.join(__dirname, '..');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const QUARANTINE_DIR = path.join(ROOT_DIR, 'quarantine');
const SAMPLES_DIR = path.join(ROOT_DIR, 'test_samples');

const QUARANTINE_META_PATH = path.join(DATA_DIR, 'quarantine.json');
const HISTORY_PATH = path.join(DATA_DIR, 'history.json');
const WHITELIST_PATH = path.join(DATA_DIR, 'whitelist.json');

const XOR_CHUNK = 4 * 1024 * 1024;
const MAGIC_HEADER = Buffer.from('AGQV1\0\0\0', 'ascii');

function ensureDirs() {
  for (const dir of [DATA_DIR, QUARANTINE_DIR, SAMPLES_DIR]) {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }
}

function xorBufferInPlace(buf, len, keyByte) {
  for (let i = 0; i < len; i++) {
    buf[i] ^= (keyByte + (i & 0x3f)) & 0xff;
  }
}

async function streamXorFile(srcPath, dstPath, keyByte, writeHeader, skipHeader) {
  const srcFh = await fsp.open(srcPath, 'r');
  const dstFh = await fsp.open(dstPath, 'w');
  try {
    const stat = await srcFh.stat();
    let readPos = skipHeader ? MAGIC_HEADER.length : 0;
    let writePos = 0;

    if (writeHeader) {
      await dstFh.write(MAGIC_HEADER, 0, MAGIC_HEADER.length, 0);
      writePos += MAGIC_HEADER.length;
    }

    const buf = Buffer.allocUnsafe(Math.min(XOR_CHUNK, Math.max(65536, stat.size || 65536)));
    while (readPos < stat.size) {
      const toRead = Math.min(buf.length, stat.size - readPos);
      const { bytesRead } = await srcFh.read(buf, 0, toRead, readPos);
      if (bytesRead <= 0) break;
      xorBufferInPlace(buf, bytesRead, keyByte);
      await dstFh.write(buf, 0, bytesRead, writePos);
      readPos += bytesRead;
      writePos += bytesRead;
    }
  } finally {
    await srcFh.close().catch(() => {});
    await dstFh.close().catch(() => {});
  }
}

class SecurityStore {
  constructor() {
    ensureDirs();
    this.quarantine = this._loadJson(QUARANTINE_META_PATH, []);
    this.history = this._loadJson(HISTORY_PATH, []);
    this.whitelist = this._loadJson(WHITELIST_PATH, { paths: [], hashes: [] });
  }

  _loadJson(filePath, fallback) {
    try {
      if (fs.existsSync(filePath)) {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
      }
    } catch {
      // ignore corrupted file
    }
    return fallback;
  }

  _saveJson(filePath, data) {
    ensureDirs();
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
  }

  getQuarantineDir() {
    return QUARANTINE_DIR;
  }

  getSamplesDir() {
    return SAMPLES_DIR;
  }

  // ---- Quarantine Operations ----

  listQuarantine() {
    return this.quarantine;
  }

  async quarantineFile({ filePath, threatName, score, sha256, findings }) {
    ensureDirs();
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new Error('O arquivo original não foi encontrado no disco.');
    }
    const stat = await fsp.stat(resolved);
    if (!stat.isFile()) {
      throw new Error('Apenas arquivos podem ser movidos para a quarentena.');
    }

    const id = `Q-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const keyByte = 0x5a ^ (crypto.randomBytes(1)[0] & 0x7f) || 0x5a;
    const vaultFile = path.join(QUARANTINE_DIR, `${id}.agq`);

    await streamXorFile(resolved, vaultFile, keyByte, true, false);
    await fsp.unlink(resolved);

    const record = {
      id,
      fileName: path.basename(resolved),
      originalPath: resolved,
      vaultFile,
      keyByte,
      size: stat.size,
      sha256: sha256 || null,
      threatName: threatName || 'Ameaça Detectada',
      score: score || 0,
      findingCount: Array.isArray(findings) ? findings.length : 0,
      quarantinedAt: new Date().toISOString(),
    };

    this.quarantine.unshift(record);
    this._saveJson(QUARANTINE_META_PATH, this.quarantine);
    return record;
  }

  async restoreQuarantine(id) {
    const idx = this.quarantine.findIndex((q) => q.id === id);
    if (idx === -1) throw new Error('Item não encontrado na quarentena.');

    const item = this.quarantine[idx];
    if (!fs.existsSync(item.vaultFile)) {
      this.quarantine.splice(idx, 1);
      this._saveJson(QUARANTINE_META_PATH, this.quarantine);
      throw new Error('O arquivo isolado não existe mais no cofre.');
    }

    const parentDir = path.dirname(item.originalPath);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
    }

    let restorePath = item.originalPath;
    if (fs.existsSync(restorePath)) {
      const ext = path.extname(restorePath);
      const base = restorePath.slice(0, restorePath.length - ext.length);
      restorePath = `${base}_restored_${Date.now()}${ext}`;
    }

    await streamXorFile(item.vaultFile, restorePath, item.keyByte, false, true);
    await fsp.unlink(item.vaultFile).catch(() => {});

    this.quarantine.splice(idx, 1);
    this._saveJson(QUARANTINE_META_PATH, this.quarantine);
    return { restoredPath: restorePath, item };
  }

  async deleteQuarantine(id) {
    const idx = this.quarantine.findIndex((q) => q.id === id);
    if (idx === -1) throw new Error('Item não encontrado na quarentena.');

    const item = this.quarantine[idx];
    if (item.vaultFile && fs.existsSync(item.vaultFile)) {
      await fsp.unlink(item.vaultFile).catch(() => {});
    }
    this.quarantine.splice(idx, 1);
    this._saveJson(QUARANTINE_META_PATH, this.quarantine);
    return item;
  }

  async purgeAllQuarantine() {
    let removed = 0;
    for (const item of this.quarantine) {
      if (item.vaultFile && fs.existsSync(item.vaultFile)) {
        await fsp.unlink(item.vaultFile).catch(() => {});
      }
      removed++;
    }
    this.quarantine = [];
    this._saveJson(QUARANTINE_META_PATH, this.quarantine);
    return removed;
  }

  // ---- Whitelist Operations ----

  isPathWhitelisted(filePath) {
    const norm = path.resolve(filePath).toLowerCase();
    return this.whitelist.paths.some((p) => p.toLowerCase() === norm);
  }

  isHashWhitelisted(sha256) {
    if (!sha256) return false;
    const norm = sha256.toLowerCase();
    return this.whitelist.hashes.some((h) => h.hash === norm);
  }

  addWhitelist({ filePath, sha256, note }) {
    if (filePath) {
      const norm = path.resolve(filePath);
      if (!this.whitelist.paths.some((p) => p.toLowerCase() === norm.toLowerCase())) {
        this.whitelist.paths.push(norm);
      }
    }
    if (sha256) {
      const norm = sha256.toLowerCase();
      if (!this.whitelist.hashes.some((h) => h.hash === norm)) {
        this.whitelist.hashes.push({
          hash: norm,
          note: note || (filePath ? path.basename(filePath) : 'Whitelist'),
          addedAt: new Date().toISOString(),
        });
      }
    }
    this._saveJson(WHITELIST_PATH, this.whitelist);
    return this.whitelist;
  }

  removeWhitelist({ filePath, sha256 }) {
    if (filePath) {
      const norm = path.resolve(filePath).toLowerCase();
      this.whitelist.paths = this.whitelist.paths.filter((p) => p.toLowerCase() !== norm);
    }
    if (sha256) {
      const norm = sha256.toLowerCase();
      this.whitelist.hashes = this.whitelist.hashes.filter((h) => h.hash !== norm);
    }
    this._saveJson(WHITELIST_PATH, this.whitelist);
    return this.whitelist;
  }

  getWhitelist() {
    return this.whitelist;
  }

  // ---- Scan History Operations ----

  recordHistory(report) {
    const entry = {
      id: report.id,
      label: report.label,
      mode: report.mode,
      state: report.state,
      targets: report.targets,
      startedAt: new Date(report.startedAt).toISOString(),
      finishedAt: new Date(report.finishedAt || Date.now()).toISOString(),
      elapsedMs: report.elapsedMs,
      totalFiles: report.totalFiles,
      scannedFiles: report.scannedFiles,
      totalBytes: report.totalBytes,
      scannedBytes: report.scannedBytes,
      avgSpeedBps: report.avgSpeedBps,
      peakSpeedBps: report.peakSpeedBps,
      cleanCount: report.cleanCount,
      suspiciousCount: report.suspiciousCount,
      infectedCount: report.infectedCount,
      errorCount: report.errorCount,
      threats: (report.threats || []).slice(0, 50).map((t) => ({
        fileName: t.fileName,
        filePath: t.filePath,
        size: t.size,
        status: t.status,
        score: t.score,
        primaryThreat: t.primaryThreat,
        sha256: t.sha256,
      })),
    };
    this.history.unshift(entry);
    if (this.history.length > 100) this.history.length = 100;
    this._saveJson(HISTORY_PATH, this.history);
    return entry;
  }

  listHistory() {
    return this.history;
  }

  clearHistory() {
    this.history = [];
    this._saveJson(HISTORY_PATH, this.history);
  }

  // ---- Safe Test Lab Sample Generator ----

  async generateSample(kind, sizeMb = 256) {
    ensureDirs();

    if (kind === 'eicar') {
      // Constructed dynamically so static files aren't falsely flagged
      const part1 = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$';
      const part2 = 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
      const filePath = path.join(SAMPLES_DIR, 'eicar_teste_padrao.txt');
      await fsp.writeFile(filePath, part1 + part2, 'ascii');
      return { filePath, fileName: path.basename(filePath), size: (part1 + part2).length };
    }

    if (kind === 'heuristic_script') {
      const filePath = path.join(SAMPLES_DIR, 'teste_heuristica_script.ps1');
      const fakePayload = Buffer.from('echo "AegisGuard Safe Test Sample"').toString('base64').repeat(16);
      const content = [
        '# Arquivo INOFENSIVO de teste de heuristica do AegisGuard',
        '# Nao execute — apenas para validar deteccao de padroes suspeitos',
        '$c = "Net.WebClient).DownloadString(\'http://example.invalid/demo\')"',
        '$e = "amsiInitFailed"',
        `$b64 = "${fakePayload}"`,
        '$cmd = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($b64))',
        '# Invoke-Expression $cmd',
      ].join('\n');
      await fsp.writeFile(filePath, content, 'utf8');
      return { filePath, fileName: path.basename(filePath), size: Buffer.byteLength(content) };
    }

    if (kind === 'disguised') {
      const filePath = path.join(SAMPLES_DIR, 'fatura_disfarcada.pdf.exe');
      // Harmless dummy buffer starting with MZ magic header (non-runnable minimal stub)
      const buf = Buffer.alloc(4096, 0x00);
      buf[0] = 0x4d; // M
      buf[1] = 0x5a; // Z
      buf.write('AegisGuard Safe Disguised Header Test File', 128, 'ascii');
      await fsp.writeFile(filePath, buf);
      return { filePath, fileName: path.basename(filePath), size: buf.length };
    }

    if (kind === 'fud_evasion') {
      // Harmless synthetic minimal PE64 container simulating advanced FUD evasion
      // (importless + direct x64 syscall stub + XOR-encrypted VirtualAlloc/CreateRemoteThread strings!)
      const filePath = path.join(SAMPLES_DIR, 'simulador_fud_evasao.exe');
      const buf = Buffer.alloc(2048, 0x00);
      buf[0] = 0x4d; buf[1] = 0x5a; // MZ
      buf.writeUInt32LE(0x80, 0x3c); // e_lfanew = 0x80
      buf.writeUInt32LE(0x00004550, 0x80); // PE\0\0
      buf.writeUInt16LE(0x8664, 0x84); // x64
      buf.writeUInt16LE(2, 0x86); // 2 sections
      buf.writeUInt16LE(0xf0, 0x94); // SizeOfOptionalHeader
      buf.writeUInt16LE(0x0022, 0x96); // Executable
      buf.writeUInt16LE(0x020b, 0x98); // PE32+
      buf.writeUInt32LE(0x1000, 0xa8); // AddressOfEntryPoint

      // Section 1: .text (offset 0x188) -> Raw 0x400, Size 0x200, RWX
      const sec1 = 0x188;
      buf.write('.text', sec1, 'ascii');
      buf.writeUInt32LE(0x200, sec1 + 8);
      buf.writeUInt32LE(0x1000, sec1 + 12);
      buf.writeUInt32LE(0x200, sec1 + 16);
      buf.writeUInt32LE(0x400, sec1 + 20);
      buf.writeUInt32LE(0xe0000020, sec1 + 36); // RWX code

      // Section 2: .enc (offset 0x1b0) -> Raw 0x600, Size 0x200
      const sec2 = 0x1b0;
      buf.write('.enc', sec2, 'ascii');
      buf.writeUInt32LE(0x200, sec2 + 8);
      buf.writeUInt32LE(0x2000, sec2 + 12);
      buf.writeUInt32LE(0x200, sec2 + 16);
      buf.writeUInt32LE(0x600, sec2 + 20);
      buf.writeUInt32LE(0x40000040, sec2 + 36);

      // Put simulated x64 direct syscall stub + ROR13 + AMSI patch bytes in .text (never meant to run)
      const stub = Buffer.from([
        0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3, // mov r10,rcx; mov eax,0x18; syscall; ret
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, // gs:[0x60] PEB walk
        0xc1, 0xcf, 0x0d, // ror edi, 13
      ]);
      stub.copy(buf, 0x400);

      // Put XOR-encrypted (key 0x5A) hidden strings + high-entropy block in .enc
      const secret = Buffer.from('VirtualAllocEx|CreateRemoteThread|AmsiScanBuffer|NtCreateThreadEx', 'ascii');
      for (let i = 0; i < secret.length; i++) buf[0x600 + i] = secret[i] ^ 0x5a;
      const randBlob = crypto.randomBytes(256);
      randBlob.copy(buf, 0x680);

      await fsp.writeFile(filePath, buf);
      return { filePath, fileName: path.basename(filePath), size: buf.length };
    }

    if (kind === 'large_benchmark' || kind === 'large_infected') {
      const clampedMb = Math.min(2048, Math.max(32, Number(sizeMb) || 256));
      const isInfected = kind === 'large_infected';
      const fileName = isInfected
        ? `benchmark_${clampedMb}MB_com_assinatura_no_fim.bin`
        : `benchmark_${clampedMb}MB_limpo.bin`;
      const filePath = path.join(SAMPLES_DIR, fileName);

      const fh = await fsp.open(filePath, 'w');
      try {
        // Fill quickly with a deterministic 4MB repeating block
        const block = Buffer.alloc(4 * 1024 * 1024);
        for (let i = 0; i < block.length; i += 4) {
          block[i] = (i * 13) & 0xff;
          block[i + 1] = 0x41;
          block[i + 2] = 0x47;
          block[i + 3] = (i >> 8) & 0xff;
        }
        const totalBytes = clampedMb * 1024 * 1024;
        let written = 0;
        while (written < totalBytes) {
          const toWrite = Math.min(block.length, totalBytes - written);
          await fh.write(block, 0, toWrite, written);
          written += toWrite;
        }
        if (isInfected) {
          // Place test signature near the very end of the giant file to prove 100% coverage!
          const sig = Buffer.from(
            'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
            'ascii'
          );
          await fh.write(sig, 0, sig.length, totalBytes - 1024);
        }
      } finally {
        await fh.close();
      }
      return { filePath, fileName, size: clampedMb * 1024 * 1024 };
    }

    throw new Error(`Tipo de amostra desconhecido: ${kind}`);
  }
}

module.exports = {
  SecurityStore,
  QUARANTINE_DIR,
  SAMPLES_DIR,
};
