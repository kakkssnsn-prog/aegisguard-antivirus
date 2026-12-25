'use strict';

const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const EventEmitter = require('events');

const { analyzePE } = require('./peAnalyzer');
const { analyzeZipArchive } = require('./archiveAnalyzer');
const { detectMagicType, runHeuristics, SCRIPT_EXTENSIONS } = require('./heuristics');
const { runDifferentialCryptoScan, runBruteForceXorPass, runTextEncodingDecoders, analyzeOpcodes } = require('./opcodeAnalyzer');
const { analyzeELF, analyzeMachO, analyzeOLE2Office, analyzeSupplyChain } = require('./multiPlatformAnalyzer');

const PROSE_EXTENSIONS = new Set([
  '.txt', '.md', '.markdown', '.rst', '.log', '.csv', '.tsv', '.ini', '.cfg', '.conf', '.toml', '.yaml', '.yml',
]);
const {
  parseELFMetadata,
  parseMachOMetadata,
  analyzePDFStreams,
  detectCompressedBlobMagic,
  analyzeCompressedBlob,
  analyzeScriptFormat,
  analyzeRTF,
  analyzeLNK,
  analyzeImageTailCarve,
  analyzeSWF,
  analyzeJSONValues,
} = require('./formatAnalyzers');
const {
  analyzeOLE2Streams,
  analyzeISO9660,
  analyzePYC,
  analyzeEML,
  analyzeConfigShortcutFormat,
  analyzeMSBuildXML,
} = require('./containerParsers');
const { emulateBuffer } = require('./x86Emulator');
const { detectAntiAnalysisAndShellcode, detectLotlAndPersistence, appendAuditLog } = require('./behaviorEngine');

const CHUNK_SIZE = 4 * 1024 * 1024; // 4 MB optimal sequential I/O window
const HEADER_SAMPLE_SIZE = 256 * 1024; // 256 KB header/script sample
const TURBO_THRESHOLD = 128 * 1024 * 1024; // 128 MB threshold for Turbo stratified mode

function computeEntropyFromHist(hist, totalBytes) {
  if (!totalBytes || totalBytes <= 0) return 0;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const c = hist[i];
    if (c > 0) {
      const p = c / totalBytes;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(3));
}

function classifyThreat(score, hasCriticalSig) {
  if (hasCriticalSig || score >= 60) return 'infected';
  if (score >= 25) return 'suspicious';
  return 'clean';
}

function deduplicateAndScore(findings) {
  const seen = new Set();
  const unique = [];
  for (const f of findings) {
    const key = `${f.id}:${f.name}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(f);
    }
  }

  // Sort by severity/score descending
  unique.sort((a, b) => (b.score || 0) - (a.score || 0));

  let totalScore = 0;
  let hasCriticalSig = false;
  for (const f of unique) {
    totalScore += Number(f.score) || 0;
    if (f.severity === 'critical' && (f.source === 'hash' || f.source === 'signature')) {
      hasCriticalSig = true;
    }
  }

  const finalScore = Math.min(100, totalScore);
  const status = classifyThreat(finalScore, hasCriticalSig);
  const primaryThreat = unique.length > 0 ? unique[0].name : null;

  return {
    findings: unique,
    score: finalScore,
    status,
    primaryThreat,
  };
}

/**
 * Scan a single file on disk using O(1) memory chunked streaming.
 */
async function scanFileOnDisk(filePath, sigDb, options = {}) {
  const startedAt = Date.now();
  const mode = options.mode === 'turbo' ? 'turbo' : 'full';
  const control = options.control || { cancelled: false, paused: false };
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
  const whitelist = options.whitelist || null;

  const fileName = path.basename(filePath);
  const ext = path.extname(fileName).toLowerCase();

  if (whitelist && whitelist.isPathWhitelisted(filePath)) {
    const st = await fsp.stat(filePath).catch(() => ({ size: 0 }));
    return {
      filePath,
      fileName,
      size: st.size || 0,
      status: 'whitelisted',
      score: 0,
      primaryThreat: null,
      findings: [],
      durationMs: Date.now() - startedAt,
      speedBps: 0,
      scanCoverage: 'Whitelist',
      magic: { type: 'whitelisted', label: 'Permitido pelo Usuário' },
    };
  }

  let stat;
  try {
    stat = await fsp.stat(filePath);
  } catch (err) {
    return {
      filePath,
      fileName,
      size: 0,
      status: 'error',
      error: `Não foi possível acessar o arquivo: ${err.code || err.message}`,
      score: 0,
      findings: [],
      durationMs: Date.now() - startedAt,
    };
  }

  const fileSize = stat.size;
  let fh = null;

  try {
    fh = await fsp.open(filePath, 'r');
    const fd = fh.fd;

    const emitStage = (phase, bytesDone, speedBps = 0) => {
      if (onProgress) {
        onProgress({
          filePath,
          fileName,
          fileSize,
          bytesDone,
          percent: fileSize > 0 ? Math.min(100, (bytesDone / fileSize) * 100) : 100,
          speedBps,
          phase,
        });
      }
    };

    emitStage('Lendo cabeçalho e assinatura mágica', 0, 0);

    // 1. Read header sample (up to 256 KB) for Magic Bytes + Script/LNK heuristics
    const headerLen = Math.min(fileSize, HEADER_SAMPLE_SIZE);
    const headerSample = Buffer.allocUnsafe(headerLen);
    if (headerLen > 0) {
      await fh.read(headerSample, 0, headerLen, 0);
    }

    const magic = detectMagicType(headerSample);
    const findings = [];

    // 2. Structural, Format-Specific & Deep Evasion Analyzers
    let peInfo = null;
    let elfInfo = null;
    let machoInfo = null;
    let pdfInfo = null;
    let rtfInfo = null;
    let lnkInfo = null;
    let swfInfo = null;
    let oleInfo = null;
    let isoInfo = null;
    let pycInfo = null;
    let emlInfo = null;
    let compInfo = null;
    const extraCracked = [];

    // 2a-0. Check ISO9660 Primary Volume Descriptor at Sector 16 (offset 0x8000: 01 CD001 01)
    if (fileSize >= 0x8000 + 2048) {
      try {
        const iRes = analyzeISO9660(fd, fileSize, sigDb.patternEngine);
        if (iRes.isoInfo) {
          isoInfo = iRes.isoInfo;
          for (const f of iRes.findings) findings.push(f);
        }
      } catch {}
    }

    // 2a. Check Compressed Blob Magic FIRST (zlib 78 9c/da, gzip 1f 8b, bzip2 42 5a 68, xz fd 37 7a 58 5a)
    if (detectCompressedBlobMagic(headerSample)) {
      emitStage('Descomprimindo blob compactado (zlib/gzip/bz2/xz)', 0, 0);
      try {
        const cRes = analyzeCompressedBlob(fd, fileSize, headerSample, sigDb.patternEngine);
        compInfo = cRes.compInfo;
        for (const f of cRes.findings) findings.push(f);
      } catch {
        // Malformed compressed stream — continue scanning raw bytes
      }
    }

    if (magic.type === 'pe') {
      emitStage('Analisando estrutura PE, opcodes e pré-pass XOR 0x01..0xFF', 0, 0);
      try {
        peInfo = analyzePE(fd, fileSize, sigDb.patternEngine);
        if (peInfo && peInfo.findings.length > 0) {
          for (const f of peInfo.findings) {
            findings.push({ source: 'pe-analyzer', ...f });
          }
        }
      } catch {
        // Malformed PE — continue scanning bytes safely
      }
      // Also run 255-key XOR pre-pass on entire compact PE (<= 64KB) in case XOR payload sits outside standard sections/headers!
      if (fileSize <= 65536 && (!peInfo || !peInfo.hasAuthenticode)) {
        try {
          const bfWhole = runBruteForceXorPass(headerSample, sigDb.patternEngine, 0, { isScriptOrText: false, isBinary: true });
          for (const f of bfWhole.findings) findings.push(f);
          for (const a of bfWhole.crackedArtifacts) {
            if (peInfo) peInfo.crackedArtifacts.push(a);
            else extraCracked.push(a);
          }
        } catch {
          // Ignore gracefully
        }
      }
    } else if (magic.type === 'pdf') {
      emitStage('Analisando objetos e streams PDF (/FlateDecode /ASCII85)', 0, 0);
      try {
        const pdfBuf = fileSize <= 4 * 1024 * 1024 && fileSize > headerSample.length
          ? await fsp.readFile(filePath)
          : headerSample;
        const pRes = analyzePDFStreams(pdfBuf, sigDb.patternEngine);
        pdfInfo = pRes.pdfInfo;
        for (const f of pRes.findings) findings.push(f);
      } catch {
        // Malformed PDF — continue raw scan
      }
    } else if (magic.type === 'rtf') {
      emitStage('Analisando documento RTF (\\objdata / \\bin)', 0, 0);
      try {
        const rtfBuf = fileSize <= 4 * 1024 * 1024 && fileSize > headerSample.length
          ? await fsp.readFile(filePath)
          : headerSample;
        const rRes = analyzeRTF(rtfBuf, sigDb.patternEngine);
        rtfInfo = rRes.rtfInfo;
        for (const f of rRes.findings) findings.push(f);
        for (const a of rRes.crackedArtifacts) extraCracked.push(a);
      } catch {}
    } else if (magic.type === 'lnk' || ext === '.lnk') {
      emitStage('Analisando atalho LNK (LinkFlags / argumentos UTF-16LE)', 0, 0);
      try {
        const lRes = analyzeLNK(headerSample, sigDb.patternEngine);
        lnkInfo = lRes.lnkInfo;
        for (const f of lRes.findings) findings.push(f);
        for (const a of lRes.crackedArtifacts) extraCracked.push(a);
      } catch {}
    } else if (magic.type === 'swf') {
      emitStage('Analisando Flash SWF (FWS/CWS / Tag 12)', 0, 0);
      try {
        const sRes = analyzeSWF(fd, fileSize, headerSample, sigDb.patternEngine);
        swfInfo = sRes.swfInfo;
        for (const f of sRes.findings) findings.push(f);
      } catch {}
    } else if (magic.type === 'ole') {
      emitStage('Analisando contêiner OLE2/CFB (FAT + streams de diretório)', 0, 0);
      try {
        const oRes = analyzeOLE2Streams(fd, fileSize, headerSample, sigDb.patternEngine);
        oleInfo = oRes.oleInfo;
        for (const f of oRes.findings) findings.push(f);
      } catch {}
    } else if (!magic.isCompressed && !compInfo && !isoInfo && fileSize >= 16 && fileSize <= 512 * 1024) {
      // Gate script heuristics by file type: .txt/.md prose files only get exact signature + clean Base64/Hex/ROT13 checks!
      const isProseFile = PROSE_EXTENSIONS.has(ext) && magic.type !== 'shebang';
      emitStage(isProseFile ? 'Verificando assinaturas e decodificação em texto' : 'Executando análise de script, EML, PYC, REG/URL/MSC e XOR', 0, 0);
      try {
        // Check Python .pyc bytecode constant table
        const pycRes = analyzePYC(fileName, headerSample, sigDb.patternEngine);
        if (pycRes.pycInfo) {
          pycInfo = pycRes.pycInfo;
          for (const f of pycRes.findings) findings.push(f);
          for (const a of pycRes.crackedArtifacts) extraCracked.push(a);
        }

        // Check .reg / .url / .msc (supports both UTF-8 and UTF-16LE BOM Windows Registry files!)
        if (!isProseFile && fileSize <= 262144) {
          const cfgRes = analyzeConfigShortcutFormat(fileName, headerSample, sigDb.patternEngine);
          for (const f of cfgRes.findings) findings.push(f);
          for (const a of cfgRes.crackedArtifacts) extraCracked.push(a);
        }

        if (!magic.isBinary && fileSize <= 262144) {
          if (!isProseFile) {
            const msbRes = analyzeMSBuildXML(fileName, headerSample, sigDb.patternEngine);
            if (msbRes.msbuildInfo) {
              for (const f of msbRes.findings) findings.push(f);
              for (const a of msbRes.crackedArtifacts) extraCracked.push(a);
            }

            const scrRes = analyzeScriptFormat(fileName, headerSample, sigDb.patternEngine);
            for (const f of scrRes.findings) findings.push(f);
            for (const a of scrRes.crackedArtifacts) extraCracked.push(a);

            const emlRes = analyzeEML(fileName, headerSample, sigDb.patternEngine);
            if (emlRes.emlInfo) {
              emlInfo = emlRes.emlInfo;
              for (const f of emlRes.findings) findings.push(f);
              for (const a of emlRes.crackedArtifacts) extraCracked.push(a);
            }

            const jsonRes = analyzeJSONValues(fileName, headerSample, sigDb.patternEngine);
            for (const f of jsonRes.findings) findings.push(f);
            for (const a of jsonRes.crackedArtifacts) extraCracked.push(a);
          }

          const decRes = runTextEncodingDecoders(headerSample, sigDb.patternEngine, 0);
          for (const f of decRes.findings) findings.push(f);
          for (const a of decRes.crackedArtifacts) extraCracked.push(a);
        }
        if (fileSize <= 65536 && magic.type !== 'elf' && magic.type !== 'macho' && !pycInfo && !isProseFile) {
          const bfRes = runBruteForceXorPass(headerSample, sigDb.patternEngine, 0, { isScriptOrText: SCRIPT_EXTENSIONS.has(ext) || magic.type === 'shebang', isBinary: Boolean(magic.isBinary) });
          for (const f of bfRes.findings) findings.push(f);
          for (const a of bfRes.crackedArtifacts) extraCracked.push(a);
        }
        if (magic.type !== 'elf' && magic.type !== 'macho' && !pycInfo && !isProseFile) {
          const cryptoRes = runDifferentialCryptoScan(headerSample, 0);
          for (const f of cryptoRes.findings) findings.push(f);
          for (const a of cryptoRes.crackedArtifacts) extraCracked.push(a);
          if (magic.isBinary) {
            const opRes = analyzeOpcodes(headerSample, 0, { hasAuthenticode: false, importedApiCount: 0 });
            for (const f of opRes.findings) findings.push(f);
            const scRes = detectAntiAnalysisAndShellcode(headerSample, 0, true, { hasSuspiciousBehavior: opRes.findings.length > 0 });
            for (const f of scRes.findings) findings.push(f);

            // Emulate raw binary shellcode blobs (<= 64KB) when decoder/shellcode hints appear
            if (fileSize <= 65536 && (opRes.findings.length > 0 || scRes.findings.length > 0 || scRes.encoderSignals.length > 0)) {
              const emuSc = emulateBuffer(headerSample, { maxInstructions: 120000, timeoutMs: 300 });
              for (const reg of emuSc.unpackedRegions) {
                const sEmu = sigDb.patternEngine.createSession();
                sigDb.patternEngine.scanChunk(sEmu, reg.buffer, reg.buffer.length, reg.va, (meta, mOff) => {
                  if (meta.score < 50) return;
                  findings.push({
                    id: `${meta.id}-SC-EMU`,
                    name: `${meta.name} (Shellcode Emulado)`,
                    category: meta.category,
                    severity: meta.severity,
                    score: meta.score,
                    offset: mOff,
                    source: 'x86-emulator',
                    description: `[Decodificado via emulação de shellcode (${emuSc.instructionsExecuted} instr.)] ${meta.description}`,
                  });
                }, { isScriptOrText: true, isBinary: true });
              }
            }
          }
        }
      } catch {
        // Ignore gracefully
      }
    }

    // 2b. Multi-Platform & Supply-Chain Analyzers (Linux ELF, macOS Mach-O, Legacy Office OLE2, npm/PyPI)
    if (magic.type === 'elf') {
      emitStage('Analisando binário Linux ELF (Cabeçalho, Program Headers, Rootkit/Botnet)', 0, 0);
      elfInfo = parseELFMetadata(headerSample);
      for (const f of analyzeELF(headerSample)) findings.push(f);
    } else if (magic.type === 'macho') {
      emitStage('Analisando binário macOS Mach-O (LC_SEGMENT_64 / LC_MAIN / Stealer)', 0, 0);
      machoInfo = parseMachOMetadata(headerSample);
      for (const f of analyzeMachO(headerSample)) findings.push(f);
    } else if (magic.type === 'ole') {
      emitStage('Analisando documento Office OLE2 (Macros VBA)', 0, 0);
      for (const f of analyzeOLE2Office(headerSample)) findings.push(f);
    }
    if (fileName.toLowerCase() === 'package.json' || fileName.toLowerCase() === 'setup.py') {
      for (const f of analyzeSupplyChain(fileName, headerSample)) findings.push(f);
    }

    // Read small 64KB tail sample for image polyglot / steganography EOF carving (PNG IEND / JPEG FF D9)
    let tailSample = null;
    if ((magic.type === 'png' || magic.type === 'jpeg') && fileSize > 64) {
      const tLen = Math.min(fileSize, 65536);
      tailSample = Buffer.allocUnsafe(tLen);
      await fh.read(tailSample, 0, tLen, fileSize - tLen);
      const imgCarve = analyzeImageTailCarve(fd, fileSize, magic.type, headerSample, tailSample, sigDb.patternEngine);
      for (const f of imgCarve.findings) findings.push(f);
      for (const a of imgCarve.crackedArtifacts) extraCracked.push(a);
    }

    let archiveInfo = null;
    if (magic.type === 'zip') {
      emitStage('Inspecionando contêiner ZIP / Macros', 0, 0);
      try {
        archiveInfo = analyzeZipArchive(fd, fileSize, sigDb.patternEngine);
        if (archiveInfo && archiveInfo.findings.length > 0) {
          for (const f of archiveInfo.findings) {
            findings.push({ ...f, source: 'archive-analyzer' });
          }
        }
      } catch {
        // Malformed archive — continue scanning bytes safely
      }
    }

    // 3. Determine Streaming Plan (Full 100% vs Turbo Stratified for >128MB)
    const useTurbo = mode === 'turbo' && fileSize > TURBO_THRESHOLD;
    const ranges = [];
    let plannedBytes = fileSize;

    if (useTurbo) {
      // Head 32MB + 16 stratified 2MB windows + Tail 16MB
      const headEnd = Math.min(fileSize, 32 * 1024 * 1024);
      ranges.push({ start: 0, end: headEnd });
      const tailStart = Math.max(headEnd, fileSize - 16 * 1024 * 1024);
      const midSpan = tailStart - headEnd;
      if (midSpan > 0) {
        const slices = 16;
        const sliceSize = 2 * 1024 * 1024;
        const step = Math.floor(midSpan / slices);
        for (let i = 0; i < slices; i++) {
          const s = headEnd + i * step;
          const e = Math.min(tailStart, s + sliceSize);
          if (e > s) ranges.push({ start: s, end: e });
        }
      }
      if (tailStart < fileSize) {
        ranges.push({ start: tailStart, end: fileSize });
      }
      plannedBytes = ranges.reduce((acc, r) => acc + (r.end - r.start), 0);
    } else if (fileSize > 0) {
      ranges.push({ start: 0, end: fileSize });
    }

    // 4. Single-Pass High-Speed Double-Buffered Streaming Loop (SHA-256 + SIMD/DFA + Entropy)
    const sha256 = useTurbo ? null : crypto.createHash('sha256');
    const md5 = (useTurbo || fileSize > 64 * 1024 * 1024) ? null : crypto.createHash('md5');
    const dfaSession = sigDb.patternEngine.createSession();

    const globalHist = new Float64Array(256);
    const windowHist = new Uint32Array(256);
    const entropyProfile = []; // Up to 32 points for visual entropy chart in UI
    const profileStep = Math.max(CHUNK_SIZE, Math.ceil(plannedBytes / 32));
    let nextProfileMark = profileStep;

    const bufSize = Math.min(CHUNK_SIZE, Math.max(65536, fileSize));
    let curBuf = Buffer.allocUnsafe(bufSize);
    let nextBuf = Buffer.allocUnsafe(bufSize);
    let totalRead = 0;
    let peakEntropy = 0;
    let lastEmitTime = Date.now();
    let lastEmitBytes = 0;
    let currentSpeedBps = 0;

    // Gate `scope: 'script'` strictly to real executable script extensions or #! shebang (NEVER .txt/.md prose!)
    const isScriptOrText = SCRIPT_EXTENSIONS.has(ext) || magic.type === 'shebang';
    const scopeFilter = { isScriptOrText, isBinary: Boolean(magic.isBinary) };

    for (const range of ranges) {
      let pos = range.start;
      // Reset DFA & carry state at discontinuities in turbo mode
      if (useTurbo) {
        dfaSession.exactState = 0;
        dfaSession.ciState = 0;
        dfaSession.tailCarry = Buffer.alloc(0);
      }

      // Prime double-buffered async prefetch
      let nextReadPos = pos;
      let pendingRead = nextReadPos < range.end
        ? fh.read(curBuf, 0, Math.min(bufSize, range.end - nextReadPos), nextReadPos)
        : null;

      while (pendingRead) {
        if (control.cancelled) {
          await pendingRead.catch(() => {});
          return {
            filePath,
            fileName,
            size: fileSize,
            status: 'cancelled',
            score: 0,
            findings: [],
            durationMs: Date.now() - startedAt,
          };
        }

        while (control.paused && !control.cancelled) {
          await new Promise((r) => setTimeout(r, 120));
        }

        const { bytesRead } = await pendingRead;
        const activeBuf = curBuf;
        const chunkOffset = nextReadPos;
        if (bytesRead <= 0) break;

        nextReadPos += bytesRead;

        // Kick off async disk prefetch for the NEXT chunk immediately in parallel!
        if (nextReadPos < range.end && !control.cancelled) {
          const tmp = curBuf;
          curBuf = nextBuf;
          nextBuf = tmp;
          pendingRead = fh.read(curBuf, 0, Math.min(bufSize, range.end - nextReadPos), nextReadPos);
        } else {
          pendingRead = null;
        }

        const slice = bytesRead === activeBuf.length ? activeBuf : activeBuf.subarray(0, bytesRead);

        // Update cryptographic hashes (native OpenSSL C++ speed)
        if (sha256) sha256.update(slice);
        if (md5) md5.update(slice);

        // Run Hybrid C++ SIMD Anchor / Flat-DFA multi-pattern scan across chunk
        sigDb.patternEngine.scanChunk(dfaSession, slice, bytesRead, chunkOffset, (meta, matchOffset) => {
          // Scope filtering to eliminate false positives on unrelated file classes
          if (meta.scope === 'script' && !isScriptOrText) return;
          if (meta.scope === 'binary' && !magic.isBinary) return;

          findings.push({
            id: meta.id,
            name: meta.name,
            category: meta.category,
            severity: meta.severity,
            score: meta.score,
            offset: matchOffset,
            source: 'signature',
            description: meta.description,
          });
        }, scopeFilter);

        // Update global + per-window byte histogram for Shannon entropy
        windowHist.fill(0);
        // Adaptive stride for multi-MB files: 262k samples/chunk (exact to ~0.0005 bits/byte, >10x faster)
        const entStride = fileSize > 4 * 1024 * 1024 ? 16 : 1;
        let sampledInChunk = 0;
        for (let i = 0; i < bytesRead; i += entStride) {
          const b = slice[i];
          windowHist[b]++;
          globalHist[b]++;
          sampledInChunk++;
        }

        const chunkEntropy = computeEntropyFromHist(windowHist, sampledInChunk);
        if (chunkEntropy > peakEntropy) peakEntropy = chunkEntropy;

        pos = nextReadPos;
        totalRead += bytesRead;

        if (totalRead >= nextProfileMark || totalRead >= plannedBytes) {
          if (entropyProfile.length < 32) {
            entropyProfile.push(chunkEntropy);
          }
          nextProfileMark += profileStep;
        }

        // Emit live progress smoothly every ~60ms
        const now = Date.now();
        const elapsedDelta = now - lastEmitTime;
        if (elapsedDelta >= 60) {
          currentSpeedBps = Math.round(((totalRead - lastEmitBytes) / elapsedDelta) * 1000);
          lastEmitTime = now;
          lastEmitBytes = totalRead;
          emitStage(
            useTurbo ? 'Varredura Turbo (Assinaturas + Entropia)' : 'Varredura Aho-Corasick + SHA-256',
            useTurbo ? Math.round((totalRead / Math.max(1, plannedBytes)) * fileSize) : totalRead,
            currentSpeedBps
          );
          // Yield to event loop so SSE flushes immediately & Pause/Cancel remain instant
          await new Promise((r) => setImmediate(r));
        }
      }
    }

    // 5. Finalize Hashes & Hash DB Lookup
    const sha256Hex = sha256 ? sha256.digest('hex') : null;
    const md5Hex = md5 ? md5.digest('hex') : null;

    if (sha256Hex && whitelist && whitelist.isHashWhitelisted(sha256Hex)) {
      return {
        filePath,
        fileName,
        size: fileSize,
        sha256: sha256Hex,
        md5: md5Hex,
        status: 'whitelisted',
        score: 0,
        primaryThreat: null,
        findings: [],
        durationMs: Date.now() - startedAt,
        magic,
        scanCoverage: 'Whitelist (Hash)',
      };
    }

    const hashHit = sigDb.lookupHash(sha256Hex, md5Hex);
    if (hashHit) {
      findings.push({
        id: hashHit.id,
        name: hashHit.name,
        category: hashHit.category,
        severity: hashHit.severity,
        score: hashHit.score,
        offset: 0,
        source: 'hash',
        description: hashHit.description,
      });
    }

    // 6. Compute Final Entropy & Run Heuristic Engine
    let totalEntSamples = 0;
    for (let i = 0; i < 256; i++) totalEntSamples += globalHist[i];
    const globalEntropy = computeEntropyFromHist(globalHist, totalEntSamples);

    emitStage('Finalizando motor heurístico', fileSize, currentSpeedBps);

    const heur = runHeuristics({
      fileName,
      fileSize,
      magic,
      headerSample,
      tailSample,
      entropy: globalEntropy,
      peakEntropy,
    });

    for (const f of heur.findings) {
      findings.push({ ...f, source: 'heuristic' });
    }

    // Living-off-the-Land (LotL) download->exec chains & Windows Persistence Matrix
    // Runs on executable scripts AND MSBuild XML project files (.xml/.csproj/.vbproj/.targets) — NEVER .md/.txt prose!
    const isMsBuildXml = ext === '.xml' || ext === '.csproj' || ext === '.vbproj' || ext === '.targets';
    if ((isScriptOrText || isMsBuildXml) && headerSample && headerSample.length > 0) {
      const lotlFindings = detectLotlAndPersistence(headerSample.toString('utf8'), true);
      for (const f of lotlFindings) findings.push(f);
    }

    const verdict = deduplicateAndScore(findings);
    const durationMs = Math.max(1, Date.now() - startedAt);
    const avgSpeedBps = Math.round((totalRead / durationMs) * 1000);

    emitStage('Concluído', fileSize, avgSpeedBps);

    const finalResult = {
      filePath,
      fileName,
      extension: ext,
      size: fileSize,
      bytesAnalyzed: totalRead,
      sha256: sha256Hex,
      md5: md5Hex,
      magic,
      entropy: globalEntropy,
      peakEntropy,
      entropyProfile,
      peInfo,
      elfInfo,
      machoInfo,
      pdfInfo,
      rtfInfo,
      lnkInfo,
      swfInfo,
      oleInfo,
      isoInfo,
      pycInfo,
      emlInfo,
      compInfo,
      crackedArtifacts: (peInfo && peInfo.crackedArtifacts?.length) ? peInfo.crackedArtifacts : extraCracked,
      archiveInfo,
      status: verdict.status,
      score: verdict.score,
      primaryThreat: verdict.primaryThreat,
      findings: verdict.findings,
      durationMs,
      speedBps: avgSpeedBps,
      scanCoverage: useTurbo ? 'Turbo (Estrutural + Amostragem)' : '100% Completo',
      scannedAt: new Date().toISOString(),
    };

    if (!options.skipAuditLog) {
      appendAuditLog(finalResult);
    }
    return finalResult;
  } catch (err) {
    return {
      filePath,
      fileName,
      size: fileSize,
      status: 'error',
      error: err.message,
      score: 0,
      findings: [],
      durationMs: Date.now() - startedAt,
    };
  } finally {
    if (fh) {
      await fh.close().catch(() => {});
    }
  }
}

/**
 * Scan an incoming HTTP readable stream directly (for Drag & Drop of files of ANY size)
 * with zero full-file buffering in RAM and zero temporary disk copies.
 */
function scanReadableStream(readable, { fileName, declaredSize = 0 }, sigDb, onProgress) {
  return new Promise((resolve, reject) => {
    const startedAt = Date.now();
    const sha256 = crypto.createHash('sha256');
    const md5 = crypto.createHash('md5');
    const dfaSession = sigDb.patternEngine.createSession();

    const globalHist = new Float64Array(256);
    const windowHist = new Uint32Array(256);
    const entropyProfile = [];
    const headerChunks = [];
    let headerCaptured = 0;

    const findings = [];
    let totalBytes = 0;
    let peakEntropy = 0;
    let magic = null;
    let lastEmitTime = Date.now();
    let lastEmitBytes = 0;

    readable.on('data', (chunk) => {
      const len = chunk.length;
      if (len === 0) return;

      if (headerCaptured < HEADER_SAMPLE_SIZE) {
        const take = Math.min(len, HEADER_SAMPLE_SIZE - headerCaptured);
        headerChunks.push(Buffer.from(chunk.subarray(0, take)));
        headerCaptured += take;
      }

      if (!magic && headerCaptured >= Math.min(512, declaredSize || 512)) {
        magic = detectMagicType(Buffer.concat(headerChunks));
      }

      sha256.update(chunk);
      md5.update(chunk);

      const streamExt = path.extname(fileName).toLowerCase();
      const isScriptOrText = SCRIPT_EXTENSIONS.has(streamExt) || (magic && magic.type === 'shebang');
      const scopeFilter = { isScriptOrText, isBinary: Boolean(magic && magic.isBinary) };
      sigDb.patternEngine.scanChunk(dfaSession, chunk, len, totalBytes, (meta, matchOffset) => {
        if (meta.scope === 'script' && !isScriptOrText) return;
        if (meta.scope === 'binary' && magic && !magic.isBinary) return;
        findings.push({
          id: meta.id,
          name: meta.name,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: matchOffset,
          source: 'signature',
          description: meta.description,
        });
      }, scopeFilter);

      windowHist.fill(0);
      const stride = declaredSize > 4 * 1024 * 1024 ? 16 : 1;
      let sampled = 0;
      for (let i = 0; i < len; i += stride) {
        const b = chunk[i];
        windowHist[b]++;
        globalHist[b]++;
        sampled++;
      }
      const chunkEnt = computeEntropyFromHist(windowHist, sampled);
      if (chunkEnt > peakEntropy) peakEntropy = chunkEnt;
      if (entropyProfile.length < 32 && (totalBytes === 0 || (totalBytes % Math.max(65536, Math.floor((declaredSize || 1048576) / 32))) < len)) {
        entropyProfile.push(chunkEnt);
      }

      totalBytes += len;

      const now = Date.now();
      const dt = now - lastEmitTime;
      if (onProgress && dt >= 60) {
        const speedBps = Math.round(((totalBytes - lastEmitBytes) / dt) * 1000);
        lastEmitTime = now;
        lastEmitBytes = totalBytes;
        onProgress({
          fileName,
          fileSize: declaredSize || totalBytes,
          bytesDone: totalBytes,
          percent: declaredSize > 0 ? Math.min(99, (totalBytes / declaredSize) * 100) : 50,
          speedBps,
          phase: 'Streaming em Tempo Real (Aho-Corasick + SHA-256)',
        });
      }
    });

    readable.on('end', () => {
      const headerSample = headerChunks.length > 0 ? Buffer.concat(headerChunks) : Buffer.alloc(0);
      if (!magic) magic = detectMagicType(headerSample);

      const sha256Hex = sha256.digest('hex');
      const md5Hex = md5.digest('hex');

      const hashHit = sigDb.lookupHash(sha256Hex, md5Hex);
      if (hashHit) {
        findings.push({
          id: hashHit.id,
          name: hashHit.name,
          category: hashHit.category,
          severity: hashHit.severity,
          score: hashHit.score,
          offset: 0,
          source: 'hash',
          description: hashHit.description,
        });
      }

      let totalEntSamples = 0;
      for (let i = 0; i < 256; i++) totalEntSamples += globalHist[i];
      const globalEntropy = computeEntropyFromHist(globalHist, totalEntSamples);

      const heur = runHeuristics({
        fileName,
        fileSize: totalBytes,
        magic,
        headerSample,
        entropy: globalEntropy,
        peakEntropy,
      });
      for (const f of heur.findings) {
        findings.push({ ...f, source: 'heuristic' });
      }

      const verdict = deduplicateAndScore(findings);
      const durationMs = Math.max(1, Date.now() - startedAt);
      const avgSpeedBps = Math.round((totalBytes / durationMs) * 1000);

      resolve({
        filePath: `[Drag&Drop] ${fileName}`,
        fileName,
        extension: path.extname(fileName).toLowerCase(),
        size: totalBytes,
        bytesAnalyzed: totalBytes,
        sha256: sha256Hex,
        md5: md5Hex,
        magic,
        entropy: globalEntropy,
        peakEntropy,
        entropyProfile,
        peInfo: null,
        archiveInfo: null,
        status: verdict.status,
        score: verdict.score,
        primaryThreat: verdict.primaryThreat,
        findings: verdict.findings,
        durationMs,
        speedBps: avgSpeedBps,
        scanCoverage: '100% Streaming Direto',
        scannedAt: new Date().toISOString(),
        isStreamUpload: true,
      });
    });

    readable.on('error', reject);
  });
}

/**
 * Recursive directory enumerator that skips excluded paths (e.g. quarantine vault)
 * and gracefully ignores locked/permission-denied folders.
 */
async function collectFiles(targetPaths, excludedDirs = [], control = { cancelled: false }, onDiscovery = null) {
  const files = [];
  let totalBytes = 0;
  const normalizedExcludes = excludedDirs.map((d) => path.resolve(d).toLowerCase());

  async function walk(currentPath) {
    if (control.cancelled) return;
    const resolved = path.resolve(currentPath);
    const lower = resolved.toLowerCase();
    for (const ex of normalizedExcludes) {
      if (lower === ex || lower.startsWith(ex + path.sep)) return;
    }

    let st;
    try {
      st = await fsp.lstat(resolved);
    } catch {
      return;
    }

    if (st.isSymbolicLink()) return;

    if (st.isFile()) {
      files.push({ path: resolved, size: st.size });
      totalBytes += st.size;
      if (onDiscovery && files.length % 50 === 0) {
        onDiscovery(files.length, totalBytes, resolved);
      }
      return;
    }

    if (st.isDirectory()) {
      let entries;
      try {
        entries = await fsp.readdir(resolved, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        if (control.cancelled) return;
        const full = path.join(resolved, entry.name);
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          await walk(full);
        } else if (entry.isFile()) {
          try {
            const fst = await fsp.stat(full);
            files.push({ path: full, size: fst.size });
            totalBytes += fst.size;
            if (onDiscovery && files.length % 50 === 0) {
              onDiscovery(files.length, totalBytes, full);
            }
          } catch {
            // Skip inaccessible file
          }
        }
      }
    }
  }

  for (const tp of targetPaths) {
    if (control.cancelled) break;
    await walk(tp);
  }

  return { files, totalBytes };
}

/**
 * Full stateful ScanJob orchestrator with real-time EventEmitter telemetry,
 * Pause/Resume/Cancel, and clean summary reporting.
 */
class ScanJob extends EventEmitter {
  constructor({ id, label, targets, mode = 'full', sigDb, whitelist, excludedDirs = [] }) {
    super();
    this.id = id;
    this.label = label || 'Verificação Personalizada';
    this.targets = targets;
    this.mode = mode;
    this.sigDb = sigDb;
    this.whitelist = whitelist;
    this.excludedDirs = excludedDirs;

    this.control = { cancelled: false, paused: false };
    this.state = 'preparing'; // preparing | scanning | paused | completed | cancelled | error
    this.startedAt = Date.now();
    this.finishedAt = null;

    this.totalFiles = 0;
    this.totalBytes = 0;
    this.scannedFiles = 0;
    this.scannedBytes = 0;
    this.cleanCount = 0;
    this.suspiciousCount = 0;
    this.infectedCount = 0;
    this.errorCount = 0;
    this.whitelistedCount = 0;

    this.currentFile = null;
    this.currentSpeedBps = 0;
    this.peakSpeedBps = 0;
    this.results = [];
    this.threats = [];
  }

  pause() {
    if (this.state === 'scanning') {
      this.control.paused = true;
      this.state = 'paused';
      this.emit('state', this.getSnapshot());
    }
  }

  resume() {
    if (this.state === 'paused') {
      this.control.paused = false;
      this.state = 'scanning';
      this.emit('state', this.getSnapshot());
    }
  }

  cancel() {
    this.control.cancelled = true;
    this.control.paused = false;
    this.state = 'cancelled';
    this.emit('state', this.getSnapshot());
  }

  getSnapshot() {
    const elapsedMs = Math.max(1, (this.finishedAt || Date.now()) - this.startedAt);
    const overallBytesDone = this.scannedBytes + (this.currentFile ? this.currentFile.bytesDone : 0);
    const bytePercent = this.totalBytes > 0 ? Math.min(100, (overallBytesDone / this.totalBytes) * 100) : (this.totalFiles > 0 ? (this.scannedFiles / this.totalFiles) * 100 : 0);
    const avgSpeedBps = Math.round((overallBytesDone / elapsedMs) * 1000);
    const activeSpeed = this.currentSpeedBps || avgSpeedBps;
    const remainingBytes = Math.max(0, this.totalBytes - overallBytesDone);
    const etaSeconds = activeSpeed > 0 ? Math.ceil(remainingBytes / activeSpeed) : 0;

    return {
      id: this.id,
      label: this.label,
      mode: this.mode,
      state: this.state,
      targets: this.targets,
      startedAt: this.startedAt,
      finishedAt: this.finishedAt,
      elapsedMs,
      totalFiles: this.totalFiles,
      totalBytes: this.totalBytes,
      scannedFiles: this.scannedFiles,
      scannedBytes: overallBytesDone,
      percent: this.state === 'completed' ? 100 : Number(bytePercent.toFixed(1)),
      cleanCount: this.cleanCount,
      suspiciousCount: this.suspiciousCount,
      infectedCount: this.infectedCount,
      errorCount: this.errorCount,
      whitelistedCount: this.whitelistedCount,
      speedBps: activeSpeed,
      avgSpeedBps,
      peakSpeedBps: this.peakSpeedBps,
      etaSeconds,
      currentFile: this.currentFile,
    };
  }

  async run() {
    this.state = 'preparing';
    this.emit('progress', this.getSnapshot());

    const discovery = await collectFiles(
      this.targets,
      this.excludedDirs,
      this.control,
      (count, bytes, lastPath) => {
        this.totalFiles = count;
        this.totalBytes = bytes;
        this.currentFile = {
          filePath: lastPath,
          fileName: path.basename(lastPath),
          fileSize: 0,
          bytesDone: 0,
          percent: 0,
          phase: `Mapeando arquivos (${count} encontrados)...`,
        };
        this.emit('progress', this.getSnapshot());
      }
    );

    if (this.control.cancelled) {
      this.finishedAt = Date.now();
      this.state = 'cancelled';
      this.emit('complete', this.getFinalReport());
      return this.getFinalReport();
    }

    this.totalFiles = discovery.files.length;
    this.totalBytes = discovery.totalBytes;
    this.state = 'scanning';
    this.emit('progress', this.getSnapshot());

    for (const fileEntry of discovery.files) {
      if (this.control.cancelled) break;

      while (this.control.paused && !this.control.cancelled) {
        await new Promise((r) => setTimeout(r, 120));
      }
      if (this.control.cancelled) break;

      this.currentFile = {
        filePath: fileEntry.path,
        fileName: path.basename(fileEntry.path),
        fileSize: fileEntry.size,
        bytesDone: 0,
        percent: 0,
        phase: 'Iniciando análise...',
      };

      const result = await scanFileOnDisk(fileEntry.path, this.sigDb, {
        mode: this.mode,
        control: this.control,
        whitelist: this.whitelist,
        onProgress: (p) => {
          this.currentFile = p;
          if (p.speedBps > 0) {
            this.currentSpeedBps = p.speedBps;
            if (p.speedBps > this.peakSpeedBps) this.peakSpeedBps = p.speedBps;
          }
          this.emit('progress', this.getSnapshot());
        },
      });

      if (result.status === 'cancelled') break;

      this.scannedFiles++;
      this.scannedBytes += fileEntry.size;
      this.currentFile = null;

      if (result.speedBps > this.peakSpeedBps) this.peakSpeedBps = result.speedBps;
      if (result.speedBps > 0) this.currentSpeedBps = result.speedBps;

      if (result.status === 'infected') {
        this.infectedCount++;
        this.threats.push(result);
      } else if (result.status === 'suspicious') {
        this.suspiciousCount++;
        this.threats.push(result);
      } else if (result.status === 'whitelisted') {
        this.whitelistedCount++;
      } else if (result.status === 'error') {
        this.errorCount++;
      } else {
        this.cleanCount++;
      }

      // Cap retained clean results in memory for massive 100k+ file folder scans while keeping ALL threats
      if (result.status !== 'clean' || this.results.length < 500) {
        this.results.push(result);
      }

      this.emit('fileResult', {
        result,
        snapshot: this.getSnapshot(),
      });
    }

    this.finishedAt = Date.now();
    this.currentFile = null;
    this.state = this.control.cancelled ? 'cancelled' : 'completed';

    const report = this.getFinalReport();
    this.emit('complete', report);
    return report;
  }

  getFinalReport() {
    return {
      ...this.getSnapshot(),
      threats: this.threats,
      results: this.results,
    };
  }
}

module.exports = {
  scanFileOnDisk,
  scanReadableStream,
  collectFiles,
  ScanJob,
  CHUNK_SIZE,
};
