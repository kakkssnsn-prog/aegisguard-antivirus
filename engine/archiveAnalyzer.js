'use strict';

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { extractDexStringTable, analyzeJSONValues } = require('./formatAnalyzers');

const SELF_EXCLUDE_PATH = path.join(__dirname, '..', 'data', 'self_exclude.json');
let selfExcludeHashes = null;

/**
 * SHA-256 allowlist of AegisGuard's own distributed files (hash-pinned self-exclusion).
 * A ZIP entry is skipped for inner signature scanning only when its bytes match one of
 * these hashes exactly, so a package cannot hide malware under a project file name.
 */
function getSelfExcludeHashes() {
  if (selfExcludeHashes) return selfExcludeHashes;
  selfExcludeHashes = new Set();
  try {
    const raw = JSON.parse(fs.readFileSync(SELF_EXCLUDE_PATH, 'utf8'));
    if (raw && raw.files && typeof raw.files === 'object') {
      for (const hash of Object.keys(raw.files)) selfExcludeHashes.add(hash.toLowerCase());
    }
  } catch {
    // manifest absent or unreadable: no self-exclusion
  }
  return selfExcludeHashes;
}

const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

const DANGEROUS_INNER_EXTS = new Set([
  '.exe', '.scr', '.pif', '.com', '.bat', '.cmd', '.vbs', '.vbe',
  '.js', '.jse', '.hta', '.ps1', '.psm1', '.msi', '.dll', '.lnk', '.reg',
]);

const DOUBLE_EXT_REGEX = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp3|mp4)\.(exe|scr|bat|cmd|vbs|js|ps1|hta|com|pif|lnk)$/i;

function readAt(fd, offset, length) {
  if (offset < 0 || length <= 0) return Buffer.alloc(0);
  const buf = Buffer.allocUnsafe(length);
  const bytesRead = fs.readSync(fd, buf, 0, length, offset);
  return bytesRead === length ? buf : buf.subarray(0, bytesRead);
}

/**
 * Inspect ZIP / JAR / APK / DOCX / XLSX / XLSM containers via tail EOCD seek.
 * Works in milliseconds even on multi-GB archives, with strict zip-bomb safety limits.
 */
function analyzeZipArchive(fd, fileSize, patternEngine) {
  if (fileSize < 22) return null;

  // Check PK magic at start
  const head = readAt(fd, 0, 4);
  if (head.length < 4 || head[0] !== 0x50 || head[1] !== 0x4b) return null;

  // Search tail (up to 65KB + 22 bytes) for End of Central Directory signature
  const tailLen = Math.min(fileSize, 65557);
  const tailOffset = fileSize - tailLen;
  const tail = readAt(fd, tailOffset, tailLen);

  let eocdPos = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === EOCD_SIG) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos === -1) return null;

  const totalEntries = tail.readUInt16LE(eocdPos + 10);
  const cdSize = tail.readUInt32LE(eocdPos + 12);
  const cdOffset = tail.readUInt32LE(eocdPos + 16);

  // Guard against ZIP64 huge central directory reads
  const safeCdSize = Math.min(cdSize, 4 * 1024 * 1024);
  if (cdOffset >= fileSize || safeCdSize === 0) {
    return {
      isArchive: true,
      totalEntries,
      inspectedEntries: 0,
      hasMacros: false,
      suspiciousEntries: [],
      findings: [],
    };
  }

  const cdBuf = readAt(fd, cdOffset, Math.min(safeCdSize, fileSize - cdOffset));
  const entries = [];
  const findings = [];
  const suspiciousEntries = [];

  let pos = 0;
  let totalUncompressed = 0;
  let totalCompressed = 0;
  let hasMacros = false;
  let isAndroidApk = false;
  let hasJavaClass = false;
  let apkDangerousPerms = new Set();
  let zipBombDetected = false;
  let extractedBytesBudget = 12 * 1024 * 1024; // Max 12MB total inner scan budget
  const maxEntriesToParse = 1500;

  while (pos + 46 <= cdBuf.length && entries.length < maxEntriesToParse) {
    if (cdBuf.readUInt32LE(pos) !== CD_SIG) break;

    const method = cdBuf.readUInt16LE(pos + 10);
    const compSize = cdBuf.readUInt32LE(pos + 20);
    const uncompSize = cdBuf.readUInt32LE(pos + 24);
    const nameLen = cdBuf.readUInt16LE(pos + 28);
    const extraLen = cdBuf.readUInt16LE(pos + 30);
    const commentLen = cdBuf.readUInt16LE(pos + 32);
    const localHeaderOff = cdBuf.readUInt32LE(pos + 42);

    if (pos + 46 + nameLen > cdBuf.length) break;
    const name = cdBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;

    totalCompressed += compSize;
    totalUncompressed += uncompSize;

    const lowerName = name.toLowerCase();
    const extMatch = lowerName.match(/(\.[a-z0-9]+)$/);
    const ext = extMatch ? extMatch[1] : '';

    entries.push({ name, compSize, uncompSize, method, localHeaderOff });

    // 1. Zip Bomb Heuristic
    if (!zipBombDetected) {
      const ratio = compSize > 0 ? uncompSize / compSize : 0;
      if ((ratio > 120 && uncompSize > 10 * 1024 * 1024) || (uncompSize > 2 * 1024 * 1024 * 1024 && fileSize < 50 * 1024 * 1024)) {
        zipBombDetected = true;
        findings.push({
          id: 'HEUR-ZIP-BOMB',
          name: 'Exploit.Archive.ZipBomb',
          category: 'Archive-Exploit',
          severity: 'critical',
          score: 85,
          offset: localHeaderOff,
          description: `Razão de compressão anômala detectada em "${name}" (${ratio.toFixed(0)}:1), característica de Zip Bomb projetada para travar o sistema.`,
        });
      }
    }

    // 2. Office VBA Macro Detection
    if (!hasMacros && (lowerName.endsWith('vbaproject.bin') || lowerName.includes('/vba') || lowerName.endsWith('.vba'))) {
      hasMacros = true;
      findings.push({
        id: 'HEUR-OFFICE-MACRO',
        name: 'Heuristic.Office.EmbeddedMacro',
        category: 'Macro-Document',
        severity: 'medium',
        score: 35,
        offset: localHeaderOff,
        description: `Documento compactado contém binário de macros VBA embutido ("${name}"). Macros podem executar código malicioso ao abrir.`,
      });
    }

    // 3. Double Extension inside archive
    if (DOUBLE_EXT_REGEX.test(name)) {
      suspiciousEntries.push(name);
      findings.push({
        id: 'HEUR-ZIP-DOUBLEEXT',
        name: 'Heuristic.Archive.DoubleExtension',
        category: 'Masquerading',
        severity: 'high',
        score: 65,
        offset: localHeaderOff,
        description: `Arquivo disfarçado com extensão dupla dentro do pacote compactado: "${name}".`,
      });
    } else if (DANGEROUS_INNER_EXTS.has(ext) && !lowerName.endsWith('/')) {
      suspiciousEntries.push(name);
    }

    // 4. Inner Signature Scan (safe bounded inflate on entries <= 2MB)
    const canExtract =
      patternEngine &&
      !zipBombDetected &&
      (method === 0 || method === 8) &&
      uncompSize > 0 &&
      uncompSize <= 2 * 1024 * 1024 &&
      compSize <= 2 * 1024 * 1024 &&
      extractedBytesBudget >= uncompSize &&
      localHeaderOff + 30 < fileSize;

    if (canExtract) {
      try {
        const lfh = readAt(fd, localHeaderOff, 30);
        if (lfh.length === 30 && lfh.readUInt32LE(0) === LFH_SIG) {
          const lNameLen = lfh.readUInt16LE(26);
          const lExtraLen = lfh.readUInt16LE(28);
          const dataOff = localHeaderOff + 30 + lNameLen + lExtraLen;
          if (dataOff + compSize <= fileSize) {
            const rawData = readAt(fd, dataOff, compSize);
            let innerBuf = null;
            if (method === 0) {
              innerBuf = rawData;
            } else if (method === 8) {
              innerBuf = zlib.inflateRawSync(rawData, { maxOutputLength: 2 * 1024 * 1024 + 1024 });
            }

            if (innerBuf && innerBuf.length > 0) {
              extractedBytesBudget -= innerBuf.length;
              const entrySha256 = crypto.createHash('sha256').update(innerBuf).digest('hex');
              const isOwnDistributionFile = getSelfExcludeHashes().has(entrySha256);

              if (!isOwnDistributionFile) {
                // Java JAR .class bytecode magic (CA FE BA BE) recognition
                if (lowerName.endsWith('.class') && innerBuf.length >= 4 &&
                    innerBuf[0] === 0xca && innerBuf[1] === 0xfe && innerBuf[2] === 0xba && innerBuf[3] === 0xbe) {
                  hasJavaClass = true;
                }

                // XPI / Browser Extension manifest.json (scans plaintext + Base64/Hex inside JSON values!)
                if (lowerName.endsWith('.json') && innerBuf.length <= 262144) {
                  const jRes = analyzeJSONValues(name, innerBuf, patternEngine);
                  for (const jf of jRes.findings) findings.push(jf);
                }

                // Android APK Manifest & DEX String Table Inspection
                if (name === 'AndroidManifest.xml' || lowerName.endsWith('.dex')) {
                  isAndroidApk = true;
                  const innerStr = innerBuf.toString('latin1') + '\n' + innerBuf.toString('utf16le');
                  for (const perm of [
                    'BIND_ACCESSIBILITY_SERVICE', 'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS',
                    'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES', 'READ_CONTACTS',
                    'RECORD_AUDIO', 'DexClassLoader', 'getDeviceId',
                  ]) {
                    if (innerStr.includes(perm)) apkDangerousPerms.add(perm);
                  }

                  // Parse DEX string_ids table explicitly and scan every extracted DEX string
                  if (lowerName.endsWith('.dex')) {
                    const dexStrings = extractDexStringTable(innerBuf);
                    if (dexStrings.length > 0) {
                      const joined = Buffer.from(dexStrings.join('\n'), 'utf8');
                      const dSess = patternEngine.createSession();
                      patternEngine.scanChunk(
                        dSess,
                        joined,
                        joined.length,
                        dataOff,
                        (meta, matchOffset) => {
                          findings.push({
                            id: `${meta.id}-DEX-STR`,
                            name: `${meta.name} (DEX String Table em ${name})`,
                            category: meta.category,
                            severity: meta.severity,
                            score: meta.score,
                            offset: matchOffset,
                            description: `[String table do arquivo DEX "${name}"] ${meta.description}`,
                          });
                        },
                        { isScriptOrText: true, isBinary: true }
                      );
                    }
                  }
                }

                const sess = patternEngine.createSession();
                patternEngine.scanChunk(sess, innerBuf, innerBuf.length, 0, (meta, matchOffset) => {
                  findings.push({
                    id: `${meta.id}-INNER`,
                    name: `${meta.name} (em ${name})`,
                    category: meta.category,
                    severity: meta.severity,
                    score: meta.score,
                    offset: dataOff + matchOffset,
                    description: `[Dentro do arquivo "${name}"] ${meta.description}`,
                  });
                }, { isScriptOrText: true, isBinary: true });
              }
            }
          }
        }
      } catch {
        // Encrypted or corrupted inner entry — ignore extraction error safely
      }
    }
  }

  // Evaluate Android APK Banking Trojan / Spyware Permission Combinations
  if (isAndroidApk || entries.some((e) => e.name === 'AndroidManifest.xml' && entries.some((d) => d.name.endsWith('.dex')))) {
    const hasAcc = apkDangerousPerms.has('BIND_ACCESSIBILITY_SERVICE');
    const hasSms = apkDangerousPerms.has('READ_SMS') || apkDangerousPerms.has('SEND_SMS') || apkDangerousPerms.has('RECEIVE_SMS');
    const hasOverlay = apkDangerousPerms.has('SYSTEM_ALERT_WINDOW');
    const hasDynDex = apkDangerousPerms.has('DexClassLoader');
    if ((hasAcc && hasSms) || (hasAcc && hasOverlay && hasDynDex) || (hasSms && hasOverlay && hasDynDex)) {
      findings.push({
        id: 'APK-BANKING-TROJAN',
        name: 'Trojan.Android.APK-BankingSpyware',
        category: 'Mobile-Malware',
        severity: 'critical',
        score: 80,
        offset: 0,
        description: `APK Android combina permissões/APIs críticas de trojan bancário ou spyware: ${Array.from(apkDangerousPerms).join(', ')}.`,
      });
    }
  }

  // Flag archive containing unexpected executables (excluding APK/JAR normal structure)
  if (suspiciousEntries.length > 0 && !entries.some((e) => e.name === 'AndroidManifest.xml' || e.name.startsWith('META-INF/'))) {
    const hasDoubleAlready = findings.some((f) => f.id === 'HEUR-ZIP-DOUBLEEXT');
    if (!hasDoubleAlready) {
      findings.push({
        id: 'HEUR-ZIP-EXEC',
        name: 'Heuristic.Archive.ContainsExecutable',
        category: 'Suspicious-Archive',
        severity: 'low',
        score: 20,
        offset: cdOffset,
        description: `Arquivo compactado contém executáveis/scripts internos: ${suspiciousEntries.slice(0, 5).join(', ')}.`,
      });
    }
  }

  return {
    isArchive: true,
    totalEntries,
    inspectedEntries: entries.length,
    totalCompressed,
    totalUncompressed,
    compressionRatio: totalCompressed > 0 ? Number((totalUncompressed / totalCompressed).toFixed(2)) : 1,
    hasMacros,
    hasJavaClass,
    suspiciousEntries: suspiciousEntries.slice(0, 20),
    sampleEntries: entries.slice(0, 25).map((e) => ({
      name: e.name,
      size: e.uncompSize,
      compressed: e.compSize,
    })),
    findings,
  };
}

module.exports = {
  analyzeZipArchive,
};
