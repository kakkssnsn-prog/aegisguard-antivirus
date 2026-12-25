'use strict';

const fs = require('fs');
const path = require('path');
const { runTextEncodingDecoders } = require('./opcodeAnalyzer');
const { isSuspiciousPersistenceTarget } = require('./behaviorEngine');

const MAX_STREAM_READ = 2 * 1024 * 1024;
const MAX_TOTAL_BUDGET = 8 * 1024 * 1024;

function readAt(fd, offset, length) {
  if (offset < 0 || length <= 0) return Buffer.alloc(0);
  const buf = Buffer.allocUnsafe(length);
  const n = fs.readSync(fd, buf, 0, length, offset);
  return n === length ? buf : buf.subarray(0, n);
}

// ============================================================================
// 1. OLE2 / CFB (Compound File Binary: .docm, .msi, .doc, .xls, .ppt)
//    Magic: D0 CF 11 E0 A1 B1 1A E1
//    FAT @ 0x4C, FAT count @ 0x2C, first Dir sector @ 0x30, 128-byte dir entries
// ============================================================================
function analyzeOLE2Streams(fd, fileSize, headerSample, patternEngine) {
  const findings = [];
  if (!headerSample || headerSample.length < 512) return { oleInfo: null, findings };
  if (headerSample[0] !== 0xd0 || headerSample[1] !== 0xcf || headerSample[2] !== 0x11 || headerSample[3] !== 0xe0 ||
      headerSample[4] !== 0xa1 || headerSample[5] !== 0xb1 || headerSample[6] !== 0x1a || headerSample[7] !== 0xe1) {
    return { oleInfo: null, findings };
  }

  const sectorShift = headerSample.readUInt16LE(0x1e);
  const sectorSize = sectorShift === 12 ? 4096 : 512;
  const numFatSectors = Math.min(headerSample.readUInt32LE(0x2c), 109);
  const firstDirSector = headerSample.readUInt32LE(0x30);
  const miniCutoff = headerSample.readUInt32LE(0x38) || 4096;
  const firstMiniFatSector = headerSample.readUInt32LE(0x3c);

  const sectorOffset = (secId) => (secId + 1) * sectorSize;
  const END_OF_CHAIN = 0xfffffffe;
  const FREE_SECT = 0xffffffff;

  // 1. Build FAT from DIFAT entries at 0x4C
  const fat = [];
  for (let i = 0; i < numFatSectors && 0x4c + i * 4 + 4 <= headerSample.length; i++) {
    const fatSecId = headerSample.readUInt32LE(0x4c + i * 4);
    if (fatSecId >= 0xfffffffc) break;
    const off = sectorOffset(fatSecId);
    if (off >= fileSize) break;
    const secBuf = readAt(fd, off, Math.min(sectorSize, fileSize - off));
    for (let k = 0; k + 4 <= secBuf.length; k += 4) {
      fat.push(secBuf.readUInt32LE(k));
    }
  }

  const readChain = (startSec, maxBytes) => {
    const parts = [];
    let total = 0;
    let cur = startSec;
    const visited = new Set();
    while (cur < 0xfffffffc && total < maxBytes && !visited.has(cur) && visited.size < 4096) {
      visited.add(cur);
      const off = sectorOffset(cur);
      if (off >= fileSize) break;
      const take = Math.min(sectorSize, fileSize - off, maxBytes - total);
      parts.push(readAt(fd, off, take));
      total += take;
      if (cur >= fat.length) break;
      cur = fat[cur];
    }
    return Buffer.concat(parts);
  };

  // 2. Read Directory Stream (128-byte entries)
  const dirBuf = readChain(firstDirSector, 512 * 1024);
  const entries = [];
  let rootEntry = null;

  for (let off = 0; off + 128 <= dirBuf.length && entries.length < 512; off += 128) {
    const objType = dirBuf[off + 66]; // 0=Empty, 1=Storage, 2=Stream, 5=Root
    if (objType === 0) continue;
    const nameLen = Math.min(dirBuf.readUInt16LE(off + 64), 64);
    const name = nameLen >= 2
      ? dirBuf.subarray(off, off + nameLen - 2).toString('utf16le').replace(/\0/g, '')
      : '';
    const startSec = dirBuf.readUInt32LE(off + 116);
    const size = dirBuf.readUInt32LE(off + 120);
    const entry = { name, objType, startSec, size };
    if (objType === 5) rootEntry = entry;
    entries.push(entry);
  }

  // Optional Mini-FAT + Mini-Stream (for small streams < miniCutoff)
  let miniFat = [];
  let miniStream = Buffer.alloc(0);
  if (rootEntry && rootEntry.startSec < 0xfffffffc && rootEntry.size > 0 && firstMiniFatSector < 0xfffffffc) {
    const mfBuf = readChain(firstMiniFatSector, 256 * 1024);
    for (let k = 0; k + 4 <= mfBuf.length; k += 4) miniFat.push(mfBuf.readUInt32LE(k));
    miniStream = readChain(rootEntry.startSec, Math.min(rootEntry.size, 4 * 1024 * 1024));
  }

  const readMiniChain = (startSec, targetSize) => {
    const parts = [];
    let total = 0;
    let cur = startSec;
    const visited = new Set();
    while (cur < 0xfffffffc && total < targetSize && !visited.has(cur) && visited.size < 4096) {
      visited.add(cur);
      const off = cur * 64;
      if (off >= miniStream.length) break;
      const take = Math.min(64, miniStream.length - off, targetSize - total);
      parts.push(miniStream.subarray(off, off + take));
      total += take;
      if (cur >= miniFat.length) break;
      cur = miniFat[cur];
    }
    return Buffer.concat(parts);
  };

  // 3. Scan every OLE2 Stream (VBAProject, Property, _VBA_PROJECT, VBA/dir, etc.)
  const seen = new Set();
  const streamNames = [];
  let budget = MAX_TOTAL_BUDGET;
  let hasVba = false;

  for (const e of entries) {
    if (e.objType !== 2 || e.size === 0 || budget <= 0) continue;
    streamNames.push(e.name);
    const lower = e.name.toLowerCase();
    if (lower.includes('vba') || lower === 'dir' || lower === '_vba_project') hasVba = true;

    const readLen = Math.min(e.size, MAX_STREAM_READ, budget);
    let streamData = Buffer.alloc(0);
    if (e.size < miniCutoff && miniStream.length > 0 && miniFat.length > 0) {
      streamData = readMiniChain(e.startSec, readLen);
    } else if (e.startSec < 0xfffffffc && e.startSec !== END_OF_CHAIN && e.startSec !== FREE_SECT) {
      streamData = readChain(e.startSec, readLen);
    }

    if (streamData.length > 0 && patternEngine) {
      budget -= streamData.length;
      const sess = patternEngine.createSession();
      patternEngine.scanChunk(
        sess,
        streamData,
        streamData.length,
        0,
        (meta, mOff) => {
          if (meta.score < 50) return;
          const key = `${meta.id}:${e.name}`;
          if (seen.has(key)) return;
          seen.add(key);
          findings.push({
            id: `${meta.id}-OLE2-STREAM`,
            name: `${meta.name} (OLE2 Stream "${e.name}")`,
            category: meta.category,
            severity: meta.severity,
            score: meta.score,
            offset: mOff,
            source: 'ole2-parser',
            description: `[Stream OLE2/CFB "${e.name}" (${e.size} B)] ${meta.description}`,
          });
        },
        { isScriptOrText: true, isBinary: true }
      );
    }
  }

  return {
    oleInfo: {
      isOLE2: true,
      sectorSize,
      streamCount: streamNames.length,
      hasVba,
      streams: streamNames.slice(0, 20),
    },
    findings,
  };
}

// ============================================================================
// 2. ISO9660 Disk Image Parser (Sector 16: 01 CD001 01, LBA directory walk)
// ============================================================================
function analyzeISO9660(fd, fileSize, patternEngine) {
  const findings = [];
  if (fileSize < 0x8000 + 2048 || fd == null) return { isoInfo: null, findings };

  const pvd = readAt(fd, 0x8000, 2048);
  if (pvd.length < 0xc0) return { isoInfo: null, findings };
  if (pvd[0] !== 0x01 || pvd.subarray(1, 6).toString('ascii') !== 'CD001' || pvd[6] !== 0x01) {
    return { isoInfo: null, findings };
  }

  const blockSize = pvd.readUInt16LE(0x80) || 2048;
  const rootLba = pvd.readUInt32LE(0x9c + 2);
  const rootLen = pvd.readUInt32LE(0x9c + 10);

  const visitedDirs = new Set();
  const filesFound = [];
  const seen = new Set();
  let budget = MAX_TOTAL_BUDGET;

  const walkDir = (lba, dirLen, prefix, depth) => {
    if (depth > 4 || visitedDirs.has(lba) || filesFound.length >= 256 || budget <= 0) return;
    visitedDirs.add(lba);

    const dirOff = lba * blockSize;
    if (dirOff >= fileSize) return;
    const dirBuf = readAt(fd, dirOff, Math.min(dirLen, 256 * 1024, fileSize - dirOff));

    let pos = 0;
    while (pos < dirBuf.length) {
      const recLen = dirBuf[pos];
      if (recLen === 0) {
        // Advance to next logical sector boundary
        const nextSector = (Math.floor(pos / blockSize) + 1) * blockSize;
        if (nextSector <= pos || nextSector >= dirBuf.length) break;
        pos = nextSector;
        continue;
      }
      if (pos + recLen > dirBuf.length || recLen < 34) break;

      const entryLba = dirBuf.readUInt32LE(pos + 2);
      const dataLen = dirBuf.readUInt32LE(pos + 10);
      const flags = dirBuf[pos + 25];
      const nameLen = dirBuf[pos + 32];
      const rawName = dirBuf.subarray(pos + 33, pos + 33 + nameLen);
      pos += recLen;

      // Skip '.' (0x00) and '..' (0x01)
      if (nameLen === 1 && (rawName[0] === 0x00 || rawName[0] === 0x01)) continue;
      const name = rawName.toString('latin1').replace(/;1$/, '');
      const fullName = prefix ? `${prefix}/${name}` : name;

      if (flags & 0x02) {
        walkDir(entryLba, dataLen, fullName, depth + 1);
      } else {
        filesFound.push({ name: fullName, lba: entryLba, size: dataLen });
        if (dataLen > 0 && dataLen <= MAX_STREAM_READ && budget > 0 && patternEngine) {
          const fOff = entryLba * blockSize;
          if (fOff < fileSize) {
            const content = readAt(fd, fOff, Math.min(dataLen, fileSize - fOff, budget));
            budget -= content.length;

            const sess = patternEngine.createSession();
            patternEngine.scanChunk(
              sess,
              content,
              content.length,
              fOff,
              (meta, mOff) => {
                if (meta.score < 50) return;
                const key = `${meta.id}:${fullName}`;
                if (seen.has(key)) return;
                seen.add(key);
                findings.push({
                  id: `${meta.id}-ISO-FILE`,
                  name: `${meta.name} (ISO: ${fullName})`,
                  category: meta.category,
                  severity: meta.severity,
                  score: meta.score,
                  offset: mOff,
                  source: 'iso9660-parser',
                  description: `[Arquivo "${fullName}" extraído via LBA ${entryLba} da imagem ISO9660] ${meta.description}`,
                });
              },
              { isScriptOrText: true, isBinary: true }
            );

            if (content.length <= 131072) {
              const dec = runTextEncodingDecoders(content, patternEngine, fOff);
              for (const f of dec.findings) findings.push(f);
            }
          }
        }
      }
    }
  };

  walkDir(rootLba, rootLen, '', 0);

  return {
    isoInfo: {
      isISO9660: true,
      blockSize,
      fileCount: filesFound.length,
      files: filesFound.slice(0, 25),
    },
    findings,
  };
}

// ============================================================================
// 3. Python Bytecode (.pyc) Constant Table Scanner
// ============================================================================
function isPycFile(fileName, buf) {
  if (!buf || buf.length < 16) return false;
  const ext = path.extname(fileName).toLowerCase();
  if (ext === '.pyc') return true;
  // Standard Python 3.x .pyc magic ends in 0x0D 0x0A at bytes 2..3
  return buf[2] === 0x0d && buf[3] === 0x0a && buf[0] >= 0x10 && buf[1] >= 0x0c && buf[1] <= 0x0f;
}

function analyzePYC(fileName, buf, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!isPycFile(fileName, buf) || !patternEngine) return { pycInfo: null, findings, crackedArtifacts };

  // Extract ASCII/UTF-8 string runs from marshal constant table region (offset 12..EOF)
  const body = buf.subarray(12);
  const seen = new Set();

  const scanBuf = (b, label, offset) => {
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      b,
      b.length,
      offset,
      (meta, mOff) => {
        if (meta.score < 50 || seen.has(`${meta.id}:${label}`)) return;
        seen.add(`${meta.id}:${label}`);
        crackedArtifacts.push({ cipher: label, key: 'PYC-Const', offset: mOff, decoded: meta.name, label: meta.name });
        findings.push({
          id: `${meta.id}-PYC`,
          name: `${meta.name} (PYC ${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'pyc-parser',
          description: `[Tabela de constantes de bytecode Python .pyc (${label})] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  // 1. Direct scan over marshal constant table
  scanBuf(body, 'Constants', 12);

  // 2. Extract printable string constants (length >= 16) and test Base64 / Hex decoding
  const strRuns = body.toString('latin1').match(/[\x20-\x7e]{16,}/g) || [];
  for (const s of strRuns.slice(0, 500)) {
    const val = s.trim();
    const cleanHex = val.replace(/0x/gi, '').replace(/[\s,:\-]/g, '');
    if (cleanHex.length >= 24 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
      scanBuf(Buffer.from(cleanHex, 'hex'), 'Const-Hex', 12);
    }
    const cleanB64 = val.replace(/\s+/g, '');
    if (cleanB64.length >= 20 && cleanB64.length % 4 === 0 && /^[A-Za-z0-9+/]+=*$/.test(cleanB64)) {
      try {
        const dec = Buffer.from(cleanB64, 'base64');
        if (dec.length >= 12) scanBuf(dec, 'Const-Base64', 12);
      } catch {}
    }
  }

  return {
    pycInfo: {
      isPYC: true,
      magicHex: buf.subarray(0, 4).toString('hex'),
      constantsExtracted: strRuns.length,
    },
    findings,
    crackedArtifacts,
  };
}

// ============================================================================
// 4. Email (.eml) MIME / Content-Transfer-Encoding Parser (Base64 & Quoted-Printable)
// ============================================================================
function decodeQuotedPrintable(str) {
  const unfolded = str.replace(/=\r?\n/g, '');
  const bytes = [];
  for (let i = 0; i < unfolded.length; i++) {
    if (unfolded[i] === '=' && i + 2 < unfolded.length && /^[0-9a-fA-F]{2}$/.test(unfolded.slice(i + 1, i + 3))) {
      bytes.push(parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(unfolded.charCodeAt(i) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function analyzeEML(fileName, buf, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!buf || buf.length < 16 || !patternEngine) return { emlInfo: null, findings, crackedArtifacts };

  const ext = path.extname(fileName).toLowerCase();
  const text = buf.toString('latin1');
  const looksLikeEml = ext === '.eml' || (/^(From|To|Subject|MIME-Version|Content-Type):/im.test(text.slice(0, 1024)) && /Content-Transfer-Encoding:/i.test(text));
  if (!looksLikeEml) return { emlInfo: null, findings, crackedArtifacts };

  const seen = new Set();
  let partsScanned = 0;

  const scanPart = (decoded, label) => {
    if (!decoded || decoded.length < 8) return;
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      decoded,
      decoded.length,
      0,
      (meta, mOff) => {
        if (meta.score < 50 || seen.has(`${meta.id}:${label}`)) return;
        seen.add(`${meta.id}:${label}`);
        crackedArtifacts.push({ cipher: label, key: 'EML-Part', offset: mOff, decoded: meta.name, label: meta.name });
        findings.push({
          id: `${meta.id}-EML`,
          name: `${meta.name} (EML ${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'eml-parser',
          description: `[Parte/anexo de e-mail .eml decodificado (${label})] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  // Split by MIME boundary if present, else treat whole email as single part
  const bMatch = text.match(/boundary\s*=\s*"?([^"\r\n;]+)"?/i);
  const rawParts = bMatch ? text.split(`--${bMatch[1].trim()}`) : [text];

  for (const part of rawParts) {
    const splitIdx = part.search(/\r?\n\r?\n/);
    if (splitIdx === -1) continue;
    const headers = part.slice(0, splitIdx);
    const body = part.slice(splitIdx).trim();
    if (!body || body === '--') continue;
    partsScanned++;

    const encMatch = headers.match(/Content-Transfer-Encoding\s*:\s*([a-z0-9\-]+)/i);
    const enc = encMatch ? encMatch[1].toLowerCase() : '7bit';

    if (enc === 'base64') {
      const cleanB64 = body.replace(/\s+/g, '');
      try {
        const dec = Buffer.from(cleanB64, 'base64');
        scanPart(dec, 'MIME-Base64');
      } catch {}
    } else if (enc === 'quoted-printable') {
      scanPart(decodeQuotedPrintable(body), 'MIME-QuotedPrintable');
    } else {
      scanPart(Buffer.from(body, 'latin1'), 'MIME-Text');
    }
  }

  return {
    emlInfo: { isEML: true, partsScanned },
    findings,
    crackedArtifacts,
  };
}

// ============================================================================
// 5. REG / URL / MSC Key-Value & XML Value Decoder
// ============================================================================
function analyzeConfigShortcutFormat(fileName, headerSample, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!headerSample || headerSample.length < 8 || !patternEngine) return { findings, crackedArtifacts };

  const ext = path.extname(fileName).toLowerCase();
  if (ext !== '.reg' && ext !== '.url' && ext !== '.msc') return { findings, crackedArtifacts };

  // Handle UTF-16LE .reg files (Windows Registry Editor v5 often saves as UTF-16LE with BOM FF FE!)
  let text;
  if (headerSample[0] === 0xff && headerSample[1] === 0xfe) {
    text = headerSample.subarray(2).toString('utf16le');
  } else {
    text = headerSample.toString('utf8');
  }

  const seen = new Set();
  const scanVal = (buf, label) => {
    if (!buf || buf.length < 8) return;
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      buf,
      buf.length,
      0,
      (meta, mOff) => {
        if (meta.score < 50 || seen.has(`${meta.id}:${label}`)) return;
        seen.add(`${meta.id}:${label}`);
        crackedArtifacts.push({ cipher: label, key: ext.toUpperCase(), offset: mOff, decoded: meta.name, label: meta.name });
        findings.push({
          id: `${meta.id}-${ext.slice(1).toUpperCase()}`,
          name: `${meta.name} (${ext.toUpperCase()} ${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'config-parser',
          description: `[Valor decodificado em arquivo ${ext.toUpperCase()} (${label})] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  // 1. Scan full decoded text (catches plaintext markers in .reg / .url / .msc!)
  scanVal(Buffer.from(text, 'utf8'), 'Plaintext');

  // 2. Decode registry hex:... / hex(2):... comma-separated byte arrays in .reg
  if (ext === '.reg') {
    const unfolded = text.replace(/\\\r?\n\s*/g, '');
    const hexRegMatches = unfolded.match(/hex(?:\(\d+\))?:([0-9a-fA-F,\s]+)/gi) || [];
    for (const m of hexRegMatches) {
      const hex = m.replace(/^hex(?:\(\d+\))?:/i, '').replace(/[,\s]+/g, '');
      if (hex.length >= 16 && hex.length % 2 === 0) {
        const raw = Buffer.from(hex, 'hex');
        scanVal(raw, 'REG-HexBytes');
        // hex(2) REG_EXPAND_SZ is UTF-16LE
        const utf16 = raw.toString('utf16le').replace(/\0/g, '');
        if (utf16.length >= 8) scanVal(Buffer.from(utf16, 'utf8'), 'REG-HexUTF16');
      }
    }
  }

  // 3. Decode Base64 and Hex tokens inside values (URL=..., XML attributes/nodes, REG string values)
  const b64Tokens = text.match(/[A-Za-z0-9+/]{20,}={0,2}/g) || [];
  for (const tok of b64Tokens) {
    if (tok.length % 4 !== 0) continue;
    try {
      const dec = Buffer.from(tok, 'base64');
      if (dec.length >= 12) scanVal(dec, 'Base64');
    } catch {}
  }

  const hexTokens = text.match(/\b[0-9a-fA-F]{32,}\b/g) || [];
  for (const htok of hexTokens) {
    if (htok.length % 2 === 0) scanVal(Buffer.from(htok, 'hex'), 'Hex');
  }

  // 4. Persistence Artifact Rules for .reg (Run/RunOnce/IFEO/AppInit/Winlogon/COM) & .url (Startup Shortcut)
  //    Anti-FP: Require suspicious target path (%TEMP%, %APPDATA%, Downloads, file:, etc.) — NOT Program Files / System32!
  const lowerText = text.toLowerCase();
  if (ext === '.reg') {
    const regPersistKeys = [
      { key: 'currentversion\\runonce', label: 'RunOnce', alwaysSusp: false },
      { key: 'currentversion\\run', label: 'Run', alwaysSusp: false },
      { key: 'image file execution options', label: 'IFEO', alwaysSusp: true },
      { key: 'appinit_dlls', label: 'AppInit_DLLs', alwaysSusp: true },
      { key: 'currentversion\\winlogon', label: 'Winlogon', alwaysSusp: false },
      { key: 'classes\\clsid', label: 'COM-CLSID', alwaysSusp: false },
    ];
    const hitKey = regPersistKeys.find((k) => lowerText.includes(k.key));
    if (hitKey) {
      // Extract assigned values ("Name"="Value") and check if any target is suspicious
      const valLines = text.match(/^\s*(?:"[^"]*"|@)\s*=\s*"([^"]+)"/gm) || [];
      const hasSuspTarget = hitKey.alwaysSusp
        ? valLines.some((l) => /debugger|appinit/i.test(l) || /(\.exe|\.dll|cmd|powershell|wscript|mshta)/i.test(l))
        : valLines.some((l) => {
            const m = l.match(/=\s*"([^"]+)"/);
            return m ? isSuspiciousPersistenceTarget(m[1].replace(/\\\\/g, '\\')) : false;
          });
      if (hasSuspTarget) {
        findings.push({
          id: 'PERSIST-REG-ARTIFACT',
          name: `Persistence.Registry.${hitKey.label}`,
          category: 'Persistence',
          severity: 'high',
          score: 75,
          offset: 0,
          source: 'config-parser',
          description: `Arquivo .reg configura persistência em chave sensível (${hitKey.label}) apontando para local/alvo suspeito.`,
        });
      }
    }
  } else if (ext === '.url') {
    const urlMatch = text.match(/^\s*URL\s*=\s*(.+)$/im);
    if (urlMatch) {
      const target = urlMatch[1].trim();
      const suspUrlTarget =
        /^(file:|javascript:|vbscript:)/i.test(target) ||
        (!/^https?:\/\//i.test(target) && isSuspiciousPersistenceTarget(target));
      if (suspUrlTarget) {
        findings.push({
          id: 'PERSIST-URL-SHORTCUT',
          name: 'Persistence.InternetShortcut.SuspiciousTarget',
          category: 'Persistence',
          severity: 'high',
          score: 75,
          offset: 0,
          source: 'config-parser',
          description: `Atalho .url aponta para alvo executável/local suspeito: "${target.slice(0, 120)}".`,
        });
      }
    }
  }

  return { findings, crackedArtifacts };
}

// ============================================================================
// 6. MSBuild XML Parser (.xml, .proj, .csproj, .vbproj, .targets, .props)
//    Detects MSBuild namespace (schemas.microsoft.com/developer/msbuild/2003),
//    extracts <Code> C#/VB inline tasks, and flags suspicious built-in tasks
//    (<WriteLinesToFile>, <Exec>, <DownloadFile>, <UsingTask>/<CodeTaskFactory>)
// ============================================================================
function analyzeMSBuildXML(fileName, headerSample, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!headerSample || headerSample.length < 24) return { msbuildInfo: null, findings, crackedArtifacts };

  const ext = path.extname(fileName).toLowerCase();
  const isXmlExt = ext === '.xml' || ext === '.proj' || ext === '.csproj' || ext === '.vbproj' || ext === '.targets' || ext === '.props';
  if (!isXmlExt) return { msbuildInfo: null, findings, crackedArtifacts };

  const text = headerSample.toString('utf8');
  const lower = text.toLowerCase();

  const hasMsBuildNs = lower.includes('schemas.microsoft.com/developer/msbuild/2003');
  const isMsBuildDoc = hasMsBuildNs || (lower.includes('<project') && (lower.includes('<usingtask') || lower.includes('<target')));
  if (!isMsBuildDoc) return { msbuildInfo: null, findings, crackedArtifacts };

  const seen = new Set();
  const scanSnippet = (str, label) => {
    if (!patternEngine || !str || str.length < 8) return;
    const buf = Buffer.from(str, 'utf8');
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      buf,
      buf.length,
      0,
      (meta, mOff) => {
        if (meta.score < 50 || seen.has(`${meta.id}:${label}`)) return;
        seen.add(`${meta.id}:${label}`);
        crackedArtifacts.push({ cipher: label, key: 'MSBuild', offset: mOff, decoded: meta.name, label: meta.name });
        findings.push({
          id: `${meta.id}-MSBUILD`,
          name: `${meta.name} (MSBuild ${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'msbuild-parser',
          description: `[Extraído de tarefa MSBuild (${label})] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  const detectedTasks = [];

  // 1. Extract & scan inline C#/VB <Code>...</Code> blocks
  const codeRegex = /<Code\b[^>]*>([\s\S]*?)<\/Code>/gi;
  let cm;
  while ((cm = codeRegex.exec(text)) !== null) {
    const codeBody = cm[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, '$1');
    detectedTasks.push('InlineCode');
    scanSnippet(codeBody, 'InlineCode');
    if (/\b(assembly\.load|process\.start|virtualalloc|createthread|webclient|downloadstring)\b/i.test(codeBody)) {
      findings.push({
        id: 'LOTL-MSBUILD-INLINECODE',
        name: 'LotL.MSBuild.InlineCodeExecution',
        category: 'Living-off-the-Land',
        severity: 'critical',
        score: 85,
        offset: cm.index,
        source: 'msbuild-parser',
        description: 'Código C#/VB inline dentro de <Code> em projeto MSBuild invoca APIs de execução/injeção (Assembly.Load/Process.Start/VirtualAlloc).',
      });
    }
  }

  // 2. Check <UsingTask> with CodeTaskFactory / RoslynCodeTaskFactory
  if (/<UsingTask\b[^>]*(?:CodeTaskFactory|RoslynCodeTaskFactory)/i.test(text)) {
    detectedTasks.push('CodeTaskFactory');
    findings.push({
      id: 'LOTL-MSBUILD-TASKFACTORY',
      name: 'LotL.MSBuild.CodeTaskFactory',
      category: 'Living-off-the-Land',
      severity: 'critical',
      score: 85,
      offset: 0,
      source: 'msbuild-parser',
      description: 'Projeto MSBuild declara <UsingTask> com CodeTaskFactory/RoslynCodeTaskFactory para compilar e executar código arbitrário em memória.',
    });
  }

  // 3. Check suspicious built-in MSBuild tasks: <WriteLinesToFile>, <Exec>, <DownloadFile>
  //    Anti-FP: Benign build tasks (e.g. <WriteLinesToFile File="build.log" Lines="ok"/> or <Exec Command="dotnet build"/>) must score 0!
  const writeMatch = text.match(/<WriteLinesToFile\b[^>]*>/gi) || [];
  if (writeMatch.length > 0) {
    detectedTasks.push('WriteLinesToFile');
    let suspWrite = false;
    for (const tag of writeMatch) {
      const prevCount = findings.length;
      scanSnippet(tag, 'WriteLinesToFile');
      const fileAttr = (tag.match(/\bFile\s*=\s*["']([^"']+)["']/i) || [])[1] || '';
      const linesAttr = (tag.match(/\bLines\s*=\s*["']([^"']+)["']/i) || [])[1] || '';
      if (
        findings.length > prevCount ||
        /avtest_marker/i.test(fileAttr) ||
        isSuspiciousPersistenceTarget(fileAttr) ||
        /\b(powershell|cmd\.exe|wscript|mshta|iex|downloadstring|frombase64string)\b/i.test(linesAttr)
      ) {
        suspWrite = true;
      }
    }
    if (suspWrite) {
      findings.push({
        id: 'LOTL-MSBUILD-WRITELINES',
        name: 'LotL.MSBuild.WriteLinesToFileTask',
        category: 'Living-off-the-Land',
        severity: 'high',
        score: 75,
        offset: 0,
        source: 'msbuild-parser',
        description: 'Projeto MSBuild utiliza tarefa <WriteLinesToFile> para gravar arquivo/payload suspeito em disco.',
      });
    }
  }

  const execMatch = text.match(/<Exec\b[^>]*Command\s*=\s*["']([^"']+)["'][^>]*>/gi) || [];
  if (execMatch.length > 0) {
    detectedTasks.push('Exec');
    let suspExec = false;
    for (const tag of execMatch) {
      const prevCount = findings.length;
      scanSnippet(tag, 'ExecTask');
      const cmdAttr = (tag.match(/\bCommand\s*=\s*["']([^"']+)["']/i) || [])[1] || '';
      if (
        findings.length > prevCount ||
        /\b(powershell|pwsh|cmd(?:\.exe)?\s+\/c|mshta|regsvr32|rundll32|certutil|bitsadmin|curl|wget|wscript|cscript)\b/i.test(cmdAttr) ||
        isSuspiciousPersistenceTarget(cmdAttr)
      ) {
        suspExec = true;
      }
    }
    if (suspExec) {
      findings.push({
        id: 'LOTL-MSBUILD-EXEC',
        name: 'LotL.MSBuild.ExecCommandTask',
        category: 'Living-off-the-Land',
        severity: 'high',
        score: 75,
        offset: 0,
        source: 'msbuild-parser',
        description: 'Projeto MSBuild executa comando de shell/LOLBin suspeito via tarefa <Exec Command="...">.',
      });
    }
  }

  const dlMatch = text.match(/<DownloadFile\b[^>]*>/gi) || [];
  if (dlMatch.length > 0) {
    detectedTasks.push('DownloadFile');
    for (const tag of dlMatch) scanSnippet(tag, 'DownloadFile');
    findings.push({
      id: 'LOTL-MSBUILD-DOWNLOAD',
      name: 'LotL.MSBuild.DownloadFileTask',
      category: 'Living-off-the-Land',
      severity: 'high',
      score: 75,
      offset: 0,
      source: 'msbuild-parser',
      description: 'Projeto MSBuild utiliza tarefa <DownloadFile> para baixar arquivos remotos.',
    });
  }

  return {
    msbuildInfo: { isMSBuild: true, hasMsBuildNs, detectedTasks },
    findings,
    crackedArtifacts,
  };
}

module.exports = {
  analyzeOLE2Streams,
  analyzeISO9660,
  analyzePYC,
  analyzeEML,
  analyzeConfigShortcutFormat,
  analyzeMSBuildXML,
};
