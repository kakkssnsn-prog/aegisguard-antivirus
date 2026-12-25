'use strict';

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { runTextEncodingDecoders, runBruteForceXorPass, decodeRollingXor } = require('./opcodeAnalyzer');

const MAX_DECOMPRESS_BYTES = 8 * 1024 * 1024; // 8 MB anti-bomb decompression limit

// ============================================================================
// 1. ELF (Linux/Unix Executable) Header & Program Header Parser
// ============================================================================
function parseELFMetadata(buf) {
  if (!buf || buf.length < 52) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;

  const eiClass = buf[4]; // 1 = 32-bit, 2 = 64-bit
  const eiData = buf[5];  // 1 = Little Endian, 2 = Big Endian
  const is64 = eiClass === 2;
  const isLE = eiData === 1;
  if ((eiClass !== 1 && eiClass !== 2) || (eiData !== 1 && eiData !== 2)) return null;

  const readU16 = (off) => (isLE ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const readU32 = (off) => (isLE ? buf.readUInt32LE(off) : buf.readUInt32BE(off));

  const eType = readU16(16);
  const eMachine = readU16(18);

  let ePhoff = 0, ePhentsize = 0, ePhnum = 0;
  if (is64 && buf.length >= 64) {
    ePhoff = Number(isLE ? buf.readBigUInt64LE(32) : buf.readBigUInt64BE(32));
    ePhentsize = readU16(54);
    ePhnum = readU16(56);
  } else if (!is64 && buf.length >= 52) {
    ePhoff = readU32(28);
    ePhentsize = readU16(42);
    ePhnum = readU16(44);
  }

  const programHeaders = [];
  let loadSegments = 0;
  let rwxSegments = 0;

  if (ePhoff > 0 && ePhentsize >= 32 && ePhnum > 0 && ePhnum <= 64) {
    for (let i = 0; i < ePhnum; i++) {
      const off = ePhoff + i * ePhentsize;
      if (off + ePhentsize > buf.length) break;
      const pType = readU32(off);
      const pFlags = is64 ? readU32(off + 4) : readU32(off + 24);
      if (pType === 1) { // PT_LOAD
        loadSegments++;
        if ((pFlags & 0x3) === 0x3) rwxSegments++; // PF_X (1) | PF_W (2)
      }
      programHeaders.push({ type: pType, flags: pFlags });
    }
  }

  const typeMap = { 1: 'ET_REL', 2: 'ET_EXEC', 3: 'ET_DYN', 4: 'ET_CORE' };
  const machMap = { 0x03: 'x86', 0x28: 'ARM', 0x3e: 'x86_64', 0xb7: 'ARM64', 0x08: 'MIPS' };

  return {
    isELF: true,
    bits: is64 ? 64 : 32,
    endian: isLE ? 'LE' : 'BE',
    type: typeMap[eType] || `0x${eType.toString(16)}`,
    machine: machMap[eMachine] || `0x${eMachine.toString(16)}`,
    programHeaderCount: ePhnum,
    loadSegments,
    rwxSegments,
  };
}

// ============================================================================
// 2. PDF Object & Stream Parser (/FlateDecode, /ASCII85Decode, /EmbeddedFile)
// ============================================================================
function decodeASCII85(inputBuf) {
  const str = inputBuf.toString('latin1');
  const out = [];
  let tuple = 0;
  let count = 0;

  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    if (ch <= 32) continue; // skip whitespace
    if (ch === 126 && str.charCodeAt(i + 1) === 62) break; // ~> end marker
    if (ch === 122 && count === 0) { // 'z' = 4 zero bytes
      out.push(0, 0, 0, 0);
      continue;
    }
    if (ch < 33 || ch > 117) continue;
    tuple = tuple * 85 + (ch - 33);
    count++;
    if (count === 5) {
      out.push((tuple >>> 24) & 0xff, (tuple >>> 16) & 0xff, (tuple >>> 8) & 0xff, tuple & 0xff);
      tuple = 0;
      count = 0;
    }
  }
  if (count > 1) {
    for (let k = count; k < 5; k++) tuple = tuple * 85 + 84;
    const bytes = [(tuple >>> 24) & 0xff, (tuple >>> 16) & 0xff, (tuple >>> 8) & 0xff, tuple & 0xff];
    for (let k = 0; k < count - 1; k++) out.push(bytes[k]);
  }
  return Buffer.from(out);
}

function analyzePDFStreams(buf, patternEngine) {
  const findings = [];
  if (!buf || buf.length < 16) return { pdfInfo: null, findings };
  if (buf[0] !== 0x25 || buf[1] !== 0x50 || buf[2] !== 0x44 || buf[3] !== 0x46) {
    return { pdfInfo: null, findings };
  }

  const latin = buf.toString('latin1');
  const hasStartXref = latin.includes('startxref');
  const hasEmbeddedFile = /\/EmbeddedFile\b/.test(latin);
  const hasJS = /\/JavaScript\b|\/JS\b/.test(latin);
  const hasOpenAction = /\/OpenAction\b|\/AA\b/.test(latin);

  let streamCount = 0;
  let decodedStreams = 0;
  const seenMatches = new Set();

  // Iterate over all `stream ... endstream` blocks
  let pos = 0;
  const streamToken = Buffer.from('stream');
  const endStreamToken = Buffer.from('endstream');

  while (pos < buf.length && streamCount < 256) {
    const sIdx = buf.indexOf(streamToken, pos);
    if (sIdx === -1) break;

    // Ensure `stream` is not `endstream`
    if (sIdx >= 3 && buf.subarray(sIdx - 3, sIdx).toString('latin1') === 'end') {
      pos = sIdx + 6;
      continue;
    }

    // Stream content begins after \r\n or \n following `stream`
    let dataStart = sIdx + 6;
    if (buf[dataStart] === 0x0d && buf[dataStart + 1] === 0x0a) dataStart += 2;
    else if (buf[dataStart] === 0x0a || buf[dataStart] === 0x0d) dataStart += 1;
    else {
      pos = sIdx + 6;
      continue;
    }

    const eIdx = buf.indexOf(endStreamToken, dataStart);
    if (eIdx === -1) break;

    // Trim trailing CRLF before `endstream`
    let dataEnd = eIdx;
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0a) dataEnd--;
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0d) dataEnd--;

    // Inspect preceding object dictionary (up to 512 bytes before `stream`)
    const dictStart = Math.max(0, sIdx - 512);
    const dictStr = buf.subarray(dictStart, sIdx).toString('latin1');
    const rawStream = buf.subarray(dataStart, dataEnd);
    streamCount++;
    pos = eIdx + 9;

    if (rawStream.length === 0 || rawStream.length > MAX_DECOMPRESS_BYTES) continue;

    let decoded = rawStream;
    let filterUsed = 'raw';

    try {
      if (/\/ASCII85Decode\b|\/A85\b/.test(dictStr)) {
        decoded = decodeASCII85(decoded);
        filterUsed = 'ASCII85Decode';
      }
      if (/\/FlateDecode\b|\/Fl\b/.test(dictStr)) {
        try {
          decoded = zlib.inflateSync(decoded, { maxOutputLength: 4 * 1024 * 1024 });
        } catch {
          decoded = zlib.inflateRawSync(decoded, { maxOutputLength: 4 * 1024 * 1024 });
        }
        filterUsed = filterUsed === 'raw' ? 'FlateDecode' : `${filterUsed}+FlateDecode`;
        decodedStreams++;
      }
    } catch {
      // Keep raw stream if filter fails
    }

    if (patternEngine && decoded.length > 0) {
      const sess = patternEngine.createSession();
      patternEngine.scanChunk(
        sess,
        decoded,
        decoded.length,
        dataStart,
        (meta, mOff) => {
          if (meta.score < 50) return;
          const key = `${meta.id}:${filterUsed}`;
          if (seenMatches.has(key)) return;
          seenMatches.add(key);
          findings.push({
            id: `${meta.id}-PDF-STREAM`,
            name: `${meta.name} (PDF ${filterUsed})`,
            category: meta.category,
            severity: meta.severity,
            score: meta.score,
            offset: mOff,
            source: 'pdf-parser',
            description: `[Detectado dentro de stream PDF (${filterUsed})] ${meta.description}`,
          });
        },
        { isScriptOrText: true, isBinary: true }
      );
    }
  }

  return {
    pdfInfo: {
      isPDF: true,
      hasStartXref,
      streamCount,
      decodedStreams,
      hasEmbeddedFile,
      hasJS,
      hasOpenAction,
    },
    findings,
  };
}

// ============================================================================
// 3. Android DEX String Table Parser (classes.dex inside APK)
// ============================================================================
function extractDexStringTable(dexBuf) {
  if (!dexBuf || dexBuf.length < 112) return [];
  // Magic: "dex\n035\0" .. "dex\n041\0"
  if (dexBuf[0] !== 0x64 || dexBuf[1] !== 0x65 || dexBuf[2] !== 0x78 || dexBuf[3] !== 0x0a) {
    return [];
  }

  const stringIdsSize = dexBuf.readUInt32LE(56);
  const stringIdsOff = dexBuf.readUInt32LE(60);
  if (stringIdsSize === 0 || stringIdsOff < 112 || stringIdsOff >= dexBuf.length) return [];

  const maxStrings = Math.min(stringIdsSize, 8000);
  const strings = [];

  for (let i = 0; i < maxStrings; i++) {
    const entryOff = stringIdsOff + i * 4;
    if (entryOff + 4 > dexBuf.length) break;
    let dataOff = dexBuf.readUInt32LE(entryOff);
    if (dataOff <= 0 || dataOff >= dexBuf.length) continue;

    // Skip ULEB128 utf16_size prefix
    let shift = 0;
    while (dataOff < dexBuf.length && shift < 35) {
      const b = dexBuf[dataOff++];
      if ((b & 0x80) === 0) break;
      shift += 7;
    }

    let end = dataOff;
    const maxEnd = Math.min(dexBuf.length, dataOff + 4096);
    while (end < maxEnd && dexBuf[end] !== 0) end++;
    if (end > dataOff) {
      strings.push(dexBuf.subarray(dataOff, end).toString('utf8'));
    }
  }
  return strings;
}

// ============================================================================
// 4. Compressed Blob Detector & Bounded Decompressor (zlib / gzip / bz2 / xz)
// ============================================================================
function detectCompressedBlobMagic(buf) {
  if (!buf || buf.length < 6) return null;
  const b0 = buf[0], b1 = buf[1], b2 = buf[2];

  // GZIP: 1F 8B
  if (b0 === 0x1f && b1 === 0x8b) return { kind: 'gzip', label: 'GZIP Compressed Blob' };
  // BZIP2: 42 5A 68 ('BZh')
  if (b0 === 0x42 && b1 === 0x5a && b2 === 0x68) return { kind: 'bzip2', label: 'BZIP2 Compressed Blob' };
  // XZ: FD 37 7A 58 5A 00
  if (b0 === 0xfd && b1 === 0x37 && b2 === 0x7a && buf[3] === 0x58 && buf[4] === 0x5a && buf[5] === 0x00) {
    return { kind: 'xz', label: 'XZ Compressed Blob' };
  }
  // ZLIB (RFC 1950): 78 01 / 78 5E / 78 9C / 78 DA (and (b0*256 + b1) % 31 === 0)
  if (b0 === 0x78 && (b1 === 0x01 || b1 === 0x5e || b1 === 0x9c || b1 === 0xda) && ((b0 * 256 + b1) % 31 === 0)) {
    return { kind: 'zlib', label: 'ZLIB Compressed Blob' };
  }
  return null;
}

function analyzeCompressedBlob(fd, fileSize, headerSample, patternEngine) {
  const compMagic = detectCompressedBlobMagic(headerSample);
  if (!compMagic) return { compInfo: null, findings: [] };

  const findings = [];
  let decompressed = null;
  let decompError = null;

  // Read up to 4MB of compressed stream (sufficient for packed blobs & bounded safely)
  if ((compMagic.kind === 'zlib' || compMagic.kind === 'gzip') && fileSize <= 16 * 1024 * 1024) {
    try {
      const readLen = Math.min(fileSize, 4 * 1024 * 1024);
      let rawBuf = headerSample;
      if (readLen > headerSample.length && fd != null) {
        rawBuf = Buffer.allocUnsafe(readLen);
        const bytesRead = fs.readSync(fd, rawBuf, 0, readLen, 0);
        rawBuf = rawBuf.subarray(0, bytesRead);
      }

      if (compMagic.kind === 'zlib') {
        decompressed = zlib.inflateSync(rawBuf, { maxOutputLength: MAX_DECOMPRESS_BYTES });
      } else {
        decompressed = zlib.gunzipSync(rawBuf, { maxOutputLength: MAX_DECOMPRESS_BYTES });
      }
    } catch (err) {
      decompError = err.message;
    }
  }

  if (decompressed && decompressed.length > 0 && patternEngine) {
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      decompressed,
      decompressed.length,
      0,
      (meta, mOff) => {
        if (meta.score < 50) return;
        findings.push({
          id: `${meta.id}-DECOMP-${compMagic.kind.toUpperCase()}`,
          name: `${meta.name} (Descomprimido ${compMagic.kind.toUpperCase()})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'compressed-decoder',
          description: `[Conteúdo descomprimido de blob ${compMagic.kind.toUpperCase()} (${decompressed.length} B)] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );

    // Check if decompressed blob is an embedded Windows MZ/PE executable
    if (decompressed.length >= 64 && decompressed[0] === 0x4d && decompressed[1] === 0x5a) {
      const peOff = decompressed.readUInt32LE(0x3c);
      if (peOff >= 64 && peOff + 4 <= decompressed.length && decompressed.readUInt32LE(peOff) === 0x00004550) {
        findings.push({
          id: 'HEUR-COMP-EMBEDDED-PE',
          name: `Heuristic.Compressed.EmbeddedPE (${compMagic.kind.toUpperCase()})`,
          category: 'Packed-Executable',
          severity: 'high',
          score: 65,
          offset: 0,
          source: 'compressed-decoder',
          description: `Blob compactado ${compMagic.kind.toUpperCase()} descomprime diretamente para um executável Windows MZ/PE.`,
        });
      }
    }

    // Also run nested Base64/Hex/ROT13 text decoders on decompressed payload
    if (findings.length === 0 && decompressed.length <= 131072) {
      const nested = runTextEncodingDecoders(decompressed, patternEngine, 0);
      for (const f of nested.findings) findings.push(f);
    }
  }

  return {
    compInfo: {
      kind: compMagic.kind,
      label: compMagic.label,
      compressedSize: fileSize,
      decompressedSize: decompressed ? decompressed.length : 0,
      error: decompError,
    },
    findings,
  };
}

// ============================================================================
// 5. Lexical String Literal Extractor & Decoder for Python / JS / Shell / Batch
// ============================================================================
function extractStringLiterals(code, lang) {
  const literals = [];
  const len = code.length;
  let i = 0;

  while (i < len && literals.length < 400) {
    const ch = code[i];

    // Skip line comments
    if ((lang === 'py' || lang === 'sh') && ch === '#') {
      while (i < len && code[i] !== '\n') i++;
      continue;
    }
    if (lang === 'js' && ch === '/' && code[i + 1] === '/') {
      while (i < len && code[i] !== '\n') i++;
      continue;
    }
    if (lang === 'js' && ch === '/' && code[i + 1] === '*') {
      i += 2;
      while (i < len - 1 && !(code[i] === '*' && code[i + 1] === '/')) i++;
      i += 2;
      continue;
    }

    // Triple-quoted Python strings
    if (lang === 'py' && (ch === '"' || ch === "'") && code[i + 1] === ch && code[i + 2] === ch) {
      const quote = ch;
      const start = i + 3;
      i += 3;
      let val = '';
      while (i < len) {
        if (code[i] === '\\' && i + 1 < len) {
          val += code[i] + code[i + 1];
          i += 2;
          continue;
        }
        if (code[i] === quote && code[i + 1] === quote && code[i + 2] === quote) {
          i += 3;
          break;
        }
        val += code[i++];
      }
      if (val.length >= 12) literals.push({ value: val, offset: start });
      continue;
    }

    // Single/Double/Backtick string literals
    if (ch === '"' || ch === "'" || (lang === 'js' && ch === '`')) {
      const quote = ch;
      const start = i + 1;
      i++;
      let val = '';
      while (i < len && code[i] !== '\n') {
        if (code[i] === '\\' && i + 1 < len) {
          const nxt = code[i + 1];
          if (nxt === 'x' && i + 3 < len && /^[0-9a-fA-F]{2}$/.test(code.slice(i + 2, i + 4))) {
            val += String.fromCharCode(parseInt(code.slice(i + 2, i + 4), 16));
            i += 4;
            continue;
          }
          val += nxt;
          i += 2;
          continue;
        }
        if (code[i] === quote) {
          i++;
          break;
        }
        val += code[i++];
      }
      if (val.length >= 12) literals.push({ value: val, offset: start });
      continue;
    }

    i++;
  }

  return literals;
}

function analyzeScriptFormat(fileName, headerSample, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!headerSample || headerSample.length === 0 || !patternEngine) {
    return { findings, crackedArtifacts };
  }

  const ext = path.extname(fileName).toLowerCase();
  const text = headerSample.toString('utf8');
  const firstLine = (text.split(/\r?\n/, 1)[0] || '').trim().toLowerCase();

  // Never run script heuristics on prose/documentation files (.txt, .md, .rst, .log, etc.) unless they start with #!
  const isProseDoc = (ext === '.txt' || ext === '.md' || ext === '.markdown' || ext === '.rst' || ext === '.log') && !firstLine.startsWith('#!');
  if (isProseDoc) {
    return { findings, crackedArtifacts };
  }

  const isShell = ext === '.sh' || ext === '.bash' || ext === '.zsh' || firstLine.startsWith('#!/bin/sh') || firstLine.startsWith('#!/bin/bash') || firstLine.startsWith('#!/usr/bin/env bash') || firstLine.startsWith('#!/usr/bin/env sh');
  const isBatch = ext === '.bat' || ext === '.cmd' || firstLine.startsWith('@echo off') || firstLine.startsWith('echo off');
  const isPowerShell = ext === '.ps1' || ext === '.psm1' || ext === '.psd1';
  const isVbsHta = ext === '.vbs' || ext === '.vbe' || ext === '.hta' || ext === '.wsf' || ext === '.sct' || /<hta:application|<scriptlet\b|<package\b/i.test(text);
  const isPhpLuaAu3 = ext === '.php' || ext === '.lua' || ext === '.au3' || firstLine.startsWith('<?php');
  const isPython = ext === '.py' || firstLine.includes('python');
  const isJS = ext === '.js' || ext === '.mjs' || ext === '.cjs' || firstLine.includes('node');

  if (!isShell && !isBatch && !isPowerShell && !isVbsHta && !isPhpLuaAu3 && !isPython && !isJS) {
    return { findings, crackedArtifacts };
  }

  const seen = new Set();
  const scanDecodedBuf = (buf, label, offset) => {
    if (!buf || buf.length < 8) return;
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      buf,
      buf.length,
      offset,
      (meta, mOff, mLen) => {
        if (meta.score < 50) return;
        const key = `${meta.id}:${label}`;
        if (seen.has(key)) return;
        seen.add(key);

        const relStart = Math.max(0, mOff - offset);
        const relEnd = Math.min(buf.length, relStart + Math.min(mLen || 48, 64));
        const preview = buf.subarray(relStart, relEnd).toString('latin1').replace(/[^\x20-\x7e]/g, '.');
        crackedArtifacts.push({
          cipher: label,
          key: 'Script-Literal',
          offset: mOff,
          decoded: preview,
          label: meta.name,
        });
        findings.push({
          id: `${meta.id}-SCRIPT-${label.replace(/[^A-Z0-9]/gi, '').toUpperCase()}`,
          name: `${meta.name} (${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'script-ast-decoder',
          description: `[Decodificado de literal/camada ${label} no script] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  // 1. Shell & Batch: direct plaintext signature scan (enables AVTEST-MARKER in .sh/.bat while keeping README.txt clean!)
  if (isShell || isBatch) {
    scanDecodedBuf(headerSample, isShell ? 'Shell-Plaintext' : 'Batch-Plaintext', 0);

    // Line-by-line inline Base64 / Hex token decoding in shell/batch scripts
    const lines = text.split(/\r?\n/);
    for (let li = 0; li < lines.length && li < 500; li++) {
      const line = lines[li];
      const b64Tokens = line.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
      for (const tok of b64Tokens) {
        if (tok.length % 4 === 0) {
          try {
            const dec = Buffer.from(tok, 'base64');
            if (dec.length >= 16) scanDecodedBuf(dec, 'Shell-Base64', 0);
          } catch {}
        }
      }
      const hexTokens = line.match(/\b[0-9a-fA-F]{32,}\b/g) || [];
      for (const htok of hexTokens) {
        if (htok.length % 2 === 0) {
          scanDecodedBuf(Buffer.from(htok, 'hex'), 'Shell-Hex', 0);
        }
      }
    }

    // Low-weight obfuscation/pipe-to-interpreter bonus when combined with other signals
    const hasEvalOrPipe = /\b(eval\s+["'$]|base64\s+-d[^|]*\|\s*(ba)?sh|\|\s*(ba)?sh\b|cmd\s+\/c)/i.test(text);
    if (hasEvalOrPipe && findings.length > 0) {
      findings.push({
        id: 'HEUR-SHELL-PIPE-EXEC',
        name: 'Heuristic.Shell.EvalOrPipeInterpreter',
        category: 'Script-Obfuscation',
        severity: 'low',
        score: 15,
        offset: 0,
        source: 'script-ast-decoder',
        description: 'Script combina carga codificada com eval ou redirecionamento (pipe) direto para interpretador.',
      });
    }
  }

  // 1b. PowerShell: -enc / -EncodedCommand (UTF-16LE Base64) + FromBase64String (UTF-8 & UTF-16LE) + IEX
  if (isPowerShell) {
    scanDecodedBuf(headerSample, 'PowerShell-Plaintext', 0);

    const b64Tokens = text.match(/[A-Za-z0-9+/]{20,}={0,2}/g) || [];
    for (const tok of b64Tokens) {
      if (tok.length % 4 !== 0) continue;
      try {
        const rawDec = Buffer.from(tok, 'base64');
        if (rawDec.length >= 12) {
          scanDecodedBuf(rawDec, 'PS-Base64', 0);
          // PowerShell -EncodedCommand uses UTF-16LE! Convert UTF-16LE -> UTF-8 and scan too
          if (rawDec.length >= 24) {
            const utf16Str = rawDec.toString('utf16le');
            if (/^[\x09\x0a\x0d\x20-\x7e]{8,}/.test(utf16Str)) {
              scanDecodedBuf(Buffer.from(utf16Str, 'utf8'), 'PS-Base64-UTF16LE', 0);
              if (/\b(iex|invoke-expression|downloadstring|net\.webclient|frombase64string|start-process|amsi|bypass)\b/i.test(utf16Str)) {
                if (!seen.has('PS-ENC-LOTL')) {
                  seen.add('PS-ENC-LOTL');
                  crackedArtifacts.push({
                    cipher: 'PS-EncodedCommand-UTF16LE',
                    key: 'Base64',
                    offset: 0,
                    decoded: utf16Str.slice(0, 96),
                    label: 'Decoded PowerShell Command',
                  });
                  findings.push({
                    id: 'LOTL-PS-ENCODED-CMD',
                    name: 'LotL.PowerShell.DecodedEncodedCommand',
                    category: 'Living-off-the-Land',
                    severity: 'critical',
                    score: 80,
                    offset: 0,
                    source: 'script-ast-decoder',
                    description: `Comando PowerShell -EncodedCommand (Base64 UTF-16LE) decodificado contém execução/download suspeito: "${utf16Str.slice(0, 80)}".`,
                  });
                }
              }
            }
          }
        }
      } catch {}
    }

    const hexTokens = text.match(/\b[0-9a-fA-F]{32,}\b/g) || [];
    for (const htok of hexTokens) {
      if (htok.length % 2 === 0) {
        scanDecodedBuf(Buffer.from(htok, 'hex'), 'PS-Hex', 0);
      }
    }
  }

  // 1c. VBScript / HTA / WSF / SCT: Extract XML <script> nodes + Execute, Eval, document.write with Hex / Base64 / Chr(...)
  if (isVbsHta) {
    // Extract all <script>...</script> bodies (WSF/SCT/HTA XML), stripping <![CDATA[...]]>
    let scriptBodies = text;
    const scriptNodeRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
    const extractedNodes = [];
    let sm;
    while ((sm = scriptNodeRegex.exec(text)) !== null) {
      const inner = sm[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, '$1');
      extractedNodes.push(inner);
    }
    if (extractedNodes.length > 0) {
      scriptBodies = extractedNodes.join('\n');
      scanDecodedBuf(Buffer.from(scriptBodies, 'utf8'), 'XML-ScriptNode', 0);
    }

    scanDecodedBuf(headerSample, 'VBS-HTA-WSF-Plaintext', 0);

    const vbsLits = extractStringLiterals(scriptBodies, 'js');
    for (const lit of vbsLits) {
      const raw = lit.value.trim();
      const cleanHex = raw.replace(/0x|&h/gi, '').replace(/[\s,:\-]/g, '');
      if (cleanHex.length >= 24 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
        scanDecodedBuf(Buffer.from(cleanHex, 'hex'), 'VBS-WSF-Hex', lit.offset);
      }
      const cleanB64 = raw.replace(/\s+/g, '');
      if (cleanB64.length >= 20 && cleanB64.length % 4 === 0 && /^[A-Za-z0-9+/]+=*$/.test(cleanB64)) {
        try {
          const dec = Buffer.from(cleanB64, 'base64');
          if (dec.length >= 12) scanDecodedBuf(dec, 'VBS-WSF-Base64', lit.offset);
        } catch {}
      }
    }

    // Reconstruct Chr(65) & Chr(86) ... chains in VBScript/HTA/SCT
    const chrChain = scriptBodies.match(/(?:ChrW?\s*\(\s*\d+\s*\)\s*[&+]\s*){6,}ChrW?\s*\(\s*\d+\s*\)/gi) || [];
    for (const chain of chrChain) {
      const nums = (chain.match(/\d+/g) || []).map((n) => Number(n)).filter((n) => n >= 0 && n <= 255);
      if (nums.length >= 8) scanDecodedBuf(Buffer.from(nums), 'VBS-ChrChain', 0);
    }

    const hasVbsSink = /\b(execute\s*\(|executeglobal|eval\s*\(|document\.write\s*\()/i.test(scriptBodies);
    if (hasVbsSink && findings.length > 0) {
      findings.push({
        id: 'HEUR-VBS-DYNAMIC-SINK',
        name: 'Heuristic.VBS-HTA-WSF.DynamicExecSink',
        category: 'Script-Obfuscation',
        severity: 'medium',
        score: 20,
        offset: 0,
        source: 'script-ast-decoder',
        description: 'Script VBScript/HTA/WSF/SCT combina carga decodificada com Execute/Eval/document.write.',
      });
    }
  }

  // 1d. PHP / Lua / AutoIt (.php, .lua, .au3): base64_decode, loadstring, Execute + Hex/Base64/Char literals
  if (isPhpLuaAu3) {
    const langTag = ext === '.php' || firstLine.startsWith('<?php') ? 'PHP' : ext === '.lua' ? 'Lua' : 'AutoIt';
    scanDecodedBuf(headerSample, `${langTag}-Plaintext`, 0);

    const lits = extractStringLiterals(text, 'js');
    // Also capture Lua long bracket strings [[...]]
    if (langTag === 'Lua') {
      const luaLong = text.match(/\[\[([\s\S]{12,}?)\]\]/g) || [];
      for (const m of luaLong) lits.push({ value: m.slice(2, -2), offset: text.indexOf(m) });
    }

    for (const lit of lits) {
      const raw = lit.value.trim();
      const cleanHex = raw.replace(/0x/gi, '').replace(/[\s,:\-]/g, '');
      if (cleanHex.length >= 24 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
        scanDecodedBuf(Buffer.from(cleanHex, 'hex'), `${langTag}-Hex`, lit.offset);
      }
      const cleanB64 = raw.replace(/\s+/g, '');
      if (cleanB64.length >= 20 && cleanB64.length % 4 === 0 && /^[A-Za-z0-9+/]+=*$/.test(cleanB64)) {
        try {
          const dec = Buffer.from(cleanB64, 'base64');
          if (dec.length >= 12) scanDecodedBuf(dec, `${langTag}-Base64`, lit.offset);
        } catch {}
      }
    }

    // Reconstruct Lua string.char(...) & AutoIt/PHP Chr(...) arrays
    const charArrs = text.match(/string\.char\s*\(\s*([0-9,\s]{12,})\s*\)/gi) || [];
    for (const m of charArrs) {
      const nums = (m.match(/\d+/g) || []).map((n) => Number(n)).filter((n) => n >= 0 && n <= 255);
      if (nums.length >= 8) scanDecodedBuf(Buffer.from(nums), `${langTag}-CharArray`, 0);
    }

    const hasLangSink = /\b(base64_decode\s*\(|eval\s*\(|loadstring\s*\(|load\s*\(|execute\s*\(|binarytostring\s*\()/i.test(text);
    if (hasLangSink && findings.length > 0) {
      findings.push({
        id: 'HEUR-SCRIPT-LANG-SINK',
        name: `Heuristic.${langTag}.DynamicDecodeSink`,
        category: 'Script-Obfuscation',
        severity: 'medium',
        score: 20,
        offset: 0,
        source: 'script-ast-decoder',
        description: `Script ${langTag} combina carga codificada com sink dinâmico (base64_decode/eval/loadstring/Execute).`,
      });
    }
  }

  // 2. Python & JavaScript: Lexical String Literal Extraction + Base64 / Hex / fromCharCode Decoding
  if (isPython || isJS) {
    const literals = extractStringLiterals(text, isPython ? 'py' : 'js');

    for (const lit of literals) {
      const raw = lit.value.trim();

      // Check hex string literal (e.g. "4156544553542d..." or "0x41 0x56 ...")
      const cleanHex = raw.replace(/0x/gi, '').replace(/[\s,:\-]/g, '');
      if (cleanHex.length >= 24 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
        scanDecodedBuf(Buffer.from(cleanHex, 'hex'), isJS ? 'JS-HexLiteral' : 'Py-HexLiteral', lit.offset);
      }

      // Check Base64 string literal (e.g. "QVZURVNULU1BUktFUi0...")
      const cleanB64 = raw.replace(/\s+/g, '');
      if (cleanB64.length >= 20 && cleanB64.length % 4 === 0 && /^[A-Za-z0-9+/]+=*$/.test(cleanB64)) {
        try {
          const dec = Buffer.from(cleanB64, 'base64');
          if (dec.length >= 12) {
            scanDecodedBuf(dec, isPython ? 'Py-Base64Literal' : 'JS-Base64Literal', lit.offset);
          }
        } catch {}
      }
    }

    // Reconstruct JS String.fromCharCode(65, 86, ...) & Python bytes([65, 86, ...])
    const charCodeMatches = text.match(/(?:String\.fromCharCode|bytes\s*\(\s*\[)\s*([0-9,\s]{12,})\s*(?:\)|\]\s*\))/g) || [];
    for (const m of charCodeMatches) {
      const nums = (m.match(/\d+/g) || []).map((n) => Number(n)).filter((n) => n >= 0 && n <= 255);
      if (nums.length >= 12) {
        scanDecodedBuf(Buffer.from(nums), 'CharCode-Array', text.indexOf(m));
      }
    }

    // Sink correlation (eval / exec / Function / atob / Buffer.from) — ONLY adds weight when combined with decoded match!
    const hasDecodeSink = /\b(eval\s*\(|exec\s*\(|new\s+Function\s*\(|atob\s*\(|Buffer\.from\s*\(|b64decode\s*\(|fromhex\s*\()/i.test(text);
    if (hasDecodeSink && findings.length > 0) {
      findings.push({
        id: 'HEUR-SCRIPT-DECODE-SINK',
        name: 'Heuristic.Script.DynamicDecodeSink',
        category: 'Script-Obfuscation',
        severity: 'medium',
        score: 20,
        offset: 0,
        source: 'script-ast-decoder',
        description: 'Script decodifica literal ofuscado (Base64/Hex/CharCode) associado a sink dinâmico (eval/exec/Function/atob/Buffer.from).',
      });
    }
  }

  return { findings, crackedArtifacts };
}

// ============================================================================
// 6. RTF Parser ({\rtf1, {} groups, \objdata hex streams & \binN raw streams)
// ============================================================================
function analyzeRTF(buf, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!buf || buf.length < 8) return { rtfInfo: null, findings, crackedArtifacts };
  const head = buf.subarray(0, 6).toString('latin1');
  if (!head.startsWith('{\\rtf')) return { rtfInfo: null, findings, crackedArtifacts };

  const latin = buf.toString('latin1');
  let objDataCount = 0;
  let binStreamCount = 0;
  const seen = new Set();

  const scanBuf = (decoded, label, offset) => {
    if (!decoded || decoded.length < 8 || !patternEngine) return;
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      decoded,
      decoded.length,
      offset,
      (meta, mOff) => {
        if (meta.score < 50) return;
        const key = `${meta.id}:${label}`;
        if (seen.has(key)) return;
        seen.add(key);
        crackedArtifacts.push({ cipher: label, key: 'RTF', offset: mOff, decoded: meta.name, label: meta.name });
        findings.push({
          id: `${meta.id}-RTF`,
          name: `${meta.name} (RTF ${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'rtf-parser',
          description: `[Stream RTF ${label}] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  // Scan raw RTF text too (in case marker is plaintext inside RTF groups)
  scanBuf(buf, 'Raw', 0);

  // 1. Parse \objdata hex streams inside `{ \*\objdata <hex> }`
  const objRegex = /\\objdata\b[\s\r\n]*([0-9a-fA-F\s\r\n]{24,})/g;
  let m;
  while ((m = objRegex.exec(latin)) !== null && objDataCount < 32) {
    objDataCount++;
    const hex = m[1].replace(/\s+/g, '');
    const evenHex = hex.length % 2 === 0 ? hex : hex.slice(0, -1);
    if (evenHex.length >= 16) {
      const dec = Buffer.from(evenHex, 'hex');
      scanBuf(dec, 'objdata-Hex', m.index);
      // Check for embedded MZ/PE inside \objdata
      const mzPos = dec.indexOf(Buffer.from([0x4d, 0x5a]));
      if (mzPos !== -1 && mzPos + 64 < dec.length) {
        const peOff = dec.readUInt32LE(mzPos + 0x3c);
        if (peOff >= 64 && peOff <= 4096 && mzPos + peOff + 4 <= dec.length && dec.readUInt32LE(mzPos + peOff) === 0x00004550) {
          findings.push({
            id: 'RTF-OBJDATA-PE',
            name: 'Exploit.RTF.ObjDataEmbeddedPE',
            category: 'Malicious-Document',
            severity: 'critical',
            score: 85,
            offset: m.index,
            source: 'rtf-parser',
            description: 'Stream \\objdata em documento RTF contém executável Windows MZ/PE embutido.',
          });
        }
      }
    }
  }

  // 2. Parse \binN binary streams (`\bin1234 <N raw bytes>`)
  const binRegex = /\\bin(\d+)\s?/g;
  while ((m = binRegex.exec(latin)) !== null && binStreamCount < 32) {
    const nBytes = Number(m[1]);
    const start = m.index + m[0].length;
    if (nBytes > 0 && nBytes <= 2 * 1024 * 1024 && start + nBytes <= buf.length) {
      binStreamCount++;
      scanBuf(buf.subarray(start, start + nBytes), `bin(${nBytes})`, start);
    }
  }

  return {
    rtfInfo: { isRTF: true, objDataCount, binStreamCount },
    findings,
    crackedArtifacts,
  };
}

// ============================================================================
// 7. Windows LNK (Shell Link) Structural Parser (0x4C, CLSID, LinkFlags, UTF-16LE)
// ============================================================================
const LNK_CLSID = Buffer.from([0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);

function analyzeLNK(buf, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!buf || buf.length < 0x4c) return { lnkInfo: null, findings, crackedArtifacts };
  if (buf.readUInt32LE(0) !== 0x4c) return { lnkInfo: null, findings, crackedArtifacts };
  if (!buf.subarray(4, 20).equals(LNK_CLSID)) return { lnkInfo: null, findings, crackedArtifacts };

  const linkFlags = buf.readUInt32LE(20);
  const hasIdList = Boolean(linkFlags & 0x01);
  const hasLinkInfo = Boolean(linkFlags & 0x02);
  const hasName = Boolean(linkFlags & 0x04);
  const hasRelPath = Boolean(linkFlags & 0x08);
  const hasWorkDir = Boolean(linkFlags & 0x10);
  const hasArguments = Boolean(linkFlags & 0x20);
  const isUnicode = Boolean(linkFlags & 0x80);

  // Extract UTF-16LE strings both structurally (StringData) and across the whole LNK body
  const extractedStrings = [];
  let pos = 0x4c;

  try {
    if (hasIdList && pos + 2 <= buf.length) {
      const idSize = buf.readUInt16LE(pos);
      pos += 2 + idSize;
    }
    if (hasLinkInfo && pos + 4 <= buf.length) {
      const liSize = buf.readUInt32LE(pos);
      if (liSize >= 4) pos += liSize;
    }
    const stringFlags = [
      ['name', hasName],
      ['relativePath', hasRelPath],
      ['workingDir', hasWorkDir],
      ['arguments', hasArguments],
    ];
    for (const [label, present] of stringFlags) {
      if (!present || pos + 2 > buf.length) continue;
      const charCount = buf.readUInt16LE(pos);
      pos += 2;
      const byteLen = isUnicode ? charCount * 2 : charCount;
      if (byteLen > 0 && pos + byteLen <= buf.length) {
        const str = isUnicode
          ? buf.subarray(pos, pos + byteLen).toString('utf16le')
          : buf.subarray(pos, pos + byteLen).toString('latin1');
        extractedStrings.push({ label, value: str, offset: pos });
        pos += byteLen;
      }
    }
  } catch {
    // Fallback below handles malformed/minimal LNKs
  }

  // Fallback: extract printable UTF-16LE runs from offset 0x4C..EOF
  const bodyUtf16 = buf.subarray(0x4c).toString('utf16le');
  const combinedText = [
    ...extractedStrings.map((s) => s.value),
    bodyUtf16.replace(/\0+/g, '\n'),
    buf.subarray(0x4c).toString('latin1'),
  ].join('\n');

  if (patternEngine) {
    const combBuf = Buffer.from(combinedText, 'utf8');
    const seen = new Set();
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      combBuf,
      combBuf.length,
      0x4c,
      (meta, mOff) => {
        if (meta.score < 50 || seen.has(meta.id)) return;
        seen.add(meta.id);
        findings.push({
          id: `${meta.id}-LNK-ARGS`,
          name: `${meta.name} (LNK UTF-16LE)`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'lnk-parser',
          description: `[Extraído dos argumentos/strings UTF-16LE do atalho .LNK] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );

    // Also decode any Base64 / Hex inside LNK arguments
    const b64Tokens = combinedText.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
    for (const tok of b64Tokens) {
      if (tok.length % 4 !== 0) continue;
      try {
        const dec = Buffer.from(tok, 'base64');
        if (dec.length >= 12) {
          const s2 = patternEngine.createSession();
          patternEngine.scanChunk(s2, dec, dec.length, 0x4c, (meta, mOff) => {
            if (meta.score < 50 || seen.has(`${meta.id}:b64`)) return;
            seen.add(`${meta.id}:b64`);
            findings.push({
              id: `${meta.id}-LNK-B64`,
              name: `${meta.name} (LNK Base64)`,
              category: meta.category,
              severity: meta.severity,
              score: meta.score,
              offset: mOff,
              source: 'lnk-parser',
              description: `[Argumento Base64 decodificado no atalho .LNK] ${meta.description}`,
            });
          }, { isScriptOrText: true, isBinary: true });
        }
      } catch {}
    }
  }

  return {
    lnkInfo: {
      isLNK: true,
      linkFlags: `0x${linkFlags.toString(16)}`,
      hasArguments,
      isUnicode,
      extractedStrings: extractedStrings.slice(0, 6),
    },
    findings,
    crackedArtifacts,
  };
}

// ============================================================================
// 8. PNG (after IEND) & JPEG (after FF D9) Tail Carving + Transform Chain
// ============================================================================
function analyzeImageTailCarve(fd, fileSize, magicType, headerSample, tailSample, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (magicType !== 'png' && magicType !== 'jpeg') return { findings, crackedArtifacts };

  // Use full buffer for small images (<= 2MB), or tailSample (last 256KB) for large images
  let scanBuf = tailSample;
  let bufBaseOff = Math.max(0, fileSize - (tailSample ? tailSample.length : 0));
  if (fileSize <= 2 * 1024 * 1024 && fd != null) {
    scanBuf = Buffer.allocUnsafe(fileSize);
    const bytesRead = fs.readSync(fd, scanBuf, 0, fileSize, 0);
    scanBuf = scanBuf.subarray(0, bytesRead);
    bufBaseOff = 0;
  }
  if (!scanBuf || scanBuf.length < 16) return { findings, crackedArtifacts };

  let eofIdx = -1;
  let eofLen = 0;
  if (magicType === 'png') {
    eofIdx = scanBuf.indexOf(Buffer.from([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]));
    eofLen = 8;
  } else {
    // For JPEG, find the EOI (FF D9) that ends the image — if trailing data contains another JPEG or payload,
    // search from offset 2 for the image's EOI marker followed by non-zero trailing bytes
    let firstEoi = scanBuf.indexOf(Buffer.from([0xff, 0xd9]), 2);
    if (firstEoi !== -1 && firstEoi + 2 < scanBuf.length) {
      eofIdx = firstEoi;
      eofLen = 2;
    }
  }

  if (eofIdx === -1 || eofIdx + eofLen >= scanBuf.length) return { findings, crackedArtifacts };

  const carved = scanBuf.subarray(eofIdx + eofLen);
  const carvedOff = bufBaseOff + eofIdx + eofLen;
  if (carved.length < 8) return { findings, crackedArtifacts };

  if (patternEngine) {
    const seen = new Set();
    const scanCarved = (buf, label) => {
      const sess = patternEngine.createSession();
      patternEngine.scanChunk(
        sess,
        buf,
        buf.length,
        carvedOff,
        (meta, mOff) => {
          if (meta.score < 50 || seen.has(`${meta.id}:${label}`)) return;
          seen.add(`${meta.id}:${label}`);
          crackedArtifacts.push({ cipher: label, key: `${magicType.toUpperCase()}-Tail`, offset: mOff, decoded: meta.name, label: meta.name });
          findings.push({
            id: `${meta.id}-IMG-TAIL`,
            name: `${meta.name} (${magicType.toUpperCase()} Overlay Tail / ${label})`,
            category: 'Steganography/Polyglot',
            severity: meta.severity,
            score: meta.score,
            offset: mOff,
            source: 'image-tail-carver',
            description: `[Detectado nos ${carved.length} bytes anexados após o marcador EOF da imagem ${magicType.toUpperCase()}] ${meta.description}`,
          });
        },
        { isScriptOrText: true, isBinary: true }
      );
    };

    // 1. Direct signature match on carved tail
    scanCarved(carved, 'Raw');

    // 2. Text encodings (Base64 / Hex / ROT13) on carved tail
    if (findings.length === 0 && carved.length <= 131072) {
      const dec = runTextEncodingDecoders(carved, patternEngine, carvedOff);
      for (const f of dec.findings) findings.push(f);
      for (const a of dec.crackedArtifacts) crackedArtifacts.push(a);
    }

    // 3. Rolling XOR (seed 0x2B) & 255-key XOR on compact carved tail
    if (findings.length === 0 && carved.length <= 65536) {
      scanCarved(decodeRollingXor(carved, 0x2b, 31, 17, false), 'Rolling-XOR-0x2B');
      if (findings.length === 0) {
        const bf = runBruteForceXorPass(carved, patternEngine, carvedOff, { isScriptOrText: true, isBinary: true });
        for (const f of bf.findings) findings.push(f);
        for (const a of bf.crackedArtifacts) crackedArtifacts.push(a);
      }
    }
  }

  return { findings, crackedArtifacts };
}

// ============================================================================
// 9. Mach-O Header & Load Commands Parser (CF FA ED FE, LC_SEGMENT_64=0x19, LC_MAIN=0x80000028)
// ============================================================================
function parseMachOMetadata(buf) {
  if (!buf || buf.length < 32) return null;
  const magic = buf.readUInt32LE(0);
  const is64LE = magic === 0xfeedfacf; // bytes CF FA ED FE
  const is32LE = magic === 0xfeedface; // bytes CE FA ED FE
  const is64BE = magic === 0xcffaedfe;
  const is32BE = magic === 0xcefaedfe;
  if (!is64LE && !is32LE && !is64BE && !is32BE) return null;

  const is64 = is64LE || is64BE;
  const isLE = is64LE || is32LE;
  const readU32 = (off) => (isLE ? buf.readUInt32LE(off) : buf.readUInt32BE(off));

  const cpuType = readU32(4);
  const fileType = readU32(12);
  const ncmds = Math.min(readU32(16), 128);
  const sizeofcmds = readU32(20);

  let pos = is64 ? 32 : 28;
  const segments = [];
  let hasLcMain = false;

  for (let i = 0; i < ncmds && pos + 8 <= buf.length; i++) {
    const cmd = readU32(pos);
    const cmdsize = readU32(pos + 4);
    if (cmdsize < 8) break;

    if (cmd === 0x19 && pos + 24 <= buf.length) { // LC_SEGMENT_64
      const segName = buf.subarray(pos + 8, pos + 24).toString('ascii').replace(/\0.*$/, '');
      segments.push(segName);
    } else if (cmd === 0x80000028) { // LC_MAIN
      hasLcMain = true;
    }
    pos += cmdsize;
  }

  const ftMap = { 1: 'MH_OBJECT', 2: 'MH_EXECUTE', 6: 'MH_DYLIB', 8: 'MH_BUNDLE' };

  return {
    isMachO: true,
    bits: is64 ? 64 : 32,
    cpuType: `0x${cpuType.toString(16)}`,
    fileType,
    fileTypeLabel: ftMap[fileType] || `0x${fileType.toString(16)}`,
    ncmds,
    sizeofcmds,
    segments,
    hasLcMain,
  };
}

// ============================================================================
// 10. SWF (Adobe Flash) Parser: FWS (uncompressed) & CWS (zlib), Tag Type 12
// ============================================================================
function analyzeSWF(fd, fileSize, headerSample, patternEngine) {
  const findings = [];
  if (!headerSample || headerSample.length < 12) return { swfInfo: null, findings };
  const sig = headerSample.subarray(0, 3).toString('ascii');
  if (sig !== 'FWS' && sig !== 'CWS') return { swfInfo: null, findings };

  const version = headerSample[3];
  const declaredLen = headerSample.readUInt32LE(4);
  let body = null;

  try {
    let fullRaw = headerSample;
    if (fileSize > headerSample.length && fileSize <= 8 * 1024 * 1024 && fd != null) {
      fullRaw = Buffer.allocUnsafe(fileSize);
      const r = fs.readSync(fd, fullRaw, 0, fileSize, 0);
      fullRaw = fullRaw.subarray(0, r);
    }
    if (sig === 'CWS') {
      const inflated = zlib.inflateSync(fullRaw.subarray(8), { maxOutputLength: MAX_DECOMPRESS_BYTES });
      body = Buffer.concat([fullRaw.subarray(0, 8), inflated]);
    } else {
      body = fullRaw;
    }
  } catch {
    return { swfInfo: { isSWF: true, compressed: sig === 'CWS', version, declaredLen }, findings };
  }

  // Parse SWF RECT bit-packed header + FrameRate(2) + FrameCount(2) to walk tags
  let tag12Count = 0;
  let totalTags = 0;
  const seen = new Set();

  const scanSwfBuf = (buf, label, offset) => {
    if (!patternEngine || !buf || buf.length < 4) return;
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      buf,
      buf.length,
      offset,
      (meta, mOff) => {
        if (meta.score < 50 || seen.has(`${meta.id}:${label}`)) return;
        seen.add(`${meta.id}:${label}`);
        findings.push({
          id: `${meta.id}-SWF`,
          name: `${meta.name} (SWF ${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'swf-parser',
          description: `[Conteúdo Flash SWF (${sig} v${version}, ${label})] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  if (body.length > 12) {
    const nbits = body[8] >>> 3;
    const rectBytes = Math.ceil((5 + nbits * 4) / 8);
    let pos = 8 + rectBytes + 4; // skip RECT + FrameRate + FrameCount

    while (pos + 2 <= body.length && totalTags < 512) {
      const codeAndLen = body.readUInt16LE(pos);
      pos += 2;
      const tagType = codeAndLen >>> 6;
      let tagLen = codeAndLen & 0x3f;
      if (tagLen === 0x3f) {
        if (pos + 4 > body.length) break;
        tagLen = body.readUInt32LE(pos);
        pos += 4;
      }
      if (tagType === 0) break; // End tag
      if (pos + tagLen > body.length) break;
      totalTags++;

      if (tagType === 12) { // DoAction / ActionScript / Text tag
        tag12Count++;
        scanSwfBuf(body.subarray(pos, pos + tagLen), 'Tag12', pos);
      }
      pos += tagLen;
    }

    // Also scan full decompressed SWF body
    scanSwfBuf(body.subarray(8), sig, 8);
  }

  return {
    swfInfo: { isSWF: true, compressed: sig === 'CWS', version, declaredLen, totalTags, tag12Count },
    findings,
  };
}

// ============================================================================
// 11. JSON Recursive String Value Scanner (Plaintext + Base64 + Hex)
// ============================================================================
function analyzeJSONValues(fileName, headerSample, patternEngine) {
  const findings = [];
  const crackedArtifacts = [];
  if (!headerSample || headerSample.length < 2 || !patternEngine) return { findings, crackedArtifacts };
  const ext = path.extname(fileName).toLowerCase();
  const trimmed = headerSample.toString('utf8').trim();
  if (ext !== '.json' && !(trimmed.startsWith('{') || trimmed.startsWith('['))) {
    return { findings, crackedArtifacts };
  }

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { findings, crackedArtifacts };
  }

  const strings = [];
  const walk = (node, depth = 0) => {
    if (depth > 20 || strings.length >= 1000) return;
    if (typeof node === 'string') {
      if (node.length >= 12) strings.push(node);
    } else if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
    } else if (node && typeof node === 'object') {
      for (const val of Object.values(node)) walk(val, depth + 1);
    }
  };
  walk(parsed);

  const seen = new Set();
  const scanVal = (buf, label) => {
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      buf,
      buf.length,
      0,
      (meta, mOff) => {
        if (meta.score < 50 || seen.has(`${meta.id}:${label}`)) return;
        seen.add(`${meta.id}:${label}`);
        crackedArtifacts.push({ cipher: label, key: 'JSON-Value', offset: mOff, decoded: meta.name, label: meta.name });
        findings.push({
          id: `${meta.id}-JSON`,
          name: `${meta.name} (JSON ${label})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: mOff,
          source: 'json-parser',
          description: `[Valor string em JSON (${label})] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
  };

  for (const s of strings) {
    const val = s.trim();
    // 1. Plaintext string value
    scanVal(Buffer.from(val, 'utf8'), 'Plaintext');

    // 2. Hex string value
    const cleanHex = val.replace(/0x/gi, '').replace(/[\s,:\-]/g, '');
    if (cleanHex.length >= 24 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
      scanVal(Buffer.from(cleanHex, 'hex'), 'Hex');
    }

    // 3. Base64 string value
    const cleanB64 = val.replace(/\s+/g, '');
    if (cleanB64.length >= 20 && cleanB64.length % 4 === 0 && /^[A-Za-z0-9+/]+=*$/.test(cleanB64)) {
      try {
        const dec = Buffer.from(cleanB64, 'base64');
        if (dec.length >= 12) scanVal(dec, 'Base64');
      } catch {}
    }
  }

  return { findings, crackedArtifacts };
}

module.exports = {
  parseELFMetadata,
  parseMachOMetadata,
  analyzePDFStreams,
  extractDexStringTable,
  detectCompressedBlobMagic,
  analyzeCompressedBlob,
  analyzeScriptFormat,
  analyzeRTF,
  analyzeLNK,
  analyzeImageTailCarve,
  analyzeSWF,
  analyzeJSONValues,
};
