'use strict';

/**
 * External Threat-Intel Pack Loader for AegisGuard.
 *
 * Loads signature/hash packs from data/threat_intel:
 *   - .json  : { hashes: [...], signatures: [...] }
 *   - .txt   : one hash per line, optional name after comma (sha256/md5)
 *   - .yar   : YARA-lite subset — rules with exact text strings (ascii / wide / nocase)
 *              and exact hex strings. Wildcards, jumps and multi-rule conditions are
 *              skipped and reported in the pack report instead of being approximated.
 */

const fs = require('fs');
const path = require('path');

const INTEL_DIR = path.join(__dirname, '..', 'data', 'threat_intel');

function normalizeHashEntry(raw, index, packName) {
  const hash = String(raw.hash || '').trim().toLowerCase();
  if (!/^[0-9a-f]{32}$|^[0-9a-f]{64}$/.test(hash)) return null;
  return {
    id: raw.id || `INTEL-${packName}-H${index}`.toUpperCase().replace(/[^A-Z0-9-]/g, '-'),
    name: raw.name || 'ThreatIntel.KnownHash',
    hashType: raw.hashType === 'md5' || hash.length === 32 ? 'md5' : 'sha256',
    hash,
    severity: raw.severity || 'critical',
    score: Number(raw.score) || 100,
    category: raw.category || 'ThreatIntel',
    description: raw.description || `Hash conhecido importado do pacote ${packName}.`,
    pack: packName,
  };
}

function normalizeSigEntry(raw, index, packName, defaults = {}) {
  const pattern = String(raw.pattern || '').trim();
  if (pattern.length < 4) return null;
  const type =
    raw.type === 'hex' ? 'hex'
      : raw.type === 'hexmask' ? 'hexmask'
        : raw.type === 'regex' ? 'regex'
          : 'text';
  let cleanPattern = pattern;
  if (type === 'hex') {
    const clean = pattern.replace(/[\s\-:]/g, '');
    if (clean.length < 4 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  } else if (type === 'hexmask') {
    const trimmed = pattern.replace(/\s+/g, ' ').trim();
    if (trimmed.length < 8 || trimmed.length > 2048) return null;
    if (!isValidHexMaskSyntax(trimmed)) return null;
    cleanPattern = trimmed.toUpperCase();
  } else if (type === 'regex') {
    if (pattern.length < 2 || pattern.length > 512) return null;
    try {
      new RegExp(pattern);
    } catch {
      return null;
    }
  }
  let caseInsensitive = false;
  if (type === 'text' || type === 'regex') {
    caseInsensitive = raw.caseInsensitive === undefined
      ? Boolean(defaults.caseInsensitive)
      : Boolean(raw.caseInsensitive);
  }
  return {
    id: raw.id || `INTEL-${packName}-S${index}`.toUpperCase().replace(/[^A-Z0-9-]/g, '-'),
    name: raw.name || defaults.name || 'ThreatIntel.Pattern',
    type,
    pattern: cleanPattern,
    caseInsensitive,
    severity: raw.severity || defaults.severity || 'high',
    score: Number(raw.score) || Number(defaults.score) || 80,
    category: raw.category || defaults.category || 'ThreatIntel',
    scope: raw.scope || 'any',
    description: raw.description || defaults.description || `Assinatura importada do pacote ${packName}.`,
    pack: packName,
  };
}

function severityToScore(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical') return 100;
  if (s === 'high') return 80;
  if (s === 'medium') return 60;
  if (s === 'low') return 40;
  return 75;
}

function unescapeYaraText(str) {
  return str
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, '\\');
}

function isValidHexMaskSyntax(raw) {
  const s = String(raw || '');
  if (!/^[0-9a-fA-F?\[\]\(\)\|\s-]+$/.test(s)) return false;
  if (!/[?\[\(]/.test(s)) return false;
  // Validate every jump range and parenthesis balance.
  const jumpRe = /\[([^\]]*)\]/g;
  let m;
  while ((m = jumpRe.exec(s)) !== null) {
    const body = m[1].replace(/\s+/g, '');
    const jm = /^(\d{1,3})(?:-(\d{1,3}))?$/.exec(body);
    if (!jm) return false;
    const min = Number(jm[1]);
    const max = jm[2] !== undefined ? Number(jm[2]) : min;
    if (min > max || max > 64) return false;
  }
  let depth = 0;
  for (const ch of s) {
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth < 0) return false;
    }
  }
  return depth === 0;
}

function parseYaraStringsBlock(body) {
  const meta = {};
  const metaMatch = body.match(/meta\s*:([\s\S]*?)(?=\bstrings\s*:|\bcondition\s*:|$)/);
  if (metaMatch) {
    const re = /([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*"|\d+|true|false)/g;
    let m;
    while ((m = re.exec(metaMatch[1])) !== null) {
      let v = m[2];
      if (v.startsWith('"')) v = unescapeYaraText(v.slice(1, -1));
      else if (v === 'true') v = true;
      else if (v === 'false') v = false;
      meta[m[1]] = v;
    }
  }

  const conditionMatch = body.match(/condition\s*:\s*([\s\S]*)$/);
  const condition = conditionMatch ? conditionMatch[1].replace(/\/\/.*$/gm, '').trim() : '';

  const strings = [];
  const skipped = [];
  const stringsStart = body.search(/\bstrings\s*:/);
  if (stringsStart === -1) return { strings, skipped, meta, condition };
  const stringsBody = body.slice(stringsStart + 8, conditionMatch ? stringsStart + 8 + body.slice(stringsStart + 8).search(/condition\s*:/) : body.length);

  const re = /\$([A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*"|\{[^}]*\}|\/(?:[^\/\\\n]|\\.)*\/)([^\n\r]*)/g;
  let m;
  while ((m = re.exec(stringsBody)) !== null) {
    const sid = m[1] || '';
    const literal = m[2];
    const mods = m[3] || '';
    if (literal.startsWith('"')) {
      const text = unescapeYaraText(literal.slice(1, -1));
      if (text.length < 4) continue;
      const isHexEscape = /\\x[0-9a-fA-F]{2}/.test(literal);
      const nocase = /\bnocase\b/.test(mods);
      const wide = /\bwide\b/.test(mods);
      const wantsAscii = /\bascii\b/.test(mods) || !wide;
      if (wantsAscii) {
        // Strings built from \xNN bytes are byte patterns, not UTF-8 text.
        if (isHexEscape) {
          strings.push({
            id: sid,
            type: 'hex',
            pattern: Buffer.from(text, 'latin1').toString('hex').toUpperCase(),
            caseInsensitive: false,
          });
        } else {
          strings.push({ id: sid, type: 'text', pattern: text, caseInsensitive: nocase });
        }
      }
      if (wide) {
        strings.push({ id: sid, type: 'hex', pattern: Buffer.from(text, 'utf16le').toString('hex').toUpperCase(), caseInsensitive: false });
      }
    } else if (literal.startsWith('/')) {
      const inner = literal.slice(1, -1);
      if (inner.length >= 2) {
        strings.push({ id: sid, type: 'regex', pattern: inner, caseInsensitive: /\bnocase\b/.test(mods) });
      } else {
        skipped.push(`regex inválido ignorado: ${literal.slice(0, 40)}`);
      }
    } else {
      const inner = literal.slice(1, -1).trim();
      const clean = inner.replace(/\s+/g, '');
      if (/^[0-9a-fA-F]+$/.test(clean) && clean.length % 2 === 0 && clean.length >= 8) {
        strings.push({ id: sid, type: 'hex', pattern: clean, caseInsensitive: false });
      } else {
        const complex = inner.replace(/\s+/g, ' ').trim();
        if (isValidHexMaskSyntax(inner)) {
          strings.push({ id: sid, type: 'hexmask', pattern: complex.toUpperCase(), caseInsensitive: false });
        } else {
          skipped.push(`hex pattern inválido ignorado: {${inner.slice(0, 40)}}`);
        }
      }
    }
  }
  return { strings, skipped, meta, condition };
}

function parseYaraFile(text, packName) {
  const hashes = [];
  const signatures = [];
  const skipped = [];

  // Brace-balanced rule extraction: "rule name [: tags] { ... }"
  let idx = 0;
  while (idx < text.length) {
    const ruleMatch = /(?:^|\n)\s*(?:private\s+|global\s+)*rule\s+([A-Za-z0-9_]+)[^{]*\{/.exec(text.slice(idx));
    if (!ruleMatch) break;
    const name = ruleMatch[1];
    const openPos = idx + ruleMatch.index + ruleMatch[0].length - 1;
    let depth = 1;
    let pos = openPos + 1;
    while (pos < text.length && depth > 0) {
      const ch = text[pos];
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
      else if (ch === '"') {
        pos++;
        while (pos < text.length && text[pos] !== '"') {
          if (text[pos] === '\\') pos++;
          pos++;
        }
      }
      pos++;
    }
    const body = text.slice(openPos + 1, pos - 1);
    idx = pos;

    const parsed = parseYaraStringsBlock(body);
    const cond = parsed.condition.toLowerCase().replace(/\s+/g, ' ').trim();
    if (parsed.strings.length === 0) {
      if (parsed.skipped.length === 0) skipped.push(`${name}: sem strings suportadas`);
      else skipped.push(...parsed.skipped.map((s) => `${name}: ${s}`));
      continue;
    }

    // Resolve the condition: any/all of them, any/all of ($a, $b*), or empty (legacy -> any).
    let mode = 'any';
    let selected = parsed.strings;
    let condSupported = true;
    const subsetMatch = /^(any|all)\s+of\s*\(([^)]+)\)$/.exec(cond);
    if (/^any\s+of\s+them$/.test(cond) || cond === '') {
      mode = 'any';
    } else if (/^all\s+of\s+them$/.test(cond)) {
      mode = 'all';
    } else if (subsetMatch) {
      mode = subsetMatch[1];
      const tokens = subsetMatch[2].split(/[,\s]+/).map((t) => t.trim()).filter(Boolean);
      const selectors = tokens.filter((t) => t.startsWith('$')).map((t) => t.replace(/^\$/, ''));
      if (selectors.length === 0) {
        condSupported = false;
      } else {
        selected = parsed.strings.filter((s) =>
          selectors.some((sel) => (sel.endsWith('*') ? s.id.startsWith(sel.slice(0, -1)) : s.id === sel))
        );
        if (selected.length === 0) {
          skipped.push(`${name}: condição (${subsetMatch[0]}) não selecionou nenhuma string`);
          continue;
        }
      }
    } else {
      condSupported = false;
    }
    if (!condSupported) {
      skipped.push(`${name}: condição não suportada (${cond.slice(0, 60)})`);
      continue;
    }

    const isAllOf = mode === 'all';
    const severity = String(parsed.meta.severity || 'high').toLowerCase();
    const score = Number(parsed.meta.score) || severityToScore(severity);
    const category = String(parsed.meta.category || parsed.meta.family || 'ThreatIntel');
    const description = String(parsed.meta.description || `Regra YARA ${name} importada de ${packName}.`);
    const groupId = isAllOf ? `${packName}::${name}` : null;
    const groupRule = isAllOf
      ? { name, severity, score, category, description, scope: 'any' }
      : null;
    selected.forEach((s, i) => {
      const entry = normalizeSigEntry(
        {
          type: s.type,
          pattern: s.pattern,
          caseInsensitive: s.caseInsensitive,
          name: `${name}${selected.length > 1 ? ` [${i + 1}]` : ''}`,
          severity,
          score,
          category,
          description,
          scope: isAllOf ? 'any' : (s.type === 'hex' || s.type === 'hexmask' ? 'binary' : 'any'),
        },
        i,
        `${packName}-${name}`
      );
      if (entry) {
        if (isAllOf) {
          entry.groupId = groupId;
          entry.groupSize = selected.length;
          entry.groupRule = groupRule;
        }
        signatures.push(entry);
      } else {
        skipped.push(`${name}: string ${i + 1} inválida (${s.type})`);
      }
    });
    for (const s of parsed.skipped) skipped.push(`${name}: ${s}`);
  }
  return { hashes, signatures, skipped };
}

function parseHashList(text, packName) {
  const hashes = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/#.*$/, '').trim();
    if (!line) continue;
    const [hashPart, ...rest] = line.split(/[,;\t]/);
    const hash = hashPart.trim().toLowerCase();
    const name = rest.join(' ').trim();
    const entry = normalizeHashEntry(
      { hash, name: name || `ThreatIntel.Hash.${i + 1}`, category: 'ThreatIntel' },
      i,
      packName
    );
    if (entry) hashes.push(entry);
  }
  return { hashes, signatures: [], skipped: [] };
}

function loadThreatIntelPacks(intelDir = INTEL_DIR) {
  const result = { hashes: [], signatures: [], packs: [] };
  if (!fs.existsSync(intelDir)) return result;

  const files = fs
    .readdirSync(intelDir)
    .filter((f) => /\.(json|txt|yar|yara)$/i.test(f))
    .sort();

  for (const file of files) {
    const full = path.join(intelDir, file);
    const packName = file.replace(/\.[^.]+$/, '').toUpperCase().replace(/[^A-Z0-9-]/g, '-');
    const report = { file, hashes: 0, signatures: 0, skipped: [] };
    try {
      const text = fs.readFileSync(full, 'utf8');
      const ext = path.extname(file).toLowerCase();
      let parsed;
      if (ext === '.json') {
        const raw = JSON.parse(text);
        parsed = { hashes: [], signatures: [], skipped: [] };
        (Array.isArray(raw.hashes) ? raw.hashes : []).forEach((h, i) => {
          const entry = normalizeHashEntry(h, i, packName);
          if (entry) parsed.hashes.push(entry);
          else parsed.skipped.push(`hash inválido na posição ${i}`);
        });
        (Array.isArray(raw.signatures) ? raw.signatures : []).forEach((s, i) => {
          const entry = normalizeSigEntry(s, i, packName);
          if (entry) parsed.signatures.push(entry);
          else parsed.skipped.push(`assinatura inválida na posição ${i}`);
        });
      } else if (ext === '.txt') {
        parsed = parseHashList(text, packName);
      } else {
        parsed = parseYaraFile(text, packName);
      }
      result.hashes.push(...parsed.hashes);
      result.signatures.push(...parsed.signatures);
      report.hashes = parsed.hashes.length;
      report.signatures = parsed.signatures.length;
      report.skipped = parsed.skipped;
    } catch (err) {
      report.skipped.push(`falha ao ler pacote: ${err.message}`);
    }
    result.packs.push(report);
  }
  return result;
}

module.exports = {
  loadThreatIntelPacks,
  parseYaraFile,
  parseHashList,
  INTEL_DIR,
};
