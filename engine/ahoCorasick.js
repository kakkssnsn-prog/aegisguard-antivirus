'use strict';

/**
 * Hybrid High-Speed Multi-Pattern Engine:
 *   1. Native C++ SIMD Anchor Scanner (Buffer.prototype.indexOf) for ultra-fast
 *      multi-GB/s scanning of up to 128 active signatures, with exact chunk-boundary
 *      carry-over so signatures split across 4MB chunks are ALWAYS caught.
 *   2. Compiled Flat-DFA Aho-Corasick Automaton (strict O(n)) automatically engaged
 *      when huge custom signature sets (>128 rules) are loaded, plus always compiled
 *      for telemetry & deterministic state counting.
 */

const LOWER_TABLE = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  LOWER_TABLE[i] = (i >= 65 && i <= 90) ? (i + 32) : i;
}

function isAsciiLetter(b) {
  return (b >= 65 && b <= 90) || (b >= 97 && b <= 122);
}

/**
 * Pick the highest-selectivity anchor substring (3–4 bytes) with the fewest
 * ASCII letter permutations so native C++ Buffer.indexOf can reject 99.99% of
 * chunks at multi-GB/s SIMD speed.
 */
function buildCaseInsensitiveAnchors(patternBytes) {
  const len = patternBytes.length;
  const anchorLen = Math.min(len, 4);
  let bestPos = 0;
  let bestLetters = 99;

  for (let pos = 0; pos <= len - anchorLen; pos++) {
    let letters = 0;
    for (let k = 0; k < anchorLen; k++) {
      if (isAsciiLetter(patternBytes[pos + k])) letters++;
    }
    if (letters < bestLetters) {
      bestLetters = letters;
      bestPos = pos;
      if (letters === 0) break;
    }
  }

  // If 4-byte window has 4 letters (16 variants), use 3-byte window (max 8 variants)
  const finalLen = bestLetters >= 4 && len >= 3 ? 3 : anchorLen;
  const baseSlice = patternBytes.subarray(bestPos, bestPos + finalLen);

  // Generate all case variants of the small anchor (1 to 8 buffers)
  let variants = [Buffer.alloc(finalLen)];
  for (let i = 0; i < finalLen; i++) {
    const b = baseSlice[i];
    if (isAsciiLetter(b)) {
      const lo = LOWER_TABLE[b];
      const hi = lo - 32;
      const next = [];
      for (const v of variants) {
        const v1 = Buffer.from(v);
        v1[i] = lo;
        const v2 = Buffer.from(v);
        v2[i] = hi;
        next.push(v1, v2);
      }
      variants = next;
    } else {
      for (const v of variants) v[i] = b;
    }
  }

  return {
    anchorOffset: bestPos,
    anchors: variants,
  };
}

class FlatDFA {
  constructor(caseInsensitive = false) {
    this.caseInsensitive = caseInsensitive;
    this.patterns = [];
    this.trans = new Int32Array(256);
    this.outHead = new Int32Array(1).fill(-1);
    this.outPattern = new Int32Array(0);
    this.outNext = new Int32Array(0);
    this.stateCount = 1;
    this.compiled = false;
  }

  compile(entries) {
    const gotoList = [new Int32Array(256).fill(-1)];
    const outputs = [[]];
    this.patterns = [];

    for (let pIdx = 0; pIdx < entries.length; pIdx++) {
      const entry = entries[pIdx];
      const raw = entry.bytes;
      if (!raw || raw.length === 0) continue;

      const patId = this.patterns.length;
      this.patterns.push({
        id: patId,
        meta: entry.meta,
        length: raw.length,
      });

      let state = 0;
      for (let i = 0; i < raw.length; i++) {
        const b = this.caseInsensitive ? LOWER_TABLE[raw[i]] : raw[i];
        let next = gotoList[state][b];
        if (next === -1) {
          next = gotoList.length;
          gotoList[state][b] = next;
          gotoList.push(new Int32Array(256).fill(-1));
          outputs.push([]);
        }
        state = next;
      }
      outputs[state].push(patId);
    }

    const numStates = gotoList.length;
    this.stateCount = numStates;

    const fail = new Int32Array(numStates);
    const trans = new Int32Array(numStates * 256);
    const queue = new Int32Array(numStates);
    let qHead = 0;
    let qTail = 0;

    const rootGoto = gotoList[0];
    for (let c = 0; c < 256; c++) {
      const nxt = rootGoto[c];
      if (nxt !== -1) {
        trans[c] = nxt;
        fail[nxt] = 0;
        queue[qTail++] = nxt;
      } else {
        trans[c] = 0;
      }
    }

    while (qHead < qTail) {
      const u = queue[qHead++];
      const uGoto = gotoList[u];
      const uFail = fail[u];
      const uBase = u * 256;
      const fBase = uFail * 256;

      for (let c = 0; c < 256; c++) {
        const v = uGoto[c];
        if (v !== -1) {
          trans[uBase + c] = v;
          const fv = trans[fBase + c];
          fail[v] = fv;
          if (outputs[fv].length > 0) {
            const dst = outputs[v];
            const src = outputs[fv];
            for (let k = 0; k < src.length; k++) dst.push(src[k]);
          }
          queue[qTail++] = v;
        } else {
          trans[uBase + c] = trans[fBase + c];
        }
      }
    }

    const outHead = new Int32Array(numStates).fill(-1);
    const outPattern = [];
    const outNext = [];

    for (let s = 0; s < numStates; s++) {
      const list = outputs[s];
      for (let k = 0; k < list.length; k++) {
        const idx = outPattern.length;
        outPattern.push(list[k]);
        outNext.push(outHead[s]);
        outHead[s] = idx;
      }
    }

    this.trans = trans;
    this.outHead = outHead;
    this.outPattern = new Int32Array(outPattern);
    this.outNext = new Int32Array(outNext);
    this.compiled = true;
  }

  scanChunk(chunk, length, startState, baseOffset, matchedIds, onMatch) {
    if (!this.compiled || this.patterns.length === 0) return 0;

    const trans = this.trans;
    const outHead = this.outHead;
    const outPattern = this.outPattern;
    const outNext = this.outNext;
    const patterns = this.patterns;
    let state = startState;

    if (this.caseInsensitive) {
      const lower = LOWER_TABLE;
      for (let i = 0; i < length; i++) {
        state = trans[(state << 8) | lower[chunk[i]]];
        let o = outHead[state];
        if (o !== -1) {
          do {
            const pId = outPattern[o];
            if (!matchedIds.has(pId)) {
              matchedIds.add(pId);
              const pat = patterns[pId];
              const matchPos = baseOffset + i - pat.length + 1;
              onMatch(pat.meta, matchPos >= 0 ? matchPos : 0, pat.length);
            }
            o = outNext[o];
          } while (o !== -1);
        }
      }
    } else {
      for (let i = 0; i < length; i++) {
        state = trans[(state << 8) | chunk[i]];
        let o = outHead[state];
        if (o !== -1) {
          do {
            const pId = outPattern[o];
            if (!matchedIds.has(pId)) {
              matchedIds.add(pId);
              const pat = patterns[pId];
              const matchPos = baseOffset + i - pat.length + 1;
              onMatch(pat.meta, matchPos >= 0 ? matchPos : 0, pat.length);
            }
            o = outNext[o];
          } while (o !== -1);
        }
      }
    }

    return state;
  }
}

const MAX_HEX_VARIANTS = 16;
const MAX_HEX_ELEMENTS = 512;
const MAX_HEX_GAP = 64;

function tokenizeHexPattern(str) {
  const s = String(str || '');
  const tokens = [];
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '[') {
      const close = s.indexOf(']', i);
      if (close === -1) return null;
      const body = s.slice(i + 1, close).replace(/\s+/g, '');
      const m = /^(\d{1,3})(?:-(\d{1,3}))?$/.exec(body);
      if (!m) return null;
      const min = Number(m[1]);
      const max = m[2] !== undefined ? Number(m[2]) : min;
      if (min > max || max > MAX_HEX_GAP) return null;
      tokens.push({ t: 'g', min, max });
      i = close + 1;
      continue;
    }
    if (ch === '(') {
      let depth = 1;
      let j = i + 1;
      while (j < s.length && depth > 0) {
        if (s[j] === '(') depth++;
        else if (s[j] === ')') depth--;
        if (depth > 0) j++;
      }
      if (depth !== 0) return null;
      const body = s.slice(i + 1, j);
      const branches = [];
      let cur = '';
      let innerDepth = 0;
      for (let k = 0; k < body.length; k++) {
        const c = body[k];
        if (c === '(') innerDepth++;
        else if (c === ')') innerDepth--;
        if (c === '|' && innerDepth === 0) {
          branches.push(cur);
          cur = '';
        } else {
          cur += c;
        }
      }
      branches.push(cur);
      if (branches.length < 2) return null;
      const parsedBranches = [];
      for (const b of branches) {
        const bt = tokenizeHexPattern(b);
        if (!bt || bt.length === 0) return null;
        parsedBranches.push(bt);
      }
      tokens.push({ t: 'alt', branches: parsedBranches });
      i = j + 1;
      continue;
    }
    const pair = s.slice(i, i + 2);
    if (!/^[0-9a-fA-F?]{2}$/.test(pair)) return null;
    const hi = pair[0] === '?' ? -1 : parseInt(pair[0], 16);
    const lo = pair[1] === '?' ? -1 : parseInt(pair[1], 16);
    if (hi === -1 && lo === -1) {
      tokens.push({ t: 'b', b: 0, m: 0 });
    } else if (lo === -1) {
      tokens.push({ t: 'b', b: hi << 4, m: 0xf0 });
    } else if (hi === -1) {
      tokens.push({ t: 'b', b: lo, m: 0x0f });
    } else {
      tokens.push({ t: 'b', b: (hi << 4) | lo, m: 0xff });
    }
    i += 2;
  }
  return tokens;
}

function expandHexVariants(tokens, limit = MAX_HEX_VARIANTS) {
  let variants = [[]];
  for (const tok of tokens) {
    if (tok.t !== 'alt') {
      for (const v of variants) v.push(tok);
      continue;
    }
    const branchVariants = [];
    for (const branch of tok.branches) {
      const expanded = expandHexVariants(branch, limit);
      if (!expanded || expanded.length === 0) return null;
      branchVariants.push(expanded);
    }
    const next = [];
    for (const v of variants) {
      for (const bv of branchVariants) {
        for (const b of bv) {
          if (next.length >= limit) return null;
          next.push(v.concat(b));
        }
      }
    }
    variants = next;
  }
  return variants;
}

function compileHexTokens(elements) {
  if (!Array.isArray(elements) || elements.length === 0 || elements.length > MAX_HEX_ELEMENTS) return null;
  let minLen = 0;
  let maxLen = 0;
  for (const el of elements) {
    if (el.t === 'b') {
      minLen++;
      maxLen++;
    } else {
      minLen += el.min;
      maxLen += el.max;
    }
  }
  if (minLen < 4 || maxLen > 1024) return null;

  // Longest contiguous fully-literal run becomes the fast-search anchor.
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  for (let i = 0; i <= elements.length; i++) {
    const literal = i < elements.length && elements[i].t === 'b' && elements[i].m === 0xff;
    if (literal && curStart === -1) curStart = i;
    if (!literal && curStart !== -1) {
      const len = i - curStart;
      if (len > bestLen) {
        bestLen = len;
        bestStart = curStart;
      }
      curStart = -1;
    }
  }
  if (bestLen < 2) return null; // no usable anchor -> would degrade into per-byte scan

  const anchorBytes = Buffer.allocUnsafe(bestLen);
  for (let k = 0; k < bestLen; k++) anchorBytes[k] = elements[bestStart + k].b;

  return {
    elements,
    anchorOffset: bestStart,
    anchorElemStart: bestStart,
    anchorLen: bestLen,
    anchorBytes,
    minLen,
    maxLen,
  };
}

function parseHexMaskPatterns(pattern) {
  const tokens = tokenizeHexPattern(pattern);
  if (!tokens || tokens.length === 0) return [];
  const variants = expandHexVariants(tokens);
  if (!variants) return [];
  const out = [];
  for (const v of variants) {
    const compiled = compileHexTokens(v);
    if (compiled) out.push(compiled);
  }
  return out;
}

function matchHexAfter(elements, index, view, pos) {
  let i = index;
  let p = pos;
  while (i < elements.length) {
    const el = elements[i];
    if (el.t === 'b') {
      if (p >= view.length || (view[p] & el.m) !== el.b) return -1;
      p++;
      i++;
    } else {
      for (let len = el.min; len <= el.max; len++) {
        if (p + len > view.length) break;
        const r = matchHexAfter(elements, i + 1, view, p + len);
        if (r !== -1) return r;
      }
      return -1;
    }
  }
  return p;
}

function matchHexBefore(elements, index, view, endPos) {
  let i = index;
  let p = endPos;
  while (i >= 0) {
    const el = elements[i];
    if (el.t === 'b') {
      if (p <= 0) return -1;
      const at = p - 1;
      if ((view[at] & el.m) !== el.b) return -1;
      p = at;
      i--;
    } else {
      for (let len = el.max; len >= el.min; len--) {
        const before = p - len;
        if (before < 0) continue;
        const r = matchHexBefore(elements, i - 1, view, before);
        if (r !== -1) return r;
      }
      return -1;
    }
  }
  return p;
}

function verifyMaskedAt(pat, view, anchorIdx) {
  const els = pat.elements;
  const start = matchHexBefore(els, pat.anchorElemStart - 1, view, anchorIdx);
  if (start === -1) return null;
  const end = matchHexAfter(els, pat.anchorElemStart + pat.anchorLen, view, anchorIdx + pat.anchorLen);
  if (end === -1) return null;
  return { start, end };
}

class MultiPatternEngine {
  constructor() {
    this.exactDFA = new FlatDFA(false);
    this.ciDFA = new FlatDFA(true);
    this.simdPatterns = [];
    this.maskedPatterns = [];
    this.maxPatternLen = 0;
    this.maxMaskedLen = 0;
    this.skippedMasked = [];
    this.regexPatterns = [];
    this.skippedRegex = [];
    this.groupRules = new Map();
    this.signatureCount = 0;
  }

  compile(signatures) {
    const exactEntries = [];
    const ciEntries = [];
    this.simdPatterns = [];
    this.maskedPatterns = [];
    this.regexPatterns = [];
    this.maxPatternLen = 0;
    this.maxMaskedLen = 0;
    this.skippedMasked = [];
    this.skippedRegex = [];
    this.groupRules = new Map();
    const groupCompiled = new Map();
    const groupDeclared = new Map();

    for (const sig of signatures) {
      if (sig.groupId) {
        groupDeclared.set(sig.groupId, sig.groupSize || 1);
        if (!groupCompiled.has(sig.groupId)) groupCompiled.set(sig.groupId, new Set());
      }
      let bytes = null;
      if (sig.type === 'hex') {
        const cleanHex = sig.pattern.replace(/[\s\-:]/g, '');
        if (cleanHex.length >= 4 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
          bytes = Buffer.from(cleanHex, 'hex');
        }
      } else if (sig.type === 'regex') {
        try {
          const regex = new RegExp(sig.pattern, sig.caseInsensitive ? 'gi' : 'g');
          this.regexPatterns.push({
            id: this.regexPatterns.length,
            meta: sig,
            scope: sig.scope || 'any',
            regex,
          });
        } catch {
          this.skippedRegex.push(sig.name || sig.id || 'regex');
        }
        continue;
      } else if (sig.type === 'hexmask') {
        const compiledList = parseHexMaskPatterns(sig.pattern);
        if (compiledList.length === 0) {
          this.skippedMasked.push(sig.name || sig.id || 'hexmask');
          continue;
        }
        for (const parsed of compiledList) {
          this.maskedPatterns.push({
            id: this.maskedPatterns.length,
            meta: sig,
            scope: sig.scope || 'any',
            caseInsensitive: false,
            ...parsed,
          });
          if (parsed.maxLen > this.maxMaskedLen) this.maxMaskedLen = parsed.maxLen;
        }
        continue;
      } else {
        bytes = Buffer.from(sig.pattern, 'utf8');
      }

      if (!bytes || bytes.length === 0) continue;
      if (bytes.length > this.maxPatternLen) this.maxPatternLen = bytes.length;

      const isCI = Boolean(sig.caseInsensitive && sig.type !== 'hex');
      if (isCI) {
        ciEntries.push({ bytes, meta: sig });
        const lowerBytes = Buffer.allocUnsafe(bytes.length);
        for (let i = 0; i < bytes.length; i++) lowerBytes[i] = LOWER_TABLE[bytes[i]];
        const { anchorOffset, anchors } = buildCaseInsensitiveAnchors(bytes);
        this.simdPatterns.push({
          id: this.simdPatterns.length,
          meta: sig,
          scope: sig.scope || 'any',
          caseInsensitive: true,
          bytes: lowerBytes,
          length: bytes.length,
          anchorOffset,
          anchors,
        });
      } else {
        exactEntries.push({ bytes, meta: sig });
        this.simdPatterns.push({
          id: this.simdPatterns.length,
          meta: sig,
          scope: sig.scope || 'any',
          caseInsensitive: false,
          bytes,
          length: bytes.length,
          anchorOffset: 0,
          anchors: [bytes],
        });
      }
    }

    // Finalize correlated groups (YARA "all of them"): only rules whose members all compiled.
    const compiledMembers = new Map();
    for (const pat of this.simdPatterns) {
      const meta = pat.meta;
      if (meta && meta.groupId) {
        if (!compiledMembers.has(meta.groupId)) compiledMembers.set(meta.groupId, new Set());
        compiledMembers.get(meta.groupId).add(meta.id);
      }
    }
    for (const pat of this.maskedPatterns) {
      const meta = pat.meta;
      if (meta && meta.groupId) {
        if (!compiledMembers.has(meta.groupId)) compiledMembers.set(meta.groupId, new Set());
        compiledMembers.get(meta.groupId).add(meta.id);
      }
    }
    for (const pat of this.regexPatterns) {
      const meta = pat.meta;
      if (meta && meta.groupId) {
        if (!compiledMembers.has(meta.groupId)) compiledMembers.set(meta.groupId, new Set());
        compiledMembers.get(meta.groupId).add(meta.id);
      }
    }
    let groupedMemberTotal = 0;
    for (const [groupId, declaredSize] of groupDeclared.entries()) {
      const members = compiledMembers.get(groupId);
      if (!members || members.size !== declaredSize) continue;
      const sample = this.simdPatterns.find((p) => p.meta && p.meta.groupId === groupId) ||
        this.maskedPatterns.find((p) => p.meta && p.meta.groupId === groupId) ||
        this.regexPatterns.find((p) => p.meta && p.meta.groupId === groupId);
      const template = sample.meta.groupRule || {};
      this.groupRules.set(groupId, {
        size: declaredSize,
        meta: {
          id: `GROUP-${groupId}`,
          name: template.name || sample.meta.name || groupId,
          type: 'group',
          severity: template.severity || sample.meta.severity || 'high',
          score: Number(template.score) || Number(sample.meta.score) || 80,
          category: template.category || sample.meta.category || 'ThreatIntel',
          scope: template.scope || 'any',
          description: template.description || 'Regra correlacionada (todas as strings presentes).',
          groupId,
          source: template.source || 'intel',
        },
      });
      groupedMemberTotal += members.size;
    }

    this.exactDFA.compile(exactEntries);
    this.ciDFA.compile(ciEntries);
    this.signatureCount =
      exactEntries.length + ciEntries.length + this.maskedPatterns.length + this.regexPatterns.length - groupedMemberTotal + this.groupRules.size;
  }

  createSession() {
    return {
      exactState: 0,
      ciState: 0,
      exactMatched: new Set(),
      ciMatched: new Set(),
      simdMatched: new Set(),
      maskedMatched: new Set(),
      tailCarry: Buffer.alloc(0),
      tailBaseOffset: 0,
      maskCarry: Buffer.alloc(0),
      maskTailBaseOffset: 0,
      regexCarry: Buffer.alloc(0),
      regexTailBaseOffset: 0,
      regexMatched: new Set(),
      groupHits: new Map(),
      groupFired: new Set(),
    };
  }

  _scanBufferSIMD(session, buf, len, baseOffset, scopeFilter, onMatch) {
    const view = len === buf.length ? buf : buf.subarray(0, len);
    const patterns = this.simdPatterns;
    const matched = session.simdMatched;
    const lower = LOWER_TABLE;

    for (let p = 0; p < patterns.length; p++) {
      const pat = patterns[p];
      if (matched.has(pat.id)) continue;

      // Fast scope pre-filter: skip script-only rules on binary files & binary-only rules on text!
      if (scopeFilter) {
        if (pat.scope === 'script' && !scopeFilter.isScriptOrText) continue;
        if (pat.scope === 'binary' && !scopeFilter.isBinary) continue;
      }

      if (!pat.caseInsensitive) {
        const hitIdx = view.indexOf(pat.bytes);
        if (hitIdx !== -1) {
          matched.add(pat.id);
          onMatch(pat.meta, baseOffset + hitIdx, pat.length);
        }
      } else {
        const anchors = pat.anchors;
        const aOff = pat.anchorOffset;
        const pBytes = pat.bytes;
        const pLen = pat.length;
        let found = false;

        for (let a = 0; a < anchors.length && !found; a++) {
          const anchor = anchors[a];
          let searchFrom = aOff;
          while (searchFrom < len) {
            const idx = view.indexOf(anchor, searchFrom);
            if (idx === -1) break;
            const start = idx - aOff;
            if (start >= 0 && start + pLen <= len) {
              let ok = true;
              for (let k = 0; k < pLen; k++) {
                if (lower[view[start + k]] !== pBytes[k]) {
                  ok = false;
                  break;
                }
              }
              if (ok) {
                matched.add(pat.id);
                onMatch(pat.meta, baseOffset + start, pLen);
                found = true;
                break;
              }
            }
            searchFrom = idx + 1;
          }
        }
      }
    }
  }

  _scanMasked(session, chunk, length, baseOffset, scopeFilter, onMatch) {
    const patterns = this.maskedPatterns;
    if (patterns.length === 0) return;

    let view = length === chunk.length ? chunk : chunk.subarray(0, length);
    let viewBase = baseOffset;
    if (
      session.maskCarry &&
      session.maskCarry.length > 0 &&
      baseOffset === session.maskTailBaseOffset + session.maskCarry.length
    ) {
      view = Buffer.concat([session.maskCarry, view]);
      viewBase = session.maskTailBaseOffset;
    }

    const matched = session.maskedMatched;
    for (let p = 0; p < patterns.length; p++) {
      const pat = patterns[p];
      if (matched.has(pat.id)) continue;
      if (scopeFilter) {
        if (pat.scope === 'script' && !scopeFilter.isScriptOrText) continue;
        if (pat.scope === 'binary' && !scopeFilter.isBinary) continue;
      }

      const anchor = pat.anchorBytes;
      let searchFrom = 0;
      while (searchFrom <= view.length - anchor.length) {
        const idx = view.indexOf(anchor, searchFrom);
        if (idx === -1) break;
        searchFrom = idx + 1;
        const res = verifyMaskedAt(pat, view, idx);
        if (res) {
          matched.add(pat.id);
          onMatch(pat.meta, viewBase + res.start, res.end - res.start);
          break;
        }
      }
    }

    if (this.maxMaskedLen > 1) {
      const keep = Math.min(length, this.maxMaskedLen - 1);
      session.maskCarry = Buffer.from(chunk.subarray(length - keep, length));
      session.maskTailBaseOffset = baseOffset + length - keep;
    }
  }

  _scanRegex(session, chunk, length, baseOffset, scopeFilter, onMatch) {
    const patterns = this.regexPatterns;
    if (patterns.length === 0) return;

    let view = length === chunk.length ? chunk : chunk.subarray(0, length);
    let viewBase = baseOffset;
    if (
      session.regexCarry &&
      session.regexCarry.length > 0 &&
      baseOffset === session.regexTailBaseOffset + session.regexCarry.length
    ) {
      view = Buffer.concat([session.regexCarry, view]);
      viewBase = session.regexTailBaseOffset;
    }

    if (view.length > 0) {
      const text = view.toString('latin1');
      for (let p = 0; p < patterns.length; p++) {
        const pat = patterns[p];
        if (session.regexMatched.has(pat.id)) continue;
        if (scopeFilter) {
          if (pat.scope === 'script' && !scopeFilter.isScriptOrText) continue;
          if (pat.scope === 'binary' && !scopeFilter.isBinary) continue;
        }
        const re = pat.regex;
        re.lastIndex = 0;
        const m = re.exec(text);
        if (m && m[0].length > 0) {
          session.regexMatched.add(pat.id);
          onMatch(pat.meta, viewBase + m.index, m[0].length);
        }
      }
    }

    const keep = Math.min(length, 256);
    if (keep > 0) {
      session.regexCarry = Buffer.from(chunk.subarray(length - keep, length));
      session.regexTailBaseOffset = baseOffset + length - keep;
    }
  }

  scanChunk(session, chunk, length, baseOffset, onMatch, scopeFilter = null) {
    if (length <= 0) return;

    // Group-aware dispatch: YARA "all of them" members only fire once every member is seen in this session.
    const reportMatch = (meta, off, len) => {
      if (!meta || !meta.groupId) {
        onMatch(meta, off, len);
        return;
      }
      const grp = this.groupRules.get(meta.groupId);
      if (!grp) return;
      let set = session.groupHits.get(meta.groupId);
      if (!set) {
        set = new Set();
        session.groupHits.set(meta.groupId, set);
      }
      set.add(meta.id);
      if (set.size >= grp.size && !session.groupFired.has(meta.groupId)) {
        session.groupFired.add(meta.groupId);
        onMatch(grp.meta, off, len);
      }
    };

    // Use ultra-fast native C++ SIMD Anchor engine when <= 128 rules; Flat-DFA for massive rule packs
    if (this.simdPatterns.length <= 128) {
      const overlap = Math.max(0, this.maxPatternLen - 1);

      // 1. Check tiny chunk-boundary overlap window (guaranteed zero missed split signatures!)
      if (overlap > 0 && session.tailCarry.length > 0 && baseOffset === session.tailBaseOffset + session.tailCarry.length) {
        const headLen = Math.min(length, overlap);
        const bridge = Buffer.concat([session.tailCarry, chunk.subarray(0, headLen)]);
        this._scanBufferSIMD(session, bridge, bridge.length, session.tailBaseOffset, scopeFilter, reportMatch);
      }

      // 2. Scan full chunk at native C++ AVX2/SSE2 speed
      this._scanBufferSIMD(session, chunk, length, baseOffset, scopeFilter, reportMatch);

      // 3. Save tiny tail bytes (<128 bytes) for next chunk boundary
      if (overlap > 0) {
        const keep = Math.min(length, overlap);
        session.tailCarry = Buffer.from(chunk.subarray(length - keep, length));
        session.tailBaseOffset = baseOffset + length - keep;
      }
      this._scanMasked(session, chunk, length, baseOffset, scopeFilter, reportMatch);
      this._scanRegex(session, chunk, length, baseOffset, scopeFilter, reportMatch);
      return;
    }

    // Fallback: Strict O(n) Compiled Flat-DFA Aho-Corasick for >128 signatures
    session.exactState = this.exactDFA.scanChunk(
      chunk,
      length,
      session.exactState,
      baseOffset,
      session.exactMatched,
      reportMatch
    );
    session.ciState = this.ciDFA.scanChunk(
      chunk,
      length,
      session.ciState,
      baseOffset,
      session.ciMatched,
      reportMatch
    );
    this._scanMasked(session, chunk, length, baseOffset, scopeFilter, reportMatch);
    this._scanRegex(session, chunk, length, baseOffset, scopeFilter, reportMatch);
  }
}

module.exports = {
  FlatDFA,
  MultiPatternEngine,
  LOWER_TABLE,
};
