'use strict';

/**
 * AegisGuard extras verification:
 *  1. Threat-intel packs: YARA-lite parser, hash lists, starter pack detection.
 *  2. On-access realtime guard: write -> scan -> quarantine.
 *  3. OEP unpack re-analysis (covered in verify_engine.js test 27).
 *  4. Server endpoints exposing realtime + intel.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const { spawnSync } = require('child_process');
const zlib = require('zlib');

const { SignatureDatabase } = require('../engine/signatures');
const { RealtimeGuard } = require('../engine/realtime');
const { parseYaraFile, loadThreatIntelPacks } = require('../engine/threatIntel');
const { scanFileOnDisk } = require('../engine/scanner');
const { MultiPatternEngine } = require('../engine/ahoCorasick');
const { parseCsv, makeC2Signatures } = require('../engine/feedUpdater');
const { ScanScheduler } = require('../engine/scheduler');
const { X64Emulator } = require('../engine/x64Emulator');
const winIntegration = require('../engine/windowsIntegration');

const TMP = path.join(os.tmpdir(), 'aegis-extras-' + Date.now());
fs.mkdirSync(TMP, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function testYaraAndPacks() {
  const yar = `
rule Test_Mimikatz_Strings {
  meta:
    severity = "critical"
    score = 95
    category = "Test"
    description = "rule de teste"
  strings:
    $a = "sekurlsa::logonpasswords" nocase
    $b = { 6D 69 6D 69 6B 61 74 7A }
    $c = { 4D 5A ?? 90 5? 00 }
    $d = { 4D 5A [2-4] 90 }
    $e = { (DE AD | BE EF) 90 00 }
    $f = { 4D 5A [9-2] 90 }
  condition:
    any of them
}
`;
  const parsed = parseYaraFile(yar, 'TEST');
  assert.strictEqual(parsed.signatures.length, 5, 'text, hex, mask, jump and alternative supported');
  assert.strictEqual(parsed.skipped.length, 1, 'invalid jump [9-2] rejected and reported');
  assert.strictEqual(parsed.signatures[0].caseInsensitive, true);
  assert.strictEqual(parsed.signatures[1].type, 'hex');
  assert.strictEqual(parsed.signatures[2].type, 'hexmask');
  assert.strictEqual(parsed.signatures[2].pattern, '4D 5A ?? 90 5? 00');
  assert.strictEqual(parsed.signatures[3].pattern, '4D 5A [2-4] 90');

  // YARA jumps [n-m] and alternatives (aa|bb)
  const jumpEngine = new MultiPatternEngine();
  jumpEngine.compile(parsed.signatures);
  const jHits = [];
  const jSess = jumpEngine.createSession();
  jumpEngine.scanChunk(
    jSess,
    Buffer.from([0x00, 0x4d, 0x5a, 0x11, 0x22, 0x33, 0x90, 0x00, 0x00]),
    9,
    0,
    (m, off) => jHits.push(`${m.name}@${off}`)
  );
  assert.ok(jHits.some((h) => h.startsWith('Test_Mimikatz_Strings [4]@1')), `jump variant matched: ${jHits}`);
  const jNo = [];
  const jSess2 = jumpEngine.createSession();
  jumpEngine.scanChunk(jSess2, Buffer.from([0x4d, 0x5a, 1, 2, 3, 4, 5, 0x90, 0]), 9, 0, (m, off) => jNo.push(`${m.name}@${off}`));
  assert.ok(!jNo.some((h) => h.includes('[4]')), 'jump outside [2-4] must not match');

  const altHits = [];
  const altSess = jumpEngine.createSession();
  jumpEngine.scanChunk(altSess, Buffer.from([0x90, 0xbe, 0xef, 0x90, 0x00]), 5, 0, (m, off) => altHits.push(`${m.name}@${off}`));
  assert.ok(altHits.some((h) => h.startsWith('Test_Mimikatz_Strings [5]@1')), `alternative matched: ${altHits}`);

  // YARA "all of them": correlated rule fires only after every member string is seen in the session
  const groupYar = `rule Combo_Test {
    meta:
      severity = "critical"
      score = 90
      description = "duas strings juntas"
    strings:
      $a = "FIRST_MARKER_ABC"
      $b = "SECOND_MARKER_XYZ"
    condition:
      all of them
  }`;
  const gp = parseYaraFile(groupYar, 'PACK');
  assert.strictEqual(gp.skipped.length, 0, 'all of them supported');
  const ge = new MultiPatternEngine();
  ge.compile(gp.signatures);
  assert.strictEqual(ge.groupRules.size, 1, 'group compiled');
  const onlyFirst = [];
  const gs1 = ge.createSession();
  ge.scanChunk(gs1, Buffer.from('..FIRST_MARKER_ABC..'), 20, 0, (m, off) => onlyFirst.push(`${m.name}@${off}`));
  assert.strictEqual(onlyFirst.length, 0, 'partial group must not fire');
  const bothHits = [];
  const gs2 = ge.createSession();
  ge.scanChunk(gs2, Buffer.from('FIRST_MARKER_ABC'), 16, 0, (m, off) => bothHits.push(`${m.name}@${off}`));
  ge.scanChunk(gs2, Buffer.from('....SECOND_MARKER_XYZ'), 21, 16, (m, off) => bothHits.push(`${m.name}@${off}`));
  assert.strictEqual(bothHits.length, 1);
  assert.ok(bothHits[0].startsWith('Combo_Test@'), `group fired with rule meta: ${bothHits}`);

  // YARA regex strings + "all of ($a*)" subset + unsupported condition rejected
  const yar2 = `rule Regex_Test {
    strings:
      $a = /FIRST[0-9]{3}MARK/ nocase
      $b = /SECOND_[A-Z]+/
    condition:
      any of them
  }
  rule Subset_All {
    meta:
      severity = "high"
      score = 88
    strings:
      $a1 = "ALPHA_ONE_"
      $a2 = "ALPHA_TWO_"
      $b  = "BETA_ONLY_"
    condition:
      all of ($a*)
  }
  rule Bad_Cond {
    strings:
      $a = "something_long_enough"
    condition:
      $a and filesize < 100
  }`;
  const p2 = parseYaraFile(yar2, 'PACK');
  assert.strictEqual(p2.signatures.length, 4, '2 regex + 2 subset members emitted');
  assert.ok(p2.skipped.some((s) => s.startsWith('Bad_Cond:')), 'unsupported condition skipped');
  const e2 = new MultiPatternEngine();
  e2.compile(p2.signatures);
  assert.strictEqual(e2.regexPatterns.length, 2);
  assert.strictEqual(e2.groupRules.size, 1);
  const rSess = e2.createSession();
  const rHits = [];
  const rBuf = Buffer.from('xxfirst123markyy');
  e2.scanChunk(rSess, rBuf, rBuf.length, 0, (m, off) => rHits.push(`${m.name}@${off}`));
  assert.ok(rHits.some((h) => h.startsWith('Regex_Test [1]@2')), `regex nocase matched: ${rHits}`);
  const rSplit = e2.createSession();
  const rHits2 = [];
  e2.scanChunk(rSplit, Buffer.from('FIRST'), 5, 0, (m, off) => rHits2.push(`${m.name}@${off}`));
  e2.scanChunk(rSplit, Buffer.from('555MARK'), 7, 5, (m, off) => rHits2.push(`${m.name}@${off}`));
  assert.ok(rHits2.some((h) => h.startsWith('Regex_Test [1]@0')), `regex matched across chunk boundary: ${rHits2}`);
  const subSess = e2.createSession();
  const subHits = [];
  e2.scanChunk(subSess, Buffer.from('BETA_ONLY_ ALPHA_ONE_'), 21, 0, (m, off) => subHits.push(`${m.name}@${off}`));
  assert.strictEqual(subHits.length, 0, 'subset a* group must ignore non-selected $b');
  const subSess2 = e2.createSession();
  const subHits2 = [];
  e2.scanChunk(subSess2, Buffer.from('ALPHA_ONE_..ALPHA_TWO_'), 22, 0, (m, off) => subHits2.push(`${m.name}@${off}`));
  assert.strictEqual(subHits2.length, 1);
  assert.ok(subHits2[0].startsWith('Subset_All@'));

  // Masked hex matcher: anchor search, nibble wildcards, chunk boundary carry
  const maskedEngine = new MultiPatternEngine();
  maskedEngine.compile([
    { id: 'M1', name: 'Mask.Test', type: 'hexmask', pattern: '4D 5A ?? 90 5? 00', score: 80, scope: 'binary' },
  ]);
  assert.strictEqual(maskedEngine.maskedPatterns.length, 1);
  const sample = Buffer.concat([
    Buffer.alloc(5, 0xaa),
    Buffer.from([0x4d, 0x5a, 0x11, 0x90, 0x5f, 0x00]),
    Buffer.alloc(10, 0),
  ]);
  const hits = [];
  const sess = maskedEngine.createSession();
  maskedEngine.scanChunk(sess, sample, sample.length, 100, (m, off) => hits.push(off));
  assert.deepStrictEqual(hits, [105], 'masked signature matched at exact offset');

  const split = 8; // split inside the masked pattern
  const sess2 = maskedEngine.createSession();
  const hits2 = [];
  maskedEngine.scanChunk(sess2, sample.subarray(0, split), split, 0, (m, off) => hits2.push(off));
  maskedEngine.scanChunk(sess2, sample.subarray(split), sample.length - split, split, (m, off) => hits2.push(off));
  assert.deepStrictEqual(hits2, [5], 'masked signature matched across chunk boundary');

  const packDir = path.join(TMP, 'intel');
  fs.mkdirSync(packDir, { recursive: true });
  fs.writeFileSync(path.join(packDir, 'test.yar'), yar);
  fs.writeFileSync(
    path.join(packDir, 'list.txt'),
    '# comment\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f,EICAR-listed\n'
  );
  const loaded = loadThreatIntelPacks(packDir);
  assert.strictEqual(loaded.hashes.length, 1);
  assert.strictEqual(loaded.signatures.length, 5);
  assert.strictEqual(loaded.packs.length, 2);

  // Feed parser unit check (Feodo CSV shape)
  const csv = '###\n"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n"2025-12-30","50.16.16.211","443","online","2026-03-12","QakBot"\n';
  const rows = parseCsv(csv);
  assert.strictEqual(rows.length, 1);
  const c2 = makeC2Signatures(rows, 'Feodo');
  assert.strictEqual(c2.length, 1);
  assert.strictEqual(c2[0].pattern, '50.16.16.211');

  const db = new SignatureDatabase();
  const summary = db.getSummary();
  assert.ok(summary.intelSignatures.length >= 20, 'starter pack loaded');
  assert.ok(summary.intelPacks.some((p) => p.file === 'starter_family_strings.json'));

  const samplePath = path.join(TMP, 'mimikatz_test.txt');
  fs.writeFileSync(samplePath, 'bin: sekurlsa::logonpasswords');
  const r = await scanFileOnDisk(samplePath, db, { skipAuditLog: true });
  assert.strictEqual(r.status, 'infected');
  assert.ok(r.findings.some((f) => f.name && f.name.includes('Mimikatz')));
  console.log(`[PASS] 1. Threat-intel packs verified (${summary.intelSignatures.length} intel sigs, ${loaded.packs.length} test packs, Mimikatz hit score ${r.score})`);
}

async function testRealtime() {
  const watchDir = path.join(TMP, 'watch');
  fs.mkdirSync(watchDir, { recursive: true });
  const quarantineDir = path.join(TMP, 'quarantine');
  fs.mkdirSync(quarantineDir, { recursive: true });
  const db = new SignatureDatabase();
  const quarantined = [];
  const fakeStore = {
    getQuarantineDir: () => quarantineDir,
    getSamplesDir: () => path.join(TMP, 'samples'),
    isPathWhitelisted: () => false,
    isHashWhitelisted: () => false,
    async quarantineFile({ filePath, threatName, score, sha256, findings }) {
      const rec = { id: 'Q-TEST', filePath, threatName, score, sha256, findings: findings.length };
      fs.unlinkSync(filePath);
      quarantined.push(rec);
      return rec;
    },
  };

  const events = [];
  const guard = new RealtimeGuard({
    sigDb: db,
    store: fakeStore,
    onEvent: (ev, payload) => events.push({ ev, ...payload }),
    configPath: path.join(TMP, 'realtime.json'),
    persistConfig: false,
  });
  guard.config.paths = [watchDir];
  guard.config.autoQuarantine = true;
  guard.start();
  assert.strictEqual(guard.watchers.size, 1, 'watcher attached to watched dir');

  const target = path.join(watchDir, 'new_download.txt');
  fs.writeFileSync(target, 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*', 'utf8');

  const deadline = Date.now() + 15000;
  while (Date.now() < deadline && quarantined.length === 0) await sleep(150);
  guard.stop();

  assert.strictEqual(quarantined.length, 1, 'on-access quarantine fired');
  assert.strictEqual(fs.existsSync(target), false, 'file removed from watched dir');
  assert.ok(events.some((e) => e.kind === 'threat'), 'threat event emitted');
  console.log('[PASS] 2. On-access realtime guard verified (fs write -> scan -> quarantine)');
}

async function testScheduler() {
  const runs = [];
  const sched = new ScanScheduler({
    onRun: async (reason, cfg) => {
      runs.push({ reason, mode: cfg.mode });
      return { scannedFiles: 2, infectedCount: 1, quarantinedCount: 1 };
    },
    configPath: path.join(TMP, 'schedule.json'),
    persistConfig: false,
    startupDelayMs: 25,
  });
  sched.updateConfig({ enabled: true, scanOnStartup: true, intervalHours: 1, autoQuarantine: true });
  sched.start();
  await sleep(90);
  assert.ok(runs.some((r) => r.reason === 'startup'), 'startup scheduled scan triggered');
  sched.stop();

  const res = await sched.trigger('manual');
  assert.strictEqual(res.ok, true);
  assert.strictEqual(res.scannedFiles, 2);
  assert.strictEqual(sched.getStatus().lastRun.reason, 'manual');
  assert.strictEqual(sched.getStatus().lastRun.ok, true);
  console.log('[PASS] 4. Scheduled protection verified (startup trigger + manual run + lastRun telemetry)');
}

async function testX64Unpack() {
  const imageBase = 0x140000000n;
  const headerSize = 0x400;
  const fileAlign = 0x200;
  const entryRva = 0x2000;
  const marker = 'AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE';
  const plain = Buffer.from(marker, 'ascii');
  const enc = Buffer.from(plain.map((b) => ((b ^ 0x5a) + 0x13) & 0xff));

  const stubHead = [];
  stubHead.push(0x48, 0x83, 0xec, 0x28); // sub rsp, 0x28
  const movRsi = Buffer.alloc(10);
  movRsi[0] = 0x48; movRsi[1] = 0xbe; movRsi.writeBigUInt64LE(imageBase + 0x2080n, 2);
  stubHead.push(...movRsi);
  const movRdi = Buffer.alloc(10);
  movRdi[0] = 0x48; movRdi[1] = 0xbf; movRdi.writeBigUInt64LE(imageBase + 0x1000n, 2);
  stubHead.push(...movRdi);
  const movEcx = Buffer.alloc(5);
  movEcx[0] = 0xb9; movEcx.writeUInt32LE(plain.length, 1);
  stubHead.push(...movEcx);
  const loopStart = stubHead.length;
  stubHead.push(0xac, 0x2c, 0x13, 0x34, 0x5a, 0xaa); // lodsb; sub al,0x13; xor al,0x5a; stosb
  const loopInstr = stubHead.length;
  stubHead.push(0xe2, 0);
  stubHead[loopInstr + 1] = (loopStart - (loopInstr + 2)) & 0xff;
  const jmpInstr = stubHead.length;
  stubHead.push(0xe9, 0, 0, 0, 0);
  const stubSrc = Buffer.from(stubHead);
  const jmpRel = Number(imageBase + 0x1000n - (imageBase + BigInt(entryRva + jmpInstr + 5)));
  stubSrc.writeInt32LE(jmpRel, jmpInstr + 1);

  const stub = Buffer.alloc(0x100, 0x90);
  stubSrc.copy(stub, 0);
  enc.copy(stub, 0x80);

  const buf = Buffer.alloc(headerSize + fileAlign * 2, 0);
  buf[0] = 0x4d; buf[1] = 0x5a;
  buf.writeUInt32LE(0x80, 0x3c);
  buf.writeUInt32LE(0x00004550, 0x80);
  buf.writeUInt16LE(0x8664, 0x84);
  buf.writeUInt16LE(2, 0x86);
  buf.writeUInt32LE(0x65000000, 0x88);
  buf.writeUInt16LE(0xf0, 0x94);
  buf.writeUInt16LE(0x0022, 0x96);
  const o = 0x98;
  buf.writeUInt16LE(0x020b, o + 0);
  buf.writeUInt32LE(0x200, o + 4);
  buf.writeUInt32LE(0x200, o + 8);
  buf.writeUInt32LE(entryRva, o + 16);
  buf.writeBigUInt64LE(imageBase, o + 24);
  buf.writeUInt32LE(0x1000, o + 32);
  buf.writeUInt32LE(fileAlign, o + 36);
  buf.writeUInt16LE(6, o + 40);
  buf.writeUInt32LE(0x2000, o + 56);
  buf.writeUInt32LE(headerSize, o + 60);
  buf.writeUInt16LE(3, o + 68);
  buf.writeUInt32LE(16, o + 108);
  const writeSec = (idx, nm, rva, rawPtr, size, chars) => {
    const b = 0x188 + idx * 40;
    buf.write(nm.slice(0, 8), b, 'ascii');
    buf.writeUInt32LE(size, b + 8);
    buf.writeUInt32LE(rva, b + 12);
    buf.writeUInt32LE(size, b + 16);
    buf.writeUInt32LE(rawPtr, b + 20);
    buf.writeUInt32LE(chars, b + 36);
  };
  writeSec(0, '.text', 0x1000, headerSize, 0x200, 0xe0000020);
  writeSec(1, '.data', 0x2000, headerSize + fileAlign, 0x200, 0xe0000020);
  stub.copy(buf, headerSize + fileAlign);

  const p = path.join(TMP, 'x64_unpacker.exe');
  fs.writeFileSync(p, buf);
  const db = new SignatureDatabase();
  const r = await scanFileOnDisk(p, db, { skipAuditLog: true });
  assert.strictEqual(r.status, 'infected', 'x64 unpacked payload must be detected');
  assert.ok(r.peInfo && r.peInfo.emulatorStats && r.peInfo.emulatorStats.oepReached, 'x64 emulator must reach OEP');
  assert.strictEqual(r.peInfo.emulatorStats.oepAddress, '0x140001000');
  assert.ok((r.findings || []).some((f) => String(f.id).includes('OEP') && String(f.id).includes('SIG-AVTEST-001')), 're-analysis of rebuilt x64 PE must find unpacked marker');
  assert.ok((r.crackedArtifacts || []).some((a) => a.cipher === 'OEP-Image-Dump'), 'x64 OEP image dump artifact present');
  console.log('[PASS] 5. x64 emulator unpack verified (OEP 0x140001000, rebuilt PE re-analysis hit)');
}

async function testX64SseUnpack() {
  const imageBase = 0x140000000n;
  const headerSize = 0x400;
  const fileAlign = 0x200;
  const entryRva = 0x2000;
  const marker = 'AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE';
  const plain = Buffer.from(marker, 'ascii');
  const enc = Buffer.alloc(48, 0x5a); // pad bytes decode to 0x00
  for (let i = 0; i < plain.length; i++) enc[i] = plain[i] ^ 0x5a;

  const stub = Buffer.alloc(0x100, 0x90);
  const code = [];
  const put = (...b) => code.push(...b);
  const patchI32 = (off, val) => {
    code[off] = val & 0xff;
    code[off + 1] = (val >> 8) & 0xff;
    code[off + 2] = (val >> 16) & 0xff;
    code[off + 3] = (val >> 24) & 0xff;
  };
  const leaRip = (regModrm, targetRva) => {
    const instrStart = code.length;
    put(0x48, 0x8d, regModrm, 0, 0, 0, 0);
    const nextVa = imageBase + BigInt(entryRva + instrStart + 7);
    const disp = Number(imageBase + BigInt(targetRva) - nextVa);
    patchI32(instrStart + 3, disp);
  };
  leaRip(0x35, 0x2080); // lea rsi, [rip+enc]
  leaRip(0x3d, 0x1000); // lea rdi, [rip+target]  (target is in .text: VA base+0x1000)
  // movdqa xmm1, [rip+mask] at .data+0xC0
  {
    const instrStart = code.length;
    put(0x66, 0x0f, 0x6f, 0x0d, 0, 0, 0, 0);
    const nextVa = imageBase + BigInt(entryRva + instrStart + 8);
    const disp = Number(imageBase + BigInt(entryRva + 0xc0) - nextVa);
    patchI32(instrStart + 4, disp);
  }
  put(0xb9, 3, 0, 0, 0); // mov ecx, 3
  const loopStart = code.length;
  put(0xf3, 0x0f, 0x6f, 0x06); // movdqu xmm0, [rsi]
  put(0x66, 0x0f, 0xef, 0xc1); // pxor xmm0, xmm1
  put(0xf3, 0x0f, 0x7f, 0x07); // movdqu [rdi], xmm0
  put(0x48, 0x83, 0xc6, 0x10); // add rsi, 16
  put(0x48, 0x83, 0xc7, 0x10); // add rdi, 16
  const loopInstr = code.length;
  put(0xe2, (loopStart - (loopInstr + 2)) & 0xff); // loop loopStart
  const jmpInstr = code.length;
  put(0xe9, 0, 0, 0, 0);
  const codeBuf = Buffer.from(code);
  const jmpRel = Number(imageBase + 0x1000n - (imageBase + BigInt(entryRva + jmpInstr + 5)));
  codeBuf.writeInt32LE(jmpRel, jmpInstr + 1);
  codeBuf.copy(stub, 0);
  enc.copy(stub, 0x80);
  Buffer.alloc(16, 0x5a).copy(stub, 0xc0);

  const buf = Buffer.alloc(headerSize + fileAlign * 2, 0);
  buf[0] = 0x4d; buf[1] = 0x5a;
  buf.writeUInt32LE(0x80, 0x3c);
  buf.writeUInt32LE(0x00004550, 0x80);
  buf.writeUInt16LE(0x8664, 0x84);
  buf.writeUInt16LE(2, 0x86);
  buf.writeUInt32LE(0x65000000, 0x88);
  buf.writeUInt16LE(0xf0, 0x94);
  buf.writeUInt16LE(0x0022, 0x96);
  const o = 0x98;
  buf.writeUInt16LE(0x020b, o + 0);
  buf.writeUInt32LE(0x200, o + 4);
  buf.writeUInt32LE(0x200, o + 8);
  buf.writeUInt32LE(entryRva, o + 16);
  buf.writeBigUInt64LE(imageBase, o + 24);
  buf.writeUInt32LE(0x1000, o + 32);
  buf.writeUInt32LE(fileAlign, o + 36);
  buf.writeUInt16LE(6, o + 40);
  buf.writeUInt32LE(0x2000, o + 56);
  buf.writeUInt32LE(headerSize, o + 60);
  buf.writeUInt16LE(3, o + 68);
  buf.writeUInt32LE(16, o + 108);
  const writeSec = (idx, nm, rva, rawPtr, size, chars) => {
    const b = 0x188 + idx * 40;
    buf.write(nm.slice(0, 8), b, 'ascii');
    buf.writeUInt32LE(size, b + 8);
    buf.writeUInt32LE(rva, b + 12);
    buf.writeUInt32LE(size, b + 16);
    buf.writeUInt32LE(rawPtr, b + 20);
    buf.writeUInt32LE(chars, b + 36);
  };
  writeSec(0, '.text', 0x1000, headerSize, 0x200, 0xe0000020);
  writeSec(1, '.data', 0x2000, headerSize + fileAlign, 0x200, 0xe0000020);
  stub.copy(buf, headerSize + fileAlign);

  const p = path.join(TMP, 'x64_sse_unpacker.exe');
  fs.writeFileSync(p, buf);
  const db = new SignatureDatabase();
  const r = await scanFileOnDisk(p, db, { skipAuditLog: true });
  assert.strictEqual(r.status, 'infected', 'x64 SSE unpacked payload must be detected');
  assert.ok(r.peInfo && r.peInfo.emulatorStats && r.peInfo.emulatorStats.oepReached, 'x64 SSE emulator must reach OEP');
  assert.ok((r.findings || []).some((f) => String(f.id).includes('OEP') && String(f.id).includes('SIG-AVTEST-001')), 'SSE-unpacked marker found in rebuilt PE');
  console.log('[PASS] 6. x64 SSE unpack verified (movdqu/pxor loop -> OEP, marker detected)');
}

async function testX64SyscallsAndSsse3() {
  // Direct NtAllocateVirtualMemory syscall (0x18) through 0F 05
  const code = [];
  const put = (...b) => code.push(...b);
  const movAbs = (rexByte, opcode, val) => {
    put(rexByte, opcode);
    for (let i = 0; i < 8; i++) code.push(Math.floor(val / 2 ** (8 * i)) & 0xff);
  };
  movAbs(0x49, 0xba, 0x100); // mov r10, 0x100 (fake process handle)
  movAbs(0x48, 0xba, 0x140003000); // mov rdx, &BaseAddress
  movAbs(0x49, 0xb9, 0x140004000); // mov r9, &RegionSize
  put(0x41, 0x31, 0xc0); // xor r8d, r8d (ZeroBits = 0)
  put(0xb8, 0x18, 0x00, 0x00, 0x00); // mov eax, 0x18 (NtAllocateVirtualMemory)
  put(0x0f, 0x05); // syscall
  put(0xf4); // hlt

  const emu = new X64Emulator({ maxInstructions: 5000, timeoutMs: 500 });
  emu.mem.loadBuffer(0x140000000, Buffer.from(code), false);
  emu.mem.writeU64(0x140004000, 0x1000);
  const res = emu.run(0x140000000);
  assert.strictEqual(res.apiTrace[0].api, 'NtAllocateVirtualMemory', 'syscall recorded in trace');
  assert.strictEqual(emu.mem.readU64(0x140003000), 0x20000000, 'base address written back');
  assert.strictEqual(emu.mem.readU64(0x140004000), 0x1000, 'region size kept aligned');

  // SSSE3 pshufb through X64Emulator
  const base = 0x140002000;
  const pcode = [];
  const pput = (...b) => pcode.push(...b);
  const patch = (off, val) => {
    pcode[off] = val & 0xff;
    pcode[off + 1] = (val >> 8) & 0xff;
    pcode[off + 2] = (val >> 16) & 0xff;
    pcode[off + 3] = (val >> 24) & 0xff;
  };
  // movdqa xmm0, [rip+src]
  {
    const start = pcode.length;
    pput(0x66, 0x0f, 0x6f, 0x05, 0, 0, 0, 0);
    patch(start + 4, base + 0x200 - (base + start + 8));
  }
  // movdqa xmm1, [rip+ctrl]
  {
    const start = pcode.length;
    pput(0x66, 0x0f, 0x6f, 0x0d, 0, 0, 0, 0);
    patch(start + 4, base + 0x210 - (base + start + 8));
  }
  pput(0x66, 0x0f, 0x38, 0x00, 0xc1); // pshufb xmm0, xmm1
  {
    const start = pcode.length;
    pput(0x66, 0x0f, 0x7f, 0x05, 0, 0, 0, 0); // movdqa [rip+dst], xmm0
    patch(start + 4, base + 0x300 - (base + start + 8));
  }
  pput(0xf4);

  const emu2 = new X64Emulator({ maxInstructions: 5000, timeoutMs: 500 });
  emu2.mem.loadBuffer(base, Buffer.from(pcode), false);
  const src = new Uint8Array(16);
  for (let i = 0; i < 16; i++) src[i] = i + 1;
  const ctrl = new Uint8Array(16);
  for (let i = 0; i < 16; i++) ctrl[i] = 15 - i;
  emu2.mem.write128(base + 0x200, src);
  emu2.mem.write128(base + 0x210, ctrl);
  const res2 = emu2.run(base);
  assert.strictEqual(res2.haltReason, 'hlt_or_int3');
  const out = emu2.mem.read128(base + 0x300);
  assert.deepStrictEqual(Array.from(out), Array.from(src).reverse(), 'pshufb reversed the 16 bytes');

  console.log('[PASS] 7. x64 direct syscall (NtAllocateVirtualMemory) + SSSE3 pshufb verified');
}

async function testCliAndIntegration() {
  const cli = path.join(__dirname, '..', 'scan_cli.js');
  const eicarPath = path.join(TMP, 'cli_eicar.txt');
  const cleanPath = path.join(TMP, 'cli_clean.txt');
  fs.writeFileSync(eicarPath, 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
  fs.writeFileSync(cleanPath, 'arquivo limpo de teste');

  const rInf = spawnSync(process.execPath, [cli, eicarPath, '--json'], { encoding: 'utf8' });
  assert.strictEqual(rInf.status, 2, 'CLI exit code 2 for infected');
  const parsedInf = JSON.parse(rInf.stdout);
  assert.strictEqual(parsedInf.infectedCount, 1);
  assert.ok(parsedInf.results[0].primaryThreat);

  const rClean = spawnSync(process.execPath, [cli, cleanPath, '--json'], { encoding: 'utf8' });
  assert.strictEqual(rClean.status, 0, 'CLI exit code 0 for clean');
  assert.strictEqual(JSON.parse(rClean.stdout).infectedCount, 0);

  const st = winIntegration.getIntegrationStatus();
  assert.ok(st.contextMenu && st.autoStart && st.paths);
  assert.ok(winIntegration.buildFileCommand().includes('scan_cli.js') && winIntegration.buildFileCommand().includes('"%1" --pause'));
  assert.ok(winIntegration.buildDirCommand().includes('"%V" --pause'));
  assert.ok(winIntegration.buildAutoStartCommand().toLowerCase().includes('wscript.exe'));
  console.log('[PASS] 8. CLI scanner (exit codes/JSON) + Windows integration builders verified');
}

function buildDeflatedZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const comp = zlib.deflateRawSync(data);
    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8); // deflate
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);
    const cd = Buffer.alloc(46 + nameBuf.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(8, 10); // deflate
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    nameBuf.copy(cd, 46);
    locals.push(local, comp);
    centrals.push(cd);
    offset += local.length + comp.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, eocd]);
}

async function testSelfExclusion() {
  const db = new SignatureDatabase();
  const selfPack = fs.readFileSync(path.join(__dirname, '..', 'data', 'threat_intel', 'starter_family_strings.json'));
  const cleanZip = path.join(TMP, 'self_pack_own.zip');
  fs.writeFileSync(cleanZip, buildDeflatedZip([
    { name: 'data/threat_intel/starter_family_strings.json', data: selfPack },
  ]));
  const rClean = await scanFileOnDisk(cleanZip, db, { skipAuditLog: true });
  assert.strictEqual(
    rClean.status,
    'clean',
    `Hash-pinned own signature pack inside ZIP must be self-excluded, got: ${JSON.stringify((rClean.findings || []).map((f) => f.name))}`
  );

  // Same entry name, different bytes (EICAR appended) -> hash no longer matches -> must be detected
  const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  const tamperedZip = path.join(TMP, 'self_pack_tampered.zip');
  fs.writeFileSync(tamperedZip, buildDeflatedZip([
    { name: 'data/threat_intel/starter_family_strings.json', data: Buffer.concat([selfPack, Buffer.from(`\n${eicar}`)]) },
  ]));
  const rBad = await scanFileOnDisk(tamperedZip, db, { skipAuditLog: true });
  assert.strictEqual(rBad.status, 'infected', 'tampered entry with same project path must still be detected');
  console.log('[PASS] 9. Hash-pinned self-exclusion verified (own pack skipped, tampered lookalike detected)');
}

async function testServerEndpoints() {
  const { server, realtimeGuard } = require('../server.js');
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const get = (p) =>
    new Promise((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port, path: p }, (res) => {
          let b = '';
          res.on('data', (c) => (b += c));
          res.on('end', () => resolve({ status: res.statusCode, body: b }));
        })
        .on('error', reject);
    });

  const st = await get('/api/status');
  assert.strictEqual(st.status, 200);
  const parsed = JSON.parse(st.body);
  assert.ok(parsed.realtime && typeof parsed.realtime.running === 'boolean');
  assert.ok(parsed.engine.totalSignatures > 90, `compiled signatures=${parsed.engine.totalSignatures}`);
  const rt = await get('/api/realtime');
  assert.strictEqual(rt.status, 200);
  const rules = await get('/api/rules');
  const rulesBody = JSON.parse(rules.body);
  assert.ok(rulesBody.intelPacks.length >= 1, 'intel packs exposed in rules summary');
  const intel = await get('/api/intel');
  assert.strictEqual(intel.status, 200);
  const intelBody = JSON.parse(intel.body);
  assert.ok(Array.isArray(intelBody.packs) && intelBody.packs.length >= 1, 'intel packs endpoint');
  assert.ok(intelBody.counts.intelSignatures >= 20, 'intel counts exposed');
  const schedGet = await get('/api/schedule');
  assert.strictEqual(schedGet.status, 200);
  const schedBody = JSON.parse(schedGet.body);
  assert.ok(schedBody.config && typeof schedBody.config.enabled === 'boolean', 'schedule status exposed');
  const intGet = await get('/api/integration');
  assert.strictEqual(intGet.status, 200);
  const intBody = JSON.parse(intGet.body);
  assert.ok(intBody.contextMenu && typeof intBody.contextMenu.installed === 'boolean', 'integration status exposed');
  assert.ok(!realtimeGuard.getStatus().running, 'guard not auto-started in module mode');
  await new Promise((resolve) => server.close(resolve));
  console.log('[PASS] 3. Server endpoints verified (/api/status, /api/realtime, /api/rules, /api/intel, /api/schedule, /api/integration)');
}

(async () => {
  await testYaraAndPacks();
  await testRealtime();
  await testScheduler();
  await testX64Unpack();
  await testX64SseUnpack();
  await testX64SyscallsAndSsse3();
  await testCliAndIntegration();
  await testSelfExclusion();
  await testServerEndpoints();
  console.log('\nALL REALTIME / INTEL / ENDPOINT EXTRAS PASSED!');
  fs.rmSync(TMP, { recursive: true, force: true });
})().catch((err) => {
  console.error('TEST FAILED:', err);
  fs.rmSync(TMP, { recursive: true, force: true });
  process.exit(1);
});
