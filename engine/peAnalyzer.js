'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  runDifferentialCryptoScan,
  runBruteForceXorPass,
  decodeRollingXor,
  decodeChunkXor,
  decodeCumulativeSum,
  decodeCumulativeXor,
  probeTransposedPE,
  analyzeSectionDataFlow,
  analyzeOpcodes,
  scanHiddenDynamicAPIs,
} = require('./opcodeAnalyzer');
const { emulateBuffer } = require('./x86Emulator');
const { emulatePE64 } = require('./x64Emulator');
const { evaluateApiTraceNGrams, detectAntiAnalysisAndShellcode } = require('./behaviorEngine');

const IMAGE_SCN_MEM_EXECUTE = 0x20000000;
const IMAGE_SCN_MEM_WRITE = 0x80000000;

const PACKER_SECTIONS = new Set([
  'upx0', 'upx1', 'upx2', '.upx', '.vmp0', '.vmp1', '.vmp2',
  '.themida', '.winlice', '.aspack', '.adata', '.mpress1', '.mpress2',
  '.petite', '.enigma1', '.enigma2', '.nsp0', '.nsp1', '.packed',
  'mew', '.yp', '.perplex', '.fsg', '.obsidium', '.crypt', '.enc',
  '.stub', '.shell', '.sc', '.inject', '.boom', '.boom0', '.boom1',
]);

const STANDARD_PE_SECTIONS = new Set([
  '.text', '.rdata', '.data', '.bss', '.idata', '.edata', '.pdata',
  '.xdata', '.rsrc', '.reloc', '.tls', '.debug', '.crt', '.didat',
  '.gfids', '.00cfg', '.mrdata', '.rodata', '.eh_frame', '.init',
  'code', 'data', 'bss', 'idata', 'edata', 'rdata', 'text',
]);

const API_GROUPS = {
  injection: [
    'virtualallocex', 'writeprocessmemory', 'createremotethread', 'createremotethreadex',
    'ntunmapviewofsection', 'zwunmapviewofsection', 'queueuserapc',
    'setthreadcontext', 'ntcreatesection', 'rtlcreateuserthread',
    'ntallocatevirtualmemory', 'ntwritevirtualmemory', 'ntcreatethreadex',
    'ntprotectvirtualmemory', 'openprocess', 'resumethread',
  ],
  memoryExec: [
    'virtualalloc', 'virtualprotect', 'virtualprotectex', 'heapcreate', 'rtlmovememory',
  ],
  keylogger: [
    'setwindowshookexa', 'setwindowshookexw', 'getasynckeystate',
    'getkeystate', 'getkeyboardstate', 'getclipboarddata', 'getforegroundwindow',
  ],
  ratSpy: [
    'capcreatecapturewindowa', 'capcreatecapturewindoww', 'bitblt', 'getdc',
    'keybd_event', 'mouse_event', 'getforegroundwindow',
  ],
  wormSmb: [
    'wnetaddconnection2a', 'wnetaddconnection2w', 'wnetopenenuma', 'wnetopenenumw',
    'netshareenum', 'openscmanagera', 'openscmanagerw', 'createservicea', 'createservicew',
    'startservicea', 'startservicew',
  ],
  rootkitDriver: [
    'obregistercallbacks', 'pssetcreateprocessnotifyroutine', 'pssetcreateprocessnotifyroutineex',
    'pssetloadimagenotifyroutine', 'iocreatedriver', 'mmmapiospace', 'zwquerysysteminformation',
    'keservicedescriptortable',
  ],
  wiperDisk: [
    'deviceiocontrol', 'createfilea', 'createfilew', 'writefile', 'setfilepointer', 'setfilepointerex',
  ],
  antidebug: [
    'isdebuggerpresent', 'checkremotedebuggerpresent',
    'ntqueryinformationprocess', 'ntsetinformationthread',
    'outputdebugstringa', 'outputdebugstringw',
    'heapvalidate', 'rtlqueryheapinformation', 'getadaptersaddresses',
  ],
  ransomwareCrypto: [
    'cryptencrypt', 'cryptgenkey', 'cryptimportkey', 'bcryptencrypt', 'cryptacquirecontexta', 'cryptacquirecontextw',
  ],
  fileEnum: [
    'findfirstfilea', 'findfirstfilew', 'findnextfilea', 'findnextfilew',
  ],
  processExec: [
    'shellexecutea', 'shellexecutew', 'winexec', 'createprocessa', 'createprocessw',
    'createprocessasusera', 'createprocessasuserw',
  ],
  network: [
    'urldownloadtofilea', 'urldownloadtofilew', 'internetopenurla',
    'internetopenurlw', 'winhttpsendrequest', 'wsaconnect', 'internetopena', 'internetopenw',
  ],
  dynamicResolve: [
    'getprocaddress', 'loadlibrarya', 'loadlibraryw', 'loadlibraryexa', 'loadlibraryexw',
    'ldrloaddll', 'ldrgetprocedureaddress', 'getmodulehandlea', 'getmodulehandlew',
  ],
};

function readAt(fd, offset, length) {
  if (offset < 0 || length <= 0) return Buffer.alloc(0);
  const buf = Buffer.allocUnsafe(length);
  const bytesRead = fs.readSync(fd, buf, 0, length, offset);
  return bytesRead === length ? buf : buf.subarray(0, bytesRead);
}

function calcBufferEntropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c > 0) {
      const p = c / len;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(3));
}

/**
 * Trim trailing/leading 0x00 PE alignment padding and compute both trimmed entropy
 * and peak micro-window entropy (128B & 256B windows) to catch tiny encrypted blobs!
 */
function analyzeSectionEntropy(buf) {
  if (!buf || buf.length === 0) {
    return { rawEntropy: 0, trimmedEntropy: 0, trimmedSize: 0, peak128: 0, peak256: 0, maxUnique128: 0 };
  }

  const rawEntropy = calcBufferEntropy(buf);

  // Trim trailing null padding (PE FileAlignment pads sections to 512 bytes)
  let end = buf.length;
  while (end > 0 && buf[end - 1] === 0) end--;
  let start = 0;
  while (start < end && buf[start] === 0) start++;

  const trimmed = buf.subarray(start, end);
  const trimmedSize = trimmed.length;
  const trimmedEntropy = trimmedSize > 0 ? calcBufferEntropy(trimmed) : 0;

  let peak128 = 0;
  let peak256 = 0;
  let maxUnique128 = 0;

  if (trimmedSize >= 128) {
    const step = trimmedSize > 8192 ? 256 : 32;
    const seen = new Uint8Array(256);
    for (let off = 0; off + 128 <= trimmedSize; off += step) {
      const win = trimmed.subarray(off, off + 128);
      const ent = calcBufferEntropy(win);
      if (ent > peak128) peak128 = ent;
      seen.fill(0);
      let uniq = 0;
      for (let k = 0; k < 128; k++) {
        if (!seen[win[k]]) {
          seen[win[k]] = 1;
          uniq++;
        }
      }
      if (uniq > maxUnique128) maxUnique128 = uniq;
    }
  }

  if (trimmedSize >= 256) {
    const step = trimmedSize > 16384 ? 512 : 64;
    for (let off = 0; off + 256 <= trimmedSize; off += step) {
      const ent = calcBufferEntropy(trimmed.subarray(off, off + 256));
      if (ent > peak256) peak256 = ent;
    }
  }

  return { rawEntropy, trimmedEntropy, trimmedSize, peak128, peak256, maxUnique128 };
}

function rvaToOffset(rva, sections) {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      const delta = rva - s.virtualAddress;
      if (delta < s.rawSize) {
        return s.rawPointer + delta;
      }
    }
  }
  return -1;
}

function readCString(fd, offset, maxLen = 128) {
  if (offset < 0) return '';
  const buf = readAt(fd, offset, maxLen);
  let end = 0;
  while (end < buf.length && buf[end] !== 0) end++;
  return buf.subarray(0, end).toString('ascii');
}

function calcZeroRatio(buf) {
  if (!buf || buf.length === 0) return 0;
  let zeros = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0) zeros++;
  }
  return zeros / buf.length;
}

/**
 * Heuristic check: does any executable code section contain an x86 absolute VA
 * or x64 RIP-relative displacement pointing into `targetSec`'s virtual address range?
 */
function isSectionReferencedByCode(targetSec, sections, sectionSamples, imageBaseLo, isPE32Plus) {
  const rvaStart = targetSec.virtualAddress;
  const rvaEnd = rvaStart + Math.max(targetSec.virtualSize, targetSec.rawSize, 1);
  const vaStart = (imageBaseLo + rvaStart) >>> 0;
  const vaEnd = (imageBaseLo + rvaEnd) >>> 0;

  for (let i = 0; i < sections.length; i++) {
    const s = sections[i];
    if (!s.executable) continue;
    const code = sectionSamples[i];
    if (!code || code.length < 4) continue;

    const codeRva = s.virtualAddress;
    const limit = Math.min(code.length - 4, 131072);

    if (isPE32Plus) {
      // Check x64 RIP-relative 32-bit displacements: targetRva = (codeRva + pos + 4) + int32LE
      for (let pos = 0; pos <= limit; pos++) {
        const disp = code.readInt32LE(pos);
        const target = codeRva + pos + 4 + disp;
        if (target >= rvaStart && target < rvaEnd) return true;
      }
    } else {
      // Check x86 32-bit absolute virtual addresses pointing into targetSec
      for (let pos = 0; pos <= limit; pos++) {
        const val = code.readUInt32LE(pos);
        if (val >= vaStart && val < vaEnd) return true;
      }
    }
  }
  return false;
}

function detectEmbeddedPE(buf, baseOffset) {
  // Search for secondary MZ header + valid PE\0\0 signature inside a section or overlay
  let pos = buf.indexOf(Buffer.from([0x4d, 0x5a]));
  while (pos !== -1 && pos + 64 < buf.length) {
    const peOff = buf.readUInt32LE(pos + 0x3c);
    if (peOff >= 64 && peOff <= 4096 && pos + peOff + 4 <= buf.length) {
      if (buf.readUInt32LE(pos + peOff) === 0x00004550) {
        return baseOffset + pos;
      }
    }
    pos = buf.indexOf(Buffer.from([0x4d, 0x5a]), pos + 2);
  }
  return -1;
}

/**
 * Deep Windows PE (EXE / DLL / SYS / SCR) Structural, Opcode, Cryptanalysis & Dynamic-API Analyzer.
 * Uses targeted random-access reads so it stays blazing fast even on multi-GB executables.
 */
function analyzePE(fd, fileSize, patternEngine = null, options = {}) {
  if (fileSize < 64) return null;

  const dos = readAt(fd, 0, 64);
  if (dos.length < 64 || dos[0] !== 0x4d || dos[1] !== 0x5a) return null; // 'MZ'

  const peOffset = dos.readUInt32LE(0x3c);
  if (peOffset < 64 || peOffset + 24 > fileSize) return null;

  const coff = readAt(fd, peOffset, 24);
  if (coff.length < 24 || coff.readUInt32LE(0) !== 0x00004550) return null; // 'PE\0\0'

  const machine = coff.readUInt16LE(4);
  const numberOfSections = Math.min(coff.readUInt16LE(6), 64);
  const timeDateStamp = coff.readUInt32LE(8);
  const sizeOfOptionalHeader = coff.readUInt16LE(20);
  const characteristics = coff.readUInt16LE(22);

  const optOffset = peOffset + 24;
  const opt = readAt(fd, optOffset, Math.min(sizeOfOptionalHeader, 256));
  if (opt.length < 28) return null;

  const magic = opt.readUInt16LE(0);
  const isPE32Plus = magic === 0x20b;
  const isPE32 = magic === 0x10b;
  if (!isPE32 && !isPE32Plus) return null;

  const entryPointRva = opt.readUInt32LE(16);
  const imageBaseLo = isPE32Plus ? (opt.length >= 32 ? opt.readUInt32LE(24) : 0x40000000) : (opt.length >= 32 ? opt.readUInt32LE(28) : 0x00400000);
  let imageBaseFull = imageBaseLo;
  if (isPE32Plus && opt.length >= 32) {
    try {
      imageBaseFull = Number(opt.readBigUInt64LE(24));
    } catch {
      imageBaseFull = imageBaseLo;
    }
  }
  const subsystem = opt.length >= 70 ? opt.readUInt16LE(68) : 0;

  // Data Directories (0=Export, 1=Import, 4=Security, 9=TLS, 14=CLR/.NET)
  const dataDirStart = isPE32Plus ? 112 : 96;
  let importRva = 0, importSize = 0;
  let securityOffset = 0, securitySize = 0;
  let tlsRva = 0, tlsSize = 0;
  let clrRva = 0, clrSize = 0;

  if (opt.length >= dataDirStart + 16) {
    importRva = opt.readUInt32LE(dataDirStart + 8);
    importSize = opt.readUInt32LE(dataDirStart + 12);
  }
  if (opt.length >= dataDirStart + 40) {
    securityOffset = opt.readUInt32LE(dataDirStart + 32);
    securitySize = opt.readUInt32LE(dataDirStart + 36);
  }
  if (opt.length >= dataDirStart + 80) {
    tlsRva = opt.readUInt32LE(dataDirStart + 72);
    tlsSize = opt.readUInt32LE(dataDirStart + 76);
  }
  if (opt.length >= dataDirStart + 120) {
    clrRva = opt.readUInt32LE(dataDirStart + 112);
    clrSize = opt.readUInt32LE(dataDirStart + 116);
  }

  const isDotNet = clrRva > 0 && clrSize > 0;
  const isDll = Boolean(characteristics & 0x2000);
  const hasAuthenticode = securityOffset > 0 && securitySize > 0;

  // Parse Section Table & Sampled Section Buffers
  const secTableOffset = optOffset + sizeOfOptionalHeader;
  const secBuf = readAt(fd, secTableOffset, numberOfSections * 40);
  const sections = [];
  const sectionSamples = [];
  let maxSectionEnd = 0;
  let entryPointSection = null;

  for (let i = 0; i < numberOfSections; i++) {
    const base = i * 40;
    if (base + 40 > secBuf.length) break;

    let rawName = secBuf.subarray(base, base + 8).toString('ascii').replace(/\0.*$/, '').trim();
    if (!rawName) rawName = `<sec_${i}>`;

    const virtualSize = secBuf.readUInt32LE(base + 8);
    const virtualAddress = secBuf.readUInt32LE(base + 12);
    const rawSize = secBuf.readUInt32LE(base + 16);
    const rawPointer = secBuf.readUInt32LE(base + 20);
    const secChars = secBuf.readUInt32LE(base + 36);

    const executable = Boolean(secChars & IMAGE_SCN_MEM_EXECUTE);
    const writable = Boolean(secChars & IMAGE_SCN_MEM_WRITE);

    if (rawPointer + rawSize > maxSectionEnd) {
      maxSectionEnd = rawPointer + rawSize;
    }

    let sample = Buffer.alloc(0);
    if (rawSize > 0 && rawPointer < fileSize) {
      const sampleLen = Math.min(rawSize, 262144, fileSize - rawPointer);
      sample = readAt(fd, rawPointer, sampleLen);
    }

    const entStats = analyzeSectionEntropy(sample);
    const zeroRatio = calcZeroRatio(sample);

    const secObj = {
      index: i,
      name: rawName,
      virtualSize,
      virtualAddress,
      rawSize,
      rawPointer,
      executable,
      writable,
      rwx: executable && writable,
      entropy: entStats.rawEntropy,
      trimmedEntropy: entStats.trimmedEntropy,
      trimmedSize: entStats.trimmedSize,
      zeroRatio: Number(zeroRatio.toFixed(3)),
      peak128: entStats.peak128,
      peak256: entStats.peak256,
      maxUnique128: entStats.maxUnique128,
    };

    const span = Math.max(virtualSize, rawSize);
    if (entryPointRva >= virtualAddress && entryPointRva < virtualAddress + span) {
      entryPointSection = secObj;
    }

    sections.push(secObj);
    sectionSamples.push(sample);
  }

  // Parse Import Table (IAT) + collect exact FirstThunk RVAs for emulator API hooking
  const importedDlls = [];
  const importedApis = [];
  const importedApiSet = new Set();
  const iatBindings = [];

  if (importRva > 0 && importSize > 0) {
    const impOffset = rvaToOffset(importRva, sections);
    if (impOffset > 0 && impOffset < fileSize) {
      const maxDescriptors = 64;
      const descBuf = readAt(fd, impOffset, maxDescriptors * 20);
      for (let i = 0; i < maxDescriptors; i++) {
        const base = i * 20;
        if (base + 20 > descBuf.length) break;
        const origFirstThunk = descBuf.readUInt32LE(base);
        const nameRva = descBuf.readUInt32LE(base + 12);
        const firstThunk = descBuf.readUInt32LE(base + 16);
        if (origFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;

        const dllNameOff = rvaToOffset(nameRva, sections);
        const dllName = readCString(fd, dllNameOff, 64);
        if (dllName) importedDlls.push(dllName);

        const thunkRva = origFirstThunk || firstThunk;
        const thunkOff = rvaToOffset(thunkRva, sections);
        if (thunkOff > 0 && thunkOff < fileSize) {
          const entrySize = isPE32Plus ? 8 : 4;
          const maxThunks = 128;
          const thunkBuf = readAt(fd, thunkOff, maxThunks * entrySize);

          for (let t = 0; t < maxThunks && importedApis.length < 500; t++) {
            const tBase = t * entrySize;
            if (tBase + entrySize > thunkBuf.length) break;

            let isOrdinal = false;
            let nameHintRva = 0;
            if (isPE32Plus) {
              const lo = thunkBuf.readUInt32LE(tBase);
              const hi = thunkBuf.readUInt32LE(tBase + 4);
              if (lo === 0 && hi === 0) break;
              isOrdinal = Boolean(hi & 0x80000000);
              nameHintRva = lo;
            } else {
              const val = thunkBuf.readUInt32LE(tBase);
              if (val === 0) break;
              isOrdinal = Boolean(val & 0x80000000);
              nameHintRva = val & 0x7fffffff;
            }

            if (!isOrdinal && nameHintRva > 0) {
              const fnOff = rvaToOffset(nameHintRva, sections);
              if (fnOff > 0 && fnOff + 2 < fileSize) {
                const fnName = readCString(fd, fnOff + 2, 64);
                if (fnName && /^[\x20-\x7e]+$/.test(fnName)) {
                  importedApis.push(fnName);
                  importedApiSet.add(fnName.toLowerCase());
                  if (!isPE32Plus && firstThunk > 0) {
                    iatBindings.push({ name: fnName, thunkRva: firstThunk + t * 4 });
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  // ---- Evaluate Deep PE Structural, Opcode, Cryptanalysis & Dynamic-API Rules ----
  const findings = [];
  const crackedArtifacts = [];
  const hiddenApisFound = new Set();
  const overlaySize = maxSectionEnd > 0 && fileSize > maxSectionEnd ? fileSize - maxSectionEnd : 0;

  // 1. Structural Signal: Importless PE (IMAGE_DIRECTORY_ENTRY_IMPORT RVA == 0 || Size == 0 in CUI/GUI executable)
  //    Anti-FP: Do NOT flag minimal clean importless PEs (like formats4_clean/*.exe) standalone!
  //    We evaluate HEUR-PE-IMPORTLESS at the end ONLY if combined with PEB-walk, API hashing, syscalls,
  //    unpacker/dirty-page emulation, TLS, or another malicious indicator.
  const isResourceOnly = sections.length === 1 && sections[0].name.toLowerCase() === '.rsrc';
  const isCuiOrGui = subsystem === 2 || subsystem === 3;
  const noImportDirectory = importRva === 0 || importSize === 0;
  const isImportlessExec = !isDotNet && !isResourceOnly && !hasAuthenticode && (noImportDirectory || importedDlls.length === 0 || importedApis.length === 0) && (isCuiOrGui || entryPointRva > 0);

  // 2. Packer / Obfuscator Section Names (signal only — NEVER flag on section name alone!)
  const packerHits = sections.filter((s) => PACKER_SECTIONS.has(s.name.toLowerCase()));

  // 3. RWX Sections (Writable + Executable — tracked as signal; only scored if paired with unpacker/other findings)
  const rwxSections = sections.filter((s) => s.rwx);

  // 4 & 5. Strict Real-Packer Detection (anti-FP):
  //    NEVER flag solely on section name (UPX0/UPX1) or high entropy alone!
  //    Require: high entropy (> 7.0) AND VirtualSize > RawSize * 2 (or RawSize == 0 expansion)
  //    AND real unpacker APIs (VirtualAlloc/VirtualProtect/RtlDecompressBuffer/memcpy/RtlMoveMemory)
  //    AND (minimal IAT <= 24 OR EntryPoint in high-entropy/packed section).
  const UNPACKER_APIS = [
    'virtualalloc', 'virtualallocex', 'virtualprotect', 'virtualprotectex',
    'rtldecompressbuffer', 'lzntdecompress', 'rtlmovememory', 'memcpy',
  ];
  const hasUnpackerIatApi = UNPACKER_APIS.some((api) => importedApiSet.has(api));
  let hasUnpackerStubString = false;
  if (!hasUnpackerIatApi) {
    for (let i = 0; i < sections.length; i++) {
      if (!sections[i].executable && sections[i] !== entryPointSection) continue;
      const sampleStr = (sectionSamples[i] || Buffer.alloc(0)).toString('latin1').toLowerCase();
      if (UNPACKER_APIS.some((api) => sampleStr.includes(api))) {
        hasUnpackerStubString = true;
        break;
      }
    }
  }
  const hasUnpackerApi = hasUnpackerIatApi || hasUnpackerStubString;

  if (!hasAuthenticode) {
    const highEntSection = sections.find((s) => {
      const lname = s.name.toLowerCase();
      if (lname === '.rsrc' || lname === '.reloc') return false;
      return (s.trimmedSize >= 256 && (s.trimmedEntropy >= 7.0 || s.entropy >= 7.0)) || s.peak256 >= 7.05;
    });
    const expandedSection = sections.find(
      (s) => s.virtualSize >= 1024 && (s.rawSize === 0 || s.virtualSize > s.rawSize * 2)
    );
    const epInHighEntOrPacked = Boolean(
      entryPointSection &&
      (entryPointSection.trimmedEntropy >= 7.0 ||
        entryPointSection.entropy >= 7.0 ||
        entryPointSection.peak256 >= 7.05 ||
        entryPointSection.rwx ||
        (packerHits.length > 0 && entryPointSection.index === sections.length - 1))
    );

    if (highEntSection && expandedSection && hasUnpackerApi && (importedApis.length <= 24 || epInHighEntOrPacked)) {
      findings.push({
        id: 'HEUR-PE-REAL-PACKER',
        name: `Heuristic.PE.PackedExecutable (${highEntSection.name})`,
        category: 'Packer/Obfuscation',
        severity: 'high',
        score: 85,
        offset: highEntSection.rawPointer,
        description: `Empacotador real confirmado: alta entropia (${(highEntSection.trimmedEntropy || highEntSection.entropy || highEntSection.peak256).toFixed(2)}/8 em "${highEntSection.name}"), expansão VirtualSize (${expandedSection.virtualSize} vs RawSize ${expandedSection.rawSize} B) e stub/API de descompressão/alocação (VirtualAlloc/VirtualProtect/memcpy).`,
      });
    } else if (hasUnpackerApi && importedApis.length <= 8) {
      // Compact encrypted stub (e.g. 2KB binary with VirtualAlloc + high-entropy 256B blob + minimal IAT)
      for (const s of sections) {
        const lname = s.name.toLowerCase();
        if (lname === '.rsrc' || lname === '.reloc') continue;
        const isEncryptedMicro256 = s.peak256 >= 7.05;
        const isEncryptedMicro128 = s.trimmedSize >= 128 && s.peak128 >= 6.52 && s.maxUnique128 >= 96;
        if (isEncryptedMicro256 || isEncryptedMicro128) {
          const val = isEncryptedMicro256
            ? `${s.peak256.toFixed(2)}/8 (bloco 256B)`
            : `${s.peak128.toFixed(2)}/7 (bloco 128B, ${s.maxUnique128} bytes únicos)`;
          findings.push({
            id: 'HEUR-PE-MICRO-ENCRYPTED',
            name: `Heuristic.PE.EncryptedPayloadBlob (${s.name})`,
            category: 'Encryption/Crypter',
            severity: 'high',
            score: 55,
            offset: s.rawPointer,
            description: `Bloco criptografado de alta entropia em "${s.name}" (${val}) combinado com API de alocação/desempacotamento e IAT minimalista (${importedApis.length} APIs).`,
          });
          break;
        }
      }
    }
  }

  // 6. TLS Callbacks (Pre-EntryPoint Execution)
  if (tlsRva > 0 && tlsSize > 0 && !hasAuthenticode) {
    findings.push({
      id: 'HEUR-PE-TLS',
      name: 'Heuristic.PE.TLSCallback',
      category: 'Anti-Analysis',
      severity: 'medium',
      score: 30,
      offset: tlsRva,
      description: 'Diretório TLS presente em binário não assinado — callbacks TLS executam código antes do EntryPoint principal (técnica anti-análise/evasão).',
    });
  }

  // 7. Anomalous EntryPoint Section (ONLY when pointing to non-executable or explicit data/resource section)
  if (!hasAuthenticode && entryPointSection && sections.length >= 2) {
    const epName = entryPointSection.name.toLowerCase();
    const isNonExecEp = !entryPointSection.executable || epName === '.data' || epName === '.rdata' || epName === '.rsrc';
    if (isNonExecEp) {
      findings.push({
        id: 'HEUR-PE-EP-ANOMALY',
        name: `Heuristic.PE.AnomalousEntryPoint (${entryPointSection.name})`,
        category: 'Packer/Infector',
        severity: 'high',
        score: 45,
        offset: entryPointSection.rawPointer,
        description: `Ponto de entrada (EntryPoint 0x${entryPointRva.toString(16)}) aponta para seção não-executável/de dados "${entryPointSection.name}".`,
      });
    }
  }

  // 8. Static Import Table (IAT) API Behavioral Groups
  const matchedGroups = {};
  for (const [group, apis] of Object.entries(API_GROUPS)) {
    const hits = apis.filter((a) => importedApiSet.has(a));
    if (hits.length > 0) matchedGroups[group] = hits;
  }

  if ((matchedGroups.injection || []).length >= 2) {
    findings.push({
      id: 'HEUR-PE-INJECT',
      name: 'Heuristic.PE.ProcessInjection',
      category: 'Process-Injection',
      severity: 'critical',
      score: 65,
      offset: importRva,
      description: `Combinação de APIs de injeção de processos detectada na tabela de importações: ${matchedGroups.injection.join(', ')}.`,
    });
  }

  if ((matchedGroups.keylogger || []).length >= 2) {
    findings.push({
      id: 'HEUR-PE-KEYLOG',
      name: 'Heuristic.PE.KeyloggerBehavior',
      category: 'Spyware',
      severity: 'high',
      score: 55,
      offset: importRva,
      description: `APIs típicas de captura de teclas/área de transferência detectadas: ${matchedGroups.keylogger.join(', ')}.`,
    });
  }

  if (matchedGroups.ransomwareCrypto && matchedGroups.fileEnum && !hasAuthenticode) {
    findings.push({
      id: 'HEUR-PE-RANSOM-API',
      name: 'Heuristic.PE.CryptoFileEnum',
      category: 'Ransomware-Behavior',
      severity: 'high',
      score: 50,
      offset: importRva,
      description: `Executável não assinado combina enumeração de arquivos (${matchedGroups.fileEnum[0]}) com criptografia nativa (${matchedGroups.ransomwareCrypto[0]}).`,
    });
  }

  // Anti-debug IAT APIs are NOT flagged standalone (to avoid FPs on legit debug/telemetry code).
  // They are combined with CPUID/RDTSC/PEB-walk/VM signals in detectAntiAnalysisAndShellcode() below.

  if (matchedGroups.network && matchedGroups.processExec && !hasAuthenticode) {
    findings.push({
      id: 'HEUR-PE-DROPPER-API',
      name: 'Heuristic.PE.NetworkDropper',
      category: 'Downloader',
      severity: 'high',
      score: 45,
      offset: importRva,
      description: `Combina download de rede (${matchedGroups.network[0]}) com execução de processo (${matchedGroups.processExec[0]}) sem assinatura digital.`,
    });
  }

  // RAT / Spyware Surveillance APIs (Webcam capture or Screen + Keylogger combo)
  const ratHits = matchedGroups.ratSpy || [];
  if (!hasAuthenticode && (ratHits.includes('capcreatecapturewindowa') || ratHits.includes('capcreatecapturewindoww'))) {
    findings.push({
      id: 'HEUR-PE-RAT-WEBCAM',
      name: 'Trojan.RAT.WebcamSpyware',
      category: 'RAT/Spyware',
      severity: 'high',
      score: 60,
      offset: importRva,
      description: 'Executável não assinado importa API de captura de webcam (capCreateCaptureWindow) — padrão típico de RATs/spyware.',
    });
  } else if (!hasAuthenticode && ratHits.includes('bitblt') && ratHits.includes('getdc') && (matchedGroups.keylogger || []).length >= 1) {
    findings.push({
      id: 'HEUR-PE-RAT-SCREENSPY',
      name: 'Heuristic.RAT.ScreenAndKeySpy',
      category: 'RAT/Spyware',
      severity: 'high',
      score: 55,
      offset: importRva,
      description: 'Combina captura de tela (BitBlt + GetDC) com monitoramento de teclas/janelas sem assinatura digital.',
    });
  }

  // Worm / SMB Lateral Movement APIs (Network share enumeration + remote service creation)
  const wormHits = matchedGroups.wormSmb || [];
  const hasNetShare = wormHits.some((a) => a.startsWith('wnet') || a === 'netshareenum');
  const hasRemoteSvc = wormHits.some((a) => a.startsWith('openscmanager') || a.startsWith('createservice'));
  if (!hasAuthenticode && hasNetShare && hasRemoteSvc) {
    findings.push({
      id: 'HEUR-PE-WORM-LATERAL',
      name: 'Worm.SMB.LateralMovementAPIs',
      category: 'Worm',
      severity: 'high',
      score: 65,
      offset: importRva,
      description: `Combina enumeração/conexão de compartilhamentos de rede com criação remota de serviços (${wormHits.slice(0, 4).join(', ')}) — padrão típico de worms SMB.`,
    });
  }

  // Kernel-Mode Rootkit Driver (.sys unsigned with kernel hooking / physical memory mapping APIs)
  const rkHits = matchedGroups.rootkitDriver || [];
  if (!hasAuthenticode && (subsystem === 1 || rkHits.length >= 2)) {
    if (rkHits.length >= 1) {
      findings.push({
        id: 'HEUR-PE-KERNEL-ROOTKIT',
        name: `Rootkit.Windows.UnsignedKernelDriver (${rkHits[0]})`,
        category: 'Rootkit',
        severity: 'critical',
        score: rkHits.length >= 2 ? 85 : 65,
        offset: importRva,
        description: `Driver/binário kernel não assinado utiliza APIs privilegiadas de hooking ou mapeamento físico (${rkHits.join(', ')}).`,
      });
    }
  }

  // Dynamic API Resolution Evasion:
  // Rule A: Import table contains GetProcAddress and almost nothing else (<= 8 APIs, even without LoadLibrary!)
  // Rule B: Import table contains GetProcAddress + LoadLibrary/GetModuleHandle with minimal IAT (<= 16 APIs)
  const hasGetProc = importedApiSet.has('getprocaddress') || importedApiSet.has('ldrgetprocedureaddress');
  const hasLoadLib =
    importedApiSet.has('loadlibrarya') ||
    importedApiSet.has('loadlibraryw') ||
    importedApiSet.has('loadlibraryexa') ||
    importedApiSet.has('loadlibraryexw') ||
    importedApiSet.has('getmodulehandlea') ||
    importedApiSet.has('getmodulehandlew') ||
    importedApiSet.has('ldrloaddll');

  if (!hasAuthenticode && hasGetProc && (importedApis.length <= 8 || (hasLoadLib && importedApis.length <= 16))) {
    findings.push({
      id: 'HEUR-PE-DYNAMIC-RESOLVE',
      name: 'Heuristic.PE.DynamicAPIResolution',
      category: 'API-Hiding',
      severity: 'high',
      score: 65,
      offset: importRva,
      description: `Tabela de importações minimalista (${importedApis.length} API${importedApis.length === 1 ? '' : 's'} estática${importedApis.length === 1 ? '' : 's'}) centrada em GetProcAddress${hasLoadLib ? ' + LoadLibrary/GetModuleHandle' : ''} — padrão clássico de resolução dinâmica de APIs para ocultar chamadas maliciosas.`,
    });
  }

  // 9. Deep Section Scan: Opcode Analysis + 1-Pass Differential XOR/ROT Cracking + Hidden Dynamic APIs + Embedded PE
  const opcodeContext = { hasAuthenticode, importedApiCount: importedApis.length, hasUnpackerApi };
  let cryptoBudget = 1024 * 1024; // Max 1 MB total deep cryptanalysis per PE for instant performance
  const hiddenGroupTotals = {};
  const peEncoderSignals = [];
  let passedIatAntiDebug = false;
  const hasSuspiciousBehavior = Boolean(
    (matchedGroups.injection || []).length >= 2 ||
    (matchedGroups.keylogger || []).length >= 2 ||
    (matchedGroups.ransomwareCrypto && matchedGroups.fileEnum) ||
    (matchedGroups.network && matchedGroups.processExec) ||
    rwxSections.length > 0 ||
    noImportDirectory ||
    (importedApis.length === 0 && !isDotNet) ||
    findings.some((f) => f.score >= 50)
  );

  for (let i = 0; i < sections.length; i++) {
    const s = sections[i];
    const sample = sectionSamples[i];
    if (!sample || sample.length < 16) continue;

    // A) Opcode, Shellcode & Anti-Analysis (requires >= 3 distinct anti-analysis signals or suspicious behavior;
    //    encoder stubs trigger x86 emulation rather than flagging on opcode pattern alone)
    if (s.executable) {
      const opRes = analyzeOpcodes(sample, s.rawPointer, opcodeContext);
      for (const f of opRes.findings) findings.push(f);
      const aaRes = detectAntiAnalysisAndShellcode(sample, s.rawPointer, !hasAuthenticode, {
        antidebugApis: passedIatAntiDebug ? [] : (matchedGroups.antidebug || []),
        hasSuspiciousBehavior: hasSuspiciousBehavior || opRes.findings.length > 0,
      });
      passedIatAntiDebug = true;
      for (const f of aaRes.findings) findings.push(f);
      for (const es of aaRes.encoderSignals) peEncoderSignals.push(es);
    }

    // B) XOR 0x01..0xFF Pre-Pass + Differential XOR/ROT Cryptanalysis
    if (!hasAuthenticode && cryptoBudget > 0 && s.name.toLowerCase() !== '.reloc') {
      const sliceForCrypto = sample.length > cryptoBudget ? sample.subarray(0, cryptoBudget) : sample;
      cryptoBudget -= sliceForCrypto.length;

      // Full 255-key brute-force XOR pre-pass running the entire Aho-Corasick / SIMD engine on compact sections (<= 32KB)
      if (patternEngine && sliceForCrypto.length <= 32768) {
        const bfRes = runBruteForceXorPass(sliceForCrypto, patternEngine, s.rawPointer, { isScriptOrText: false, isBinary: true });
        for (const f of bfRes.findings) findings.push(f);
        for (const a of bfRes.crackedArtifacts) crackedArtifacts.push(a);
      }

      // 1-pass Differential Cryptanalysis (all 255 XOR + 255 ADD/ROT keys for any size up to 1MB)
      const cryptoRes = runDifferentialCryptoScan(sliceForCrypto, s.rawPointer);
      for (const f of cryptoRes.findings) findings.push(f);
      for (const a of cryptoRes.crackedArtifacts) crackedArtifacts.push(a);
    }

    // C) Hidden Dynamic API Strings (ASCII & UTF-16LE absent from static IAT!)
    if (!hasAuthenticode && s.name.toLowerCase() !== '.reloc') {
      const hid = scanHiddenDynamicAPIs(sample, importedApiSet, s.rawPointer);
      for (const api of hid.allHidden) hiddenApisFound.add(api);
      for (const [grp, list] of Object.entries(hid.hitsByGroup)) {
        if (!hiddenGroupTotals[grp]) hiddenGroupTotals[grp] = [];
        hiddenGroupTotals[grp].push(...list);
      }
    }

    // D) Embedded secondary PE executable inside non-code section (.rsrc, .data, .rdata)
    if (!hasAuthenticode && !s.executable && sample.length >= 128) {
      const embOff = detectEmbeddedPE(sample, s.rawPointer);
      if (embOff !== -1) {
        findings.push({
          id: 'HEUR-PE-EMBEDDED-PE',
          name: `Heuristic.PE.EmbeddedExecutable (${s.name})`,
          category: 'Dropper/Crypter',
          severity: 'high',
          score: 55,
          offset: embOff,
          description: `Segundo executável Windows (cabeçalho MZ + PE) encontrado embutido dentro da seção "${s.name}" — padrão típico de droppers e crypters.`,
        });
      }
    }

    // E0) Decoupled Bit/Byte Transposition Probe on EVERY READ|WRITE section > 512 bytes:
    //     Runs unconditionally (independent of whether code reads the section, entropy, or checksum loops!).
    //     When MZ + coherent e_lfanew + PE\0\0 is recovered, re-feeds the decoded buffer into the full pipeline!
    const secLower = s.name.toLowerCase();
    const skipMetaSec =
      secLower === '.rsrc' || secLower === '.reloc' || secLower === '.idata' ||
      secLower === '.edata' || secLower === '.pdata' || secLower === '.xdata' ||
      secLower === '.debug' || secLower === '.tls' || secLower === '.00cfg' ||
      secLower === '.gfids' || secLower === '.crt' || secLower === '.didat';

    let rwTransposedHit = false;
    if (!hasAuthenticode && s.writable && !s.executable && !skipMetaSec && s.rawSize > 512 && s.rawSize <= 262144 && s.trimmedSize >= 64) {
      const rwBuf = s.rawSize > sample.length && s.rawPointer < fileSize
        ? readAt(fd, s.rawPointer, Math.min(s.rawSize, 262144, fileSize - s.rawPointer))
        : sample;

      const transHit = probeTransposedPE(rwBuf, s.rawPointer);
      if (transHit) {
        rwTransposedHit = true;
        crackedArtifacts.push({
          cipher: transHit.method,
          key: `stride ${transHit.stride}`,
          offset: transHit.offset,
          decoded: 'MZ...PE\\0\\0 (Transposed PE Executable)',
          label: `Bit-Transposed PE in ${s.name}`,
        });
        findings.push({
          id: 'HEUR-PE-DATASEC-TRANSPOSED-PE',
          name: `Malware.PE.BitTransposedPayload (${s.name} / stride ${transHit.stride})`,
          category: 'Stealth-Crypter',
          severity: 'critical',
          score: 90,
          offset: transHit.offset,
          source: 'section-decoder',
          description: `Seção READ|WRITE "${s.name}" (${s.rawSize} B) contém executável Windows MZ/PE oculto por transposição (${transHit.method}).`,
        });

        // Re-feed the recovered PE buffer through the pipeline (Aho-Corasick/SIMD + opcodes + 255-key XOR)!
        const innerPeBuf = transHit.decoded;
        if (innerPeBuf && innerPeBuf.length >= 64) {
          if (patternEngine) {
            const innerSess = patternEngine.createSession();
            patternEngine.scanChunk(
              innerSess,
              innerPeBuf,
              innerPeBuf.length,
              s.rawPointer,
              (meta, mOff) => {
                if (meta.score < 50) return;
                findings.push({
                  id: `${meta.id}-TRANSPOSED-INNER`,
                  name: `${meta.name} (Inner PE em ${s.name})`,
                  category: meta.category,
                  severity: meta.severity,
                  score: meta.score,
                  offset: mOff,
                  source: 'section-decoder',
                  description: `[Re-análise do PE recuperado por transposição de bits em "${s.name}"] ${meta.description}`,
                });
              },
              { isScriptOrText: false, isBinary: true }
            );
            if (innerPeBuf.length <= 65536) {
              const bfInner = runBruteForceXorPass(innerPeBuf, patternEngine, s.rawPointer, { isScriptOrText: false, isBinary: true });
              for (const f of bfInner.findings) findings.push(f);
              for (const a of bfInner.crackedArtifacts) crackedArtifacts.push(a);
            }
          }
          const innerOp = analyzeOpcodes(innerPeBuf, s.rawPointer, { hasAuthenticode: false, importedApiCount: 1 });
          for (const f of innerOp.findings) findings.push(f);
        }
      }
    }

    // E) Large Low-Entropy / Mostly-Zero / Inert-Carrier Data Section Data-Flow & Decoder:
    if (!hasAuthenticode && !s.executable && !skipMetaSec && s.rawSize >= 1024 && s.trimmedSize >= 32) {
      const isMostlyZero = s.zeroRatio >= 0.5;
      const isLowEntropy = s.entropy <= 3.5;
      const dataFlow = analyzeSectionDataFlow(s, sections, sectionSamples, imageBaseLo, isPE32Plus);
      const referencedByCode = dataFlow.referenced;
      s.referencedByCode = referencedByCode;
      s.dataFlow = dataFlow;

      // Weak additive checksum-loop weight: ONLY adds +15 when another finding (e.g. transposition) already fired!
      if (rwTransposedHit && dataFlow.isChecksumOnlyLoop) {
        findings.push({
          id: 'HEUR-PE-CHECKSUM-CARRIER-BONUS',
          name: `Heuristic.PE.ChecksumLoopCarrier (${s.name})`,
          category: 'Stealth-Carrier',
          severity: 'low',
          score: 15,
          offset: dataFlow.sites[0]?.codeOffset || s.rawPointer,
          source: 'data-flow',
          description: `Sinal adicional de data-flow: seção "${s.name}" é percorrida apenas por um loop de soma/checksum sem consumo funcional real.`,
        });
      }

      if (!rwTransposedHit && (isMostlyZero || isLowEntropy || !referencedByCode || dataFlow.isInertCarrier)) {
        // Read up to 512KB of candidate data section for decoding
        const candBuf = s.rawSize > sample.length && s.rawPointer < fileSize
          ? readAt(fd, s.rawPointer, Math.min(s.rawSize, 512 * 1024, fileSize - s.rawPointer))
          : sample;

        // Also compute trimmed slice (without leading/trailing zeros)
        let tStart = 0;
        while (tStart < candBuf.length && candBuf[tStart] === 0) tStart++;
        let tEnd = candBuf.length;
        while (tEnd > tStart && candBuf[tEnd - 1] === 0) tEnd--;
        const trimmedBuf = candBuf.subarray(tStart, tEnd);

        const transforms = [
          { name: 'Chunk-XOR-64', buf: decodeChunkXor(candBuf, 64, 37, 11), baseOff: s.rawPointer },
          { name: 'Delta-CumSum', buf: decodeCumulativeSum(candBuf, false), baseOff: s.rawPointer },
          { name: 'Delta-CumSub', buf: decodeCumulativeSum(candBuf, true), baseOff: s.rawPointer },
          { name: 'CumXOR', buf: decodeCumulativeXor(candBuf), baseOff: s.rawPointer },
          { name: 'Rolling-XOR-0x2B', buf: decodeRollingXor(candBuf, 0x2b, 31, 17, false), baseOff: s.rawPointer },
          { name: 'Rolling-XOR-0x2B-pre', buf: decodeRollingXor(candBuf, 0x2b, 31, 17, true), baseOff: s.rawPointer },
        ];
        if (tStart > 0 && trimmedBuf.length >= 32) {
          transforms.push(
            { name: 'Rolling-XOR-0x2B-trim', buf: decodeRollingXor(trimmedBuf, 0x2b, 31, 17, false), baseOff: s.rawPointer + tStart },
            { name: 'Rolling-XOR-0x2B-trim-pre', buf: decodeRollingXor(trimmedBuf, 0x2b, 31, 17, true), baseOff: s.rawPointer + tStart }
          );
        }

        let decodedSectionHit = false;
        for (const tr of transforms) {
          if (tr.buf.length >= 64) {
            const decPeOff = detectEmbeddedPE(tr.buf, tr.baseOff);
            if (decPeOff !== -1) {
              decodedSectionHit = true;
              crackedArtifacts.push({
                cipher: tr.name,
                key: s.name,
                offset: decPeOff,
                decoded: 'MZ...PE\\0\\0 (Hidden Executable)',
                label: `Encoded PE in ${s.name}`,
              });
              findings.push({
                id: 'HEUR-PE-DATASEC-DECODED-PE',
                name: `Malware.PE.DecodedDataSectionPE (${s.name} / ${tr.name})`,
                category: 'Stealth-Crypter',
                severity: 'critical',
                score: 85,
                offset: decPeOff,
                source: 'section-decoder',
                description: `Seção de dados "${s.name}" (entropia ${s.entropy.toFixed(2)}, zeros ${(s.zeroRatio * 100).toFixed(0)}%, consumo data-flow ${dataFlow.consumptionPercent}%) decodifica via ${tr.name} para um executável Windows MZ/PE oculto.`,
              });
            }
          }

          if (patternEngine) {
            const sess = patternEngine.createSession();
            patternEngine.scanChunk(
              sess,
              tr.buf,
              tr.buf.length,
              tr.baseOff,
              (meta, mOff, mLen) => {
                if (meta.score < 50) return;
                decodedSectionHit = true;
                const relStart = Math.max(0, mOff - tr.baseOff);
                const relEnd = Math.min(tr.buf.length, relStart + Math.min(mLen || 48, 64));
                const preview = tr.buf.subarray(relStart, relEnd).toString('latin1').replace(/[^\x20-\x7e]/g, '.');
                crackedArtifacts.push({
                  cipher: tr.name,
                  key: s.name,
                  offset: mOff,
                  decoded: preview,
                  label: meta.name,
                });
                findings.push({
                  id: `${meta.id}-SEC-DECODED`,
                  name: `${meta.name} (${s.name} / ${tr.name})`,
                  category: meta.category,
                  severity: meta.severity,
                  score: meta.score,
                  offset: mOff,
                  source: 'section-decoder',
                  description: `[Seção "${s.name}" decodificada via ${tr.name} — consumo data-flow ${dataFlow.consumptionPercent}%] ${meta.description}`,
                });
              },
              { isScriptOrText: false, isBinary: true }
            );
          }

          if (decodedSectionHit) break;
        }

        // 3. Coprime Bit / Byte Transposition PE Header Probe
        if (!decodedSectionHit && candBuf.length <= 262144) {
          const transHit = probeTransposedPE(candBuf, s.rawPointer) ||
            (tStart > 0 && trimmedBuf.length >= 64 ? probeTransposedPE(trimmedBuf, s.rawPointer + tStart) : null);
          if (transHit) {
            decodedSectionHit = true;
            crackedArtifacts.push({
              cipher: transHit.method,
              key: `stride ${transHit.stride}`,
              offset: transHit.offset,
              decoded: 'MZ...PE\\0\\0 (Transposed PE Executable)',
              label: `Bit-Transposed PE in ${s.name}`,
            });
            findings.push({
              id: 'HEUR-PE-DATASEC-TRANSPOSED-PE',
              name: `Malware.PE.BitTransposedPayload (${s.name} / stride ${transHit.stride})`,
              category: 'Stealth-Crypter',
              severity: 'critical',
              score: 90,
              offset: transHit.offset,
              source: 'section-decoder',
              description: `Seção "${s.name}" contém executável Windows MZ/PE oculto por transposição (${transHit.method}).`,
            });
          }
        }

        // 4. Single-byte 255-key XOR on trimmed candidate blob if <= 64KB
        if (!decodedSectionHit && patternEngine && trimmedBuf.length >= 16 && trimmedBuf.length <= 65536) {
          const bfCand = runBruteForceXorPass(trimmedBuf, patternEngine, s.rawPointer + tStart, { isScriptOrText: false, isBinary: true });
          if (bfCand.findings.length > 0) decodedSectionHit = true;
          for (const f of bfCand.findings) findings.push(f);
          for (const a of bfCand.crackedArtifacts) crackedArtifacts.push(a);
        }

        // 5. Data-Flow Consumption Rules (Encoding-Agnostic — Separates Utilities from Inert Carriers!):
        const codeBytesTotal = sections.reduce((acc, sec) => acc + (sec.executable ? sec.rawSize : 0), 0);
        if (!referencedByCode && s.trimmedSize >= 256) {
          let structScore = 45;
          if (s.rawSize >= codeBytesTotal) structScore += 15;
          if (s.rawSize >= 8192 || s.trimmedSize >= 1024) structScore += 15;
          findings.push({
            id: 'HEUR-PE-UNREFERENCED-DATASEC',
            name: `Heuristic.PE.UnreferencedLargeDataSection (${s.name})`,
            category: 'Stealth-Payload',
            severity: structScore >= 60 ? 'high' : 'medium',
            score: structScore,
            offset: s.rawPointer,
            source: 'data-flow',
            description: `Análise de data-flow: 0% da seção de dados "${s.name}" (${s.rawSize} B raw, ${s.trimmedSize} B úteis) é consumido pelo código executável — indicador estrutural de transportador de carga oculta.`,
          });
        } else if (dataFlow.isInertCarrier && s.trimmedSize >= 256) {
          const carrierScore = dataFlow.usedOnlyAsExitStatus ? 75 : 65;
          findings.push({
            id: 'HEUR-PE-INERT-CARRIER-DATAFLOW',
            name: `Heuristic.PE.InertCarrierDataFlow (${s.name}: ${dataFlow.estimatedBytesConsumed}B/${s.trimmedSize}B)`,
            category: 'Stealth-Carrier',
            severity: 'high',
            score: carrierScore,
            offset: dataFlow.sites[0]?.codeOffset || s.rawPointer,
            source: 'data-flow',
            description: `Análise de data-flow: o programa consome apenas ~${dataFlow.estimatedBytesConsumed} byte(s) de ${s.trimmedSize} bytes úteis (${dataFlow.consumptionPercent}%) da seção "${s.name}"${dataFlow.usedOnlyAsExitStatus ? ' — leitura escalar usada apenas no retorno/status de saída, sem loops ou processamento em bloco' : ' — sem loops ou leitura em bloco'}. Separa transportador inerte de utilitário legítimo independente da codificação.`,
          });
        }
      }
    }

    // F) .NET Obfuscation & Dynamic Assembly Loader Check + Wiper / BYOVD Strings inside PE Sections
    if (!hasAuthenticode && sample.length >= 64) {
      const ascii = sample.toString('latin1');
      if (isDotNet) {
        const obfTag = ['ConfuserEx', 'Eazfuscator', 'SmartAssembly', 'BabelObfuscator', 'AgileDotNet'].find((t) => ascii.includes(t));
        const hasDynLoad = ascii.includes('Assembly') && (ascii.includes('RijndaelManaged') || ascii.includes('FromBase64String') || ascii.includes('CryptoStream'));
        if (obfTag) {
          findings.push({
            id: 'HEUR-DOTNET-OBFUSCATOR',
            name: `Heuristic.DotNet.Obfuscated (${obfTag})`,
            category: 'Obfuscation',
            severity: 'medium',
            score: hasDynLoad ? 65 : 40,
            offset: s.rawPointer,
            source: 'pe-analyzer',
            description: `Binário .NET não assinado ofuscado com ${obfTag}${hasDynLoad ? ' combinado com carregamento dinâmico/criptografia de Assembly em memória' : ''}.`,
          });
        }
      }
      if (ascii.includes('\\\\.\\PhysicalDrive') || ascii.includes('\\\\.\\PHYSICALDRIVE')) {
        findings.push({
          id: 'HEUR-PE-WIPER-RAWDISK',
          name: 'Wiper.Windows.RawPhysicalDriveAccess',
          category: 'Wiper/Bootkit',
          severity: 'critical',
          score: 80,
          offset: s.rawPointer,
          source: 'pe-analyzer',
          description: 'Binário não assinado referencia acesso direto a disco físico bruto (\\\\.\\PhysicalDrive) — padrão de wipers e bootkits de sobrescrita de MBR.',
        });
      }
      const byovdDriver = ['RTCore64', 'dbutil_2_3', 'AslDrv', 'iqvw64e', 'gdrv.sys', 'PROCEXP152'].find((d) => ascii.includes(d));
      if (byovdDriver) {
        findings.push({
          id: 'HEUR-PE-BYOVD',
          name: `Rootkit.BYOVD.VulnerableDriver (${byovdDriver})`,
          category: 'Rootkit/BYOVD',
          severity: 'critical',
          score: 85,
          offset: s.rawPointer,
          source: 'pe-analyzer',
          description: `Referência ao driver vulnerável conhecido "${byovdDriver}" frequentemente abusado em ataques BYOVD para desativar antivírus/EDR no kernel.`,
        });
      }
    }
  }

  // Score Hidden Dynamic APIs discovered in raw strings (catches LoadLibrary/GetProcAddress loaders!)
  const hiddenList = Array.from(hiddenApisFound);
  if (!hasAuthenticode && hiddenList.length > 0) {
    const injHits = hiddenGroupTotals.injection || [];
    const evaHits = hiddenGroupTotals.evasion || [];
    if (injHits.length >= 2) {
      findings.push({
        id: 'HEUR-PE-HIDDEN-INJECT-APIS',
        name: 'Evasion.HiddenDynamicAPIs.Injection',
        category: 'API-Hiding',
        severity: 'critical',
        score: 70,
        offset: injHits[0].offset,
        description: `APIs de injeção ocultas da tabela de importação encontradas como strings para resolução dinâmica: ${injHits.slice(0, 5).map((x) => x.api).join(', ')}.`,
      });
    } else if (evaHits.length >= 1 && (hasGetProc || importedApis.length <= 16)) {
      findings.push({
        id: 'HEUR-PE-HIDDEN-EVASION-APIS',
        name: `Evasion.HiddenDynamicAPIs (${evaHits[0].api})`,
        category: 'Defense-Evasion',
        severity: 'high',
        score: 60,
        offset: evaHits[0].offset,
        description: `Referência oculta a API de evasão/AMSI/ETW encontrada fora da tabela de importação: ${evaHits.map((x) => x.api).join(', ')}.`,
      });
    } else if (hiddenList.length >= 2 && (hasGetProc || importedApis.length <= 16)) {
      findings.push({
        id: 'HEUR-PE-HIDDEN-DYNAMIC-APIS',
        name: `Evasion.HiddenDynamicAPIs (${hiddenList.length} APIs)`,
        category: 'API-Hiding',
        severity: 'high',
        score: 55,
        offset: 0,
        description: `Strings de APIs sensíveis ocultas da IAT detectadas em binário com resolução dinâmica: ${hiddenList.slice(0, 6).join(', ')}.`,
      });
    }
  }

  // 10. Deep PE Overlay Carving, Rolling XOR (state = state*31 + 17, seed 0x2B) & Weighted Generic Rule
  // Exclude Authenticode WIN_CERTIFICATE region if it sits at the end of the file
  const certAtTail = hasAuthenticode && securityOffset >= maxSectionEnd ? securitySize : 0;
  const effectiveOverlaySize = Math.max(0, overlaySize - certAtTail);
  const totalCodeSize = sections.reduce((acc, s) => acc + (s.executable ? s.rawSize : 0), 0);
  let overlayEntropy = 0;
  let overlayDecodedPE = false;

  if (effectiveOverlaySize > 0 && maxSectionEnd < fileSize) {
    const ovReadLen = Math.min(effectiveOverlaySize, 512 * 1024); // Cap carving to 512KB for instant speed on multi-GB installers
    const ovSample = readAt(fd, maxSectionEnd, ovReadLen);
    overlayEntropy = calcBufferEntropy(ovSample);

    // 10a. Check raw overlay for embedded MZ/PE executable
    let rawOverlayHasPE = false;
    if (!hasAuthenticode && ovSample.length >= 64) {
      const ovEmb = detectEmbeddedPE(ovSample, maxSectionEnd);
      if (ovEmb !== -1) {
        rawOverlayHasPE = true;
        findings.push({
          id: 'HEUR-PE-OVERLAY-PE',
          name: 'Heuristic.PE.OverlayExecutable',
          category: 'Dropper/Overlay',
          severity: 'high',
          score: effectiveOverlaySize > totalCodeSize ? 65 : 55,
          offset: ovEmb,
          description: `Executável PE embutido diretamente no overlay após a última seção (${effectiveOverlaySize} bytes extras).`,
        });
      }
    }

    // 10b. Rolling XOR Carving (state = (state * 31 + 17) & 0xFF, seed 0x2B — both step-after and step-before)
    //      followed by Aho-Corasick / SIMD signature scan + embedded MZ/PE header check!
    let rollingSigHit = false;
    for (const stepBefore of [false, true]) {
      const decoded = decodeRollingXor(ovSample, 0x2b, 31, 17, stepBefore);
      const variantLabel = stepBefore ? 'LCG-31/17-pre' : 'LCG-31/17';

      if (patternEngine) {
        const sess = patternEngine.createSession();
        patternEngine.scanChunk(
          sess,
          decoded,
          decoded.length,
          maxSectionEnd,
          (meta, mOff, mLen) => {
            if (meta.score < 50) return;
            rollingSigHit = true;
            const relStart = Math.max(0, mOff - maxSectionEnd);
            const relEnd = Math.min(decoded.length, relStart + Math.min(mLen || 48, 64));
            const preview = decoded.subarray(relStart, relEnd).toString('latin1').replace(/[^\x20-\x7e]/g, '.');
            crackedArtifacts.push({
              cipher: `Rolling-XOR (${variantLabel})`,
              key: 'seed 0x2B',
              offset: mOff,
              decoded: preview,
              label: meta.name,
            });
            findings.push({
              id: `${meta.id}-OV-ROLLXOR`,
              name: `${meta.name} (Overlay Rolling-XOR)`,
              category: meta.category,
              severity: meta.severity,
              score: meta.score,
              offset: mOff,
              source: 'overlay-rolling-xor',
              description: `[Overlay decifrado com XOR rolante seed 0x2B (state*31+17)] ${meta.description}`,
            });
          },
          { isScriptOrText: false, isBinary: true }
        );
      }

      if (!overlayDecodedPE && decoded.length >= 64) {
        const decPeOff = detectEmbeddedPE(decoded, maxSectionEnd);
        if (decPeOff !== -1) {
          overlayDecodedPE = true;
          crackedArtifacts.push({
            cipher: `Rolling-XOR (${variantLabel})`,
            key: 'seed 0x2B',
            offset: decPeOff,
            decoded: 'MZ...PE\\0\\0 (Hidden Executable)',
            label: 'Embedded PE Executable in Overlay',
          });
          findings.push({
            id: 'HEUR-PE-OVERLAY-DECODED-PE',
            name: 'Malware.PE.EncodedOverlayExecutable',
            category: 'Dropper/Crypter',
            severity: 'critical',
            score: 85,
            offset: decPeOff,
            source: 'overlay-rolling-xor',
            description: `Overlay após a última seção (${effectiveOverlaySize} bytes) decodifica via XOR rolante (seed 0x2B) para um executável Windows MZ/PE oculto.`,
          });
        }
      }

      if (rollingSigHit || overlayDecodedPE) break;
    }

    // 10c. Single-Byte 255-Key XOR Pre-Pass (<= 64KB) & Differential Cryptanalysis on Overlay
    if (!hasAuthenticode && !rollingSigHit) {
      if (patternEngine && ovSample.length <= 65536) {
        const bfOv = runBruteForceXorPass(ovSample, patternEngine, maxSectionEnd, { isScriptOrText: false, isBinary: true });
        for (const f of bfOv.findings) findings.push(f);
        for (const a of bfOv.crackedArtifacts) crackedArtifacts.push(a);
      }
      const ovCrypto = runDifferentialCryptoScan(ovSample, maxSectionEnd);
      for (const f of ovCrypto.findings) findings.push(f);
      for (const a of ovCrypto.crackedArtifacts) crackedArtifacts.push(a);
    }

    // 10d. Generic Weighted Overlay Heuristic:
    //      Flag unsigned PE whose overlay > executable code size, weighted by entropy and decoded PE presence,
    //      while avoiding false positives on legitimate installers (NSIS / Inno Setup / 7z / CAB / RAR / signed).
    if (!hasAuthenticode && !rawOverlayHasPE && !overlayDecodedPE && !rollingSigHit &&
        effectiveOverlaySize > totalCodeSize && effectiveOverlaySize >= 512) {
      const head4 = ovSample.subarray(0, 16);
      const headAscii = head4.toString('latin1');
      const isBenignInstallerSig =
        headAscii.includes('Nullsoft') ||
        headAscii.includes('Inno Setup') ||
        headAscii.startsWith('MSCF') || // CAB installer
        headAscii.startsWith('7z\xbc\xaf') ||
        headAscii.startsWith('Rar!') ||
        (head4[0] === 0x50 && head4[1] === 0x4b && head4[2] === 0x03 && head4[3] === 0x04); // PK ZIP SFX

      if (!isBenignInstallerSig && overlayEntropy >= 6.8) {
        // Weighted score: higher when entropy is near-random (>= 7.5) or overlay dwarfs code (> 4x)
        const ratio = totalCodeSize > 0 ? effectiveOverlaySize / totalCodeSize : 10;
        const weightScore = overlayEntropy >= 7.5 && ratio >= 2 ? 40 : 30;
        findings.push({
          id: 'HEUR-PE-LARGE-HIGHENT-OVERLAY',
          name: `Heuristic.PE.SuspiciousHighEntropyOverlay (${overlayEntropy.toFixed(2)}/8)`,
          category: 'Overlay/Dropper',
          severity: 'medium',
          score: weightScore,
          offset: maxSectionEnd,
          description: `PE não assinado possui overlay (${effectiveOverlaySize} B) maior que o código executável (${totalCodeSize} B) com alta entropia (${overlayEntropy.toFixed(2)}/8.0) e sem assinatura de instalador legítimo.`,
        });
      }
    }
  }

  // 10a-2: Header / section-table cavity code. Evasive or misaligned PEs can place executable
  //        bytes across the boundary between the end of the section table and the first raw section.
  if (!hasAuthenticode && sections.length > 0) {
    const headerEnd = secTableOffset + numberOfSections * 40;
    const firstExec = sections.find((s) => s.executable);
    if (firstExec && headerEnd < firstExec.rawPointer + 256 && headerEnd < fileSize) {
      const winLen = Math.min(firstExec.rawPointer + Math.min(firstExec.rawSize, 256) - headerEnd, 4096, fileSize - headerEnd);
      if (winLen >= 16) {
        const cavWin = readAt(fd, headerEnd, winLen);
        const cavAa = detectAntiAnalysisAndShellcode(cavWin, headerEnd, true, {
          antidebugApis: [],
          hasSuspiciousBehavior: false,
        });
        for (const f of cavAa.findings) findings.push(f);
      }
    }
  }

  // 10b. Large e_lfanew DOS-Stub Cavity Analysis (region 0x40 .. peOffset):
  //      Standard PEs place PE\0\0 at <= 0x200. A much larger e_lfanew containing non-text
  //      bytes or appreciable entropy is a stealth header cavity — flag structurally AND run
  //      the full transform chain (Chunk-XOR, Delta, Rolling-XOR, Bit-Transposition, 255-XOR)!
  let dosCavitySize = Math.max(0, peOffset - 0x40);
  if (!hasAuthenticode && peOffset > 0x200 && dosCavitySize >= 448) {
    const cavLen = Math.min(dosCavitySize, 512 * 1024);
    const cavBuf = readAt(fd, 0x40, cavLen);
    const cavEntStats = analyzeSectionEntropy(cavBuf);

    // Measure ratio of non-printable-ASCII bytes among non-zero bytes in the cavity
    let nonZeroCount = 0;
    let nonTextCount = 0;
    for (let i = 0; i < cavBuf.length; i++) {
      const b = cavBuf[i];
      if (b === 0) continue;
      nonZeroCount++;
      const isText = (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
      if (!isText) nonTextCount++;
    }
    const nonTextRatio = nonZeroCount > 0 ? nonTextCount / nonZeroCount : 0;
    const hasAppreciableEntropy = cavEntStats.rawEntropy >= 2.8 || cavEntStats.trimmedEntropy >= 3.8;
    const hasSuspiciousBytes = nonZeroCount >= 32 && (nonTextRatio >= 0.25 || hasAppreciableEntropy);

    if (hasSuspiciousBytes) {
      let cavScore = 55;
      if (peOffset >= 0x400 || cavEntStats.trimmedEntropy >= 5.0) cavScore += 15;
      findings.push({
        id: 'HEUR-PE-LARGE-ELFANEW-CAVITY',
        name: `Heuristic.PE.AnomalousDosCavity (e_lfanew=0x${peOffset.toString(16).toUpperCase()})`,
        category: 'Header-Cavity',
        severity: cavScore >= 60 ? 'high' : 'medium',
        score: cavScore,
        offset: 0x40,
        source: 'pe-analyzer',
        description: `e_lfanew muito acima do padrão (0x${peOffset.toString(16).toUpperCase()}, cavidade de ${dosCavitySize} B) com ${(nonTextRatio * 100).toFixed(0)}% bytes não-texto e entropia ${cavEntStats.rawEntropy.toFixed(2)} (útil ${cavEntStats.trimmedEntropy.toFixed(2)}).`,
      });
    }

    // Run full decoding & transform chain on the cavity (raw + trimmed)
    let cStart = 0;
    while (cStart < cavBuf.length && cavBuf[cStart] === 0) cStart++;
    let cEnd = cavBuf.length;
    while (cEnd > cStart && cavBuf[cEnd - 1] === 0) cEnd--;
    const trimmedCav = cavBuf.subarray(cStart, cEnd);

    // Check raw cavity for embedded MZ/PE
    let cavDecodedHit = false;
    if (cavBuf.length >= 64) {
      const rawCavPe = detectEmbeddedPE(cavBuf, 0x40);
      if (rawCavPe !== -1) {
        cavDecodedHit = true;
        findings.push({
          id: 'HEUR-PE-DOSCAVITY-EMBEDDED-PE',
          name: 'Malware.PE.DosCavityEmbeddedPE',
          category: 'Header-Cavity',
          severity: 'critical',
          score: 85,
          offset: rawCavPe,
          source: 'dos-cavity-decoder',
          description: `Executável Windows MZ/PE embutido diretamente na cavidade do cabeçalho DOS (0x40..0x${peOffset.toString(16).toUpperCase()}).`,
        });
      }
    }

    const cavTransforms = [
      { name: 'Chunk-XOR-64', buf: decodeChunkXor(cavBuf, 64, 37, 11), baseOff: 0x40 },
      { name: 'Delta-CumSum', buf: decodeCumulativeSum(cavBuf, false), baseOff: 0x40 },
      { name: 'Delta-CumSub', buf: decodeCumulativeSum(cavBuf, true), baseOff: 0x40 },
      { name: 'CumXOR', buf: decodeCumulativeXor(cavBuf), baseOff: 0x40 },
      { name: 'Rolling-XOR-0x2B', buf: decodeRollingXor(cavBuf, 0x2b, 31, 17, false), baseOff: 0x40 },
      { name: 'Rolling-XOR-0x2B-pre', buf: decodeRollingXor(cavBuf, 0x2b, 31, 17, true), baseOff: 0x40 },
    ];
    if (cStart > 0 && trimmedCav.length >= 32) {
      cavTransforms.push(
        { name: 'Chunk-XOR-64-trim', buf: decodeChunkXor(trimmedCav, 64, 37, 11), baseOff: 0x40 + cStart },
        { name: 'Rolling-XOR-0x2B-trim', buf: decodeRollingXor(trimmedCav, 0x2b, 31, 17, false), baseOff: 0x40 + cStart },
        { name: 'Rolling-XOR-0x2B-trim-pre', buf: decodeRollingXor(trimmedCav, 0x2b, 31, 17, true), baseOff: 0x40 + cStart }
      );
    }

    for (const tr of cavTransforms) {
      if (cavDecodedHit) break;
      if (tr.buf.length >= 64) {
        const decPeOff = detectEmbeddedPE(tr.buf, tr.baseOff);
        if (decPeOff !== -1) {
          cavDecodedHit = true;
          crackedArtifacts.push({
            cipher: tr.name,
            key: 'DOS-Cavity',
            offset: decPeOff,
            decoded: 'MZ...PE\\0\\0 (Hidden Executable)',
            label: 'Encoded PE in DOS Cavity',
          });
          findings.push({
            id: 'HEUR-PE-DOSCAVITY-DECODED-PE',
            name: `Malware.PE.DosCavityDecodedPE (${tr.name})`,
            category: 'Header-Cavity',
            severity: 'critical',
            score: 90,
            offset: decPeOff,
            source: 'dos-cavity-decoder',
            description: `Cavidade entre 0x40 e e_lfanew (0x${peOffset.toString(16).toUpperCase()}) decodifica via ${tr.name} para um executável Windows MZ/PE oculto.`,
          });
        }
      }
      if (patternEngine) {
        const sess = patternEngine.createSession();
        patternEngine.scanChunk(
          sess,
          tr.buf,
          tr.buf.length,
          tr.baseOff,
          (meta, mOff, mLen) => {
            if (meta.score < 50) return;
            cavDecodedHit = true;
            const relStart = Math.max(0, mOff - tr.baseOff);
            const relEnd = Math.min(tr.buf.length, relStart + Math.min(mLen || 48, 64));
            const preview = tr.buf.subarray(relStart, relEnd).toString('latin1').replace(/[^\x20-\x7e]/g, '.');
            crackedArtifacts.push({
              cipher: tr.name,
              key: 'DOS-Cavity',
              offset: mOff,
              decoded: preview,
              label: meta.name,
            });
            findings.push({
              id: `${meta.id}-DOSCAVITY`,
              name: `${meta.name} (DOS-Cavity / ${tr.name})`,
              category: meta.category,
              severity: meta.severity,
              score: meta.score,
              offset: mOff,
              source: 'dos-cavity-decoder',
              description: `[Cavidade 0x40..e_lfanew decodificada via ${tr.name}] ${meta.description}`,
            });
          },
          { isScriptOrText: false, isBinary: true }
        );
      }
    }

    // Coprime Bit/Byte Transposition PE probe on cavity
    if (!cavDecodedHit && cavBuf.length <= 262144) {
      const transHit = probeTransposedPE(cavBuf, 0x40) ||
        (cStart > 0 && trimmedCav.length >= 64 ? probeTransposedPE(trimmedCav, 0x40 + cStart) : null);
      if (transHit) {
        cavDecodedHit = true;
        crackedArtifacts.push({
          cipher: transHit.method,
          key: `stride ${transHit.stride}`,
          offset: transHit.offset,
          decoded: 'MZ...PE\\0\\0 (Transposed PE Executable)',
          label: 'Bit-Transposed PE in DOS Cavity',
        });
        findings.push({
          id: 'HEUR-PE-DOSCAVITY-TRANSPOSED-PE',
          name: `Malware.PE.DosCavityBitTransposed (stride ${transHit.stride})`,
          category: 'Header-Cavity',
          severity: 'critical',
          score: 90,
          offset: transHit.offset,
          source: 'dos-cavity-decoder',
          description: `Cavidade 0x40..e_lfanew contém executável Windows MZ/PE oculto por transposição (${transHit.method}).`,
        });
      }
    }

    // Single-byte 255-key XOR & Differential cryptanalysis on cavity
    if (!cavDecodedHit) {
      if (patternEngine && trimmedCav.length >= 16 && trimmedCav.length <= 65536) {
        const bfCav = runBruteForceXorPass(trimmedCav, patternEngine, 0x40 + cStart, { isScriptOrText: false, isBinary: true });
        for (const f of bfCav.findings) findings.push(f);
        for (const a of bfCav.crackedArtifacts) crackedArtifacts.push(a);
      }
      const diffCav = runDifferentialCryptoScan(cavBuf, 0x40);
      for (const f of diffCav.findings) findings.push(f);
      for (const a of diffCav.crackedArtifacts) crackedArtifacts.push(a);
    }
  }

  // 11. Bounded User-Mode x86-32 Emulation, UPX/Packer Unpacking & Behavioral API N-Gram Tracing
  //     Triggered on unsigned PE32 binaries with packer/RWX/minimal-IAT/high-entropy/suspicious signals.
  let emulatorStats = null;
  const hasHighEntExec = sections.some((s) => s.executable && (s.trimmedEntropy || s.entropy) >= 6.8);
  const isEmulableX64 = isPE32Plus && machine === 0x8664;
  const hasEmulationSignal =
    packerHits.length > 0 || rwxSections.length > 0 || hasHighEntExec || peEncoderSignals.length > 0 || findings.length > 0;
  const shouldEmulate =
    options.allowEmulation !== false &&
    (!isPE32Plus || isEmulableX64) &&
    !hasAuthenticode &&
    fileSize <= (isPE32Plus ? 8 : 4) * 1024 * 1024 &&
    entryPointRva > 0 &&
    // Never emulate when the entry-point section is empty/zero-filled padding (benign PE with
    // misleading section names or zero .text). Requires at least a few real code bytes.
    Boolean(entryPointSection && entryPointSection.trimmedSize >= 8) &&
    // x86-32 keeps the broader IAT-based trigger; x86-64 requires a real unpacker/evasion signal
    // (packer sections, RWX, high-entropy code, encoder signals or prior findings) to avoid
    // emulating ordinary PE32+ utilities with zero-filled padding.
    (hasEmulationSignal || (!isPE32Plus && importedApis.length <= 12));

  if (shouldEmulate) {
    try {
      const fullPeBuf = readAt(fd, 0, fileSize);
      const baseVa = isEmulableX64 ? imageBaseFull : (imageBaseLo || 0x00400000);
      const emuRes = isEmulableX64
        ? emulatePE64(fullPeBuf, {
            baseVa,
            entryVa: baseVa + entryPointRva,
            sections,
            iatBindings,
            maxInstructions: 300000,
            timeoutMs: 650,
          })
        : emulateBuffer(fullPeBuf, {
            baseVa,
            entryVa: (baseVa + entryPointRva) >>> 0,
            sections,
            iatBindings,
            maxInstructions: 180000,
            timeoutMs: 400,
          });

      emulatorStats = {
        instructionsExecuted: emuRes.instructionsExecuted,
        haltReason: emuRes.haltReason,
        oepReached: emuRes.oepReached,
        oepAddress: emuRes.oepAddress ? `0x${emuRes.oepAddress.toString(16)}` : null,
        apiCallCount: emuRes.apiTrace.length,
        dirtyPages: emuRes.dirtyPageCount,
        writeCount: emuRes.writeCount || 0,
        architecture: emuRes.is64 ? 'x86-64' : 'x86-32',
        antiAnalysisHits: emuRes.antiAnalysisHits,
      };

      // Evaluate behavioral API call N-grams (e.g. AllocVM -> WriteVM -> CreateRemoteThread)
      const behFindings = evaluateApiTraceNGrams(emuRes.apiTrace);
      for (const bf of behFindings) findings.push(bf);

      // Flag OEP unpack transition (`POPAD; JMP OEP` UPX/ASPack/MPRESS pattern)
      if (emuRes.oepReached) {
        findings.push({
          id: 'EMU-UNPACK-OEP',
          name: `Emulation.Unpacker.OEPReached (0x${emuRes.oepAddress.toString(16).toUpperCase()})`,
          category: 'Packed-Unpacked',
          severity: 'high',
          score: 50,
          offset: 0,
          source: 'x86-emulator',
          description: `Emulador ${emuRes.is64 ? 'x86-64' : 'x86'} desempacotou stub em memória até o OEP original (0x${emuRes.oepAddress.toString(16).toUpperCase()}) após ${emuRes.instructionsExecuted} instruções (${emuRes.dirtyPageCount} páginas gravadas).`,
        });
      }

      // Re-analyze the reconstructed PE image at OEP through the static pipeline (bounded: no nested emulation).
      if (emuRes.unpackedImage && emuRes.unpackedImage.length >= 64) {
        const oepHex = emuRes.oepAddress.toString(16).toUpperCase();
        const seenRe = new Set();
        let reFindings = 0;
        const pushUnpacked = (f) => {
          const dedupeKey = `${f.id}:${f.name}`;
          if (seenRe.has(dedupeKey)) return;
          seenRe.add(dedupeKey);
          reFindings++;
          findings.push({
            ...f,
            id: `UNPACKED-${f.id}`,
            name: `[OEP 0x${oepHex}] ${f.name}`,
            source: 'x86-unpacked',
            description: `[Re-análise do PE reconstruído em memória após OEP 0x${oepHex}] ${f.description || ''}`.trim(),
          });
        };

        // 1) Direct signature pass over the rebuilt image bytes (same patterns as the streaming scanner).
        if (patternEngine) {
          try {
            const rSess = patternEngine.createSession();
            patternEngine.scanChunk(
              rSess,
              emuRes.unpackedImage,
              emuRes.unpackedImage.length,
              0,
              (meta, mOff) => {
                if (meta.score < 50) return;
                pushUnpacked({
                  id: `${meta.id}-OEP`,
                  name: `${meta.name} (PE Desempacotado no OEP)`,
                  category: meta.category,
                  severity: meta.severity,
                  score: meta.score,
                  offset: mOff,
                  description: meta.description,
                });
              },
              { isScriptOrText: false, isBinary: true }
            );
          } catch {
            // best-effort
          }
        }

        // 2) Structural heuristics over the rebuilt image (imports/sections/PEB/opcode rules), without nested emulation.
        let tmpDir = null;
        try {
          tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-oep-'));
          const tmpPath = path.join(tmpDir, 'unpacked.exe');
          fs.writeFileSync(tmpPath, emuRes.unpackedImage);
          const tfd = fs.openSync(tmpPath, 'r');
          try {
            const subPe = analyzePE(tfd, emuRes.unpackedImage.length, patternEngine, { allowEmulation: false });
            if (subPe && subPe.findings.length > 0) {
              for (const f of subPe.findings) pushUnpacked(f);
            }
          } finally {
            fs.closeSync(tfd);
          }
        } catch {
          // Re-analysis is best-effort and never interrupts the main scan
        } finally {
          if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
        }

        crackedArtifacts.push({
          cipher: 'OEP-Image-Dump',
          key: `OEP 0x${oepHex}`,
          offset: 0,
          decoded: `PE reconstruído (${emuRes.unpackedImage.length} B, ${reFindings} achados)`,
          label: 'Unpacked PE re-analysis',
        });
      }

      // Re-scan every dumped dirty/unpacked memory region through Aho-Corasick/SIMD + embedded PE check!
      const seenEmu = new Set();
      for (const reg of emuRes.unpackedRegions) {
        if (patternEngine && reg.buffer.length >= 16) {
          const eSess = patternEngine.createSession();
          patternEngine.scanChunk(
            eSess,
            reg.buffer,
            reg.buffer.length,
            reg.va,
            (meta, mOff) => {
              if (meta.score < 50 || seenEmu.has(meta.id)) return;
              seenEmu.add(meta.id);
              crackedArtifacts.push({
                cipher: 'x86-Emulator-Dump',
                key: `VA 0x${reg.va.toString(16)}`,
                offset: mOff,
                decoded: meta.name,
                label: meta.name,
              });
              findings.push({
                id: `${meta.id}-EMU-UNPACKED`,
                name: `${meta.name} (Desempacotado em Memória)`,
                category: meta.category,
                severity: meta.severity,
                score: meta.score,
                offset: mOff,
                source: 'x86-emulator',
                description: `[Descoberto no dump de memória após emulação x86 (${emuRes.instructionsExecuted} instr.)] ${meta.description}`,
              });
            },
            { isScriptOrText: true, isBinary: true }
          );
        }
        const emuPeOff = detectEmbeddedPE(reg.buffer, reg.va);
        if (emuPeOff !== -1 && !seenEmu.has('EMU-PE')) {
          seenEmu.add('EMU-PE');
          findings.push({
            id: 'EMU-UNPACKED-PE',
            name: 'Emulation.Unpacker.InMemoryPE',
            category: 'Packed-Unpacked',
            severity: 'critical',
            score: 85,
            offset: emuPeOff,
            source: 'x86-emulator',
            description: `Executável Windows MZ/PE reconstruído em memória durante emulação (VA 0x${emuPeOff.toString(16)}).`,
          });
        }
      }
    } catch {
      // Never let emulator errors interrupt static scanning
    }
  }

  // Optional: If patternEngine passed and we cracked an XOR key, decrypt and re-scan section for extra signatures!
  if (patternEngine && crackedArtifacts.length > 0 && sections.length > 0) {
    const firstXor = crackedArtifacts.find((a) => a.cipher === 'XOR');
    if (firstXor) {
      const keyVal = parseInt(firstXor.key, 16);
      if (keyVal > 0 && keyVal < 256) {
        for (let i = 0; i < sectionSamples.length; i++) {
          const sBuf = sectionSamples[i];
          if (!sBuf || sBuf.length < 32 || sBuf.length > 262144) continue;
          const dec = Buffer.allocUnsafe(sBuf.length);
          for (let k = 0; k < sBuf.length; k++) dec[k] = sBuf[k] ^ keyVal;
          const sess = patternEngine.createSession();
          patternEngine.scanChunk(sess, dec, dec.length, sections[i].rawPointer, (meta, mOff) => {
            findings.push({
              id: `${meta.id}-DECRYPTED`,
              name: `${meta.name} (Decifrado XOR ${firstXor.key})`,
              category: meta.category,
              severity: meta.severity,
              score: meta.score,
              offset: mOff,
              source: 'cryptanalysis',
              description: `[Revelado após decifragem automática XOR ${firstXor.key}] ${meta.description}`,
            });
          });
        }
      }
    }
  }

  // Finalize Importless PE rule ONLY when paired with real evasion/malicious signals or in-memory unpacking!
  if (isImportlessExec && (findings.length > 0 || (emulatorStats && (emulatorStats.oepReached || (emulatorStats.writeCount || 0) >= 32)))) {
    findings.push({
      id: 'HEUR-PE-IMPORTLESS',
      name: 'Heuristic.PE.ImportlessExecutable',
      category: 'API-Hiding',
      severity: 'critical',
      score: 65,
      offset: peOffset,
      description: `Executável ${subLabel(subsystem)} sem tabela de importações válida (IMAGE_DIRECTORY_ENTRY_IMPORT RVA=0x${importRva.toString(16)}, Size=${importSize}) combinado com indicadores de evasão/resolução manual de APIs.`,
    });
  }

  const archMap = { 0x14c: 'x86 (32-bit)', 0x8664: 'x64 (64-bit)', 0xaa64: 'ARM64' };
  const maxSectionEntropy = sections.reduce((m, s) => Math.max(m, s.trimmedEntropy || s.entropy || 0), 0);

  return {
    isPE: true,
    architecture: archMap[machine] || `0x${machine.toString(16)}`,
    isDll,
    isDotNet,
    subsystem: subLabel(subsystem),
    compiledAt: timeDateStamp > 0 ? new Date(timeDateStamp * 1000).toISOString() : null,
    entryPointRva: `0x${entryPointRva.toString(16)}`,
    entryPointSection: entryPointSection ? entryPointSection.name : null,
    hasAuthenticode,
    hasTls: tlsRva > 0 && tlsSize > 0,
    importless: noImportDirectory || (importedApis.length === 0 && !isDotNet),
    maxSectionEntropy: Number(maxSectionEntropy.toFixed(3)),
    overlaySize: effectiveOverlaySize,
    overlayEntropy,
    overlayDecodedPE,
    totalCodeSize,
    sections,
    importedDllCount: importedDlls.length,
    importedApiCount: importedApis.length,
    suspiciousApiGroups: matchedGroups,
    hiddenDynamicApis: hiddenList,
    crackedArtifacts,
    emulatorStats,
    findings,
  };
}

function subLabel(subsystem) {
  const subMap = { 1: 'Native/Driver', 2: 'Windows GUI', 3: 'Windows Console (CUI)' };
  return subMap[subsystem] || `Subsystem ${subsystem}`;
}

module.exports = {
  analyzePE,
  calcBufferEntropy,
  analyzeSectionEntropy,
};
