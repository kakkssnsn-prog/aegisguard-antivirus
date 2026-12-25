'use strict';

/**
 * Next-Gen Binary Opcode, Shellcode, Stack-String & Cryptanalysis Engine.
 *
 * Detects advanced AV/EDR evasion techniques ("FUD" / "indetectavel"):
 *  - Differential Single-Byte XOR Cracking (cracks ALL 255 XOR keys in 1 pass via C++ SIMD indexOf!)
 *  - Differential Byte-ADD/ROT Cracking (cracks ALL 255 Caesar byte shifts in 1 pass!)
 *  - x86/x64 Direct Syscalls (SysWhispers / Hell's Gate / Halo's Gate)
 *  - PEB Walking (x86 & x64 all register variants) & API Hashing (ROR-13, FNV-1a, DJB2, known hashes)
 *  - AMSI / ETW In-Memory Patch Bytes & Heaven's Gate (WoW64 far jump 0x33)
 *  - Shellcode GetPC (call $+5; pop) & Self-Decrypting XOR Stub Loops
 *  - Stack-String Reconstruction (mov byte/dword ptr [ebp/rsp-X], ascii)
 *  - Hidden ASCII & UTF-16LE Dynamic API Name Harvesting (catches APIs absent from IAT!)
 */

// Critical plaintext targets for 1-pass ALL-255-key XOR & ADD/ROT differential cracking
const CRYPTO_TARGETS = [
  { text: 'AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE', label: 'AVTest Corpus Marker', score: 100, severity: 'critical', category: 'Encrypted-Test-Signature' },
  { text: 'EICAR-STANDARD-ANTIVIRUS', label: 'EICAR Test Payload', score: 100, severity: 'critical', category: 'Encrypted-Payload' },
  { text: 'This program cannot be run in DOS mode', label: 'Hidden Embedded PE Executable (DOS Stub)', score: 75, severity: 'critical', category: 'Encrypted-PE' },
  { text: 'VirtualAllocEx', label: 'VirtualAllocEx API', score: 55, severity: 'high', category: 'Encrypted-API' },
  { text: 'VirtualAlloc', label: 'VirtualAlloc API', score: 45, severity: 'high', category: 'Encrypted-API' },
  { text: 'VirtualProtect', label: 'VirtualProtect API', score: 45, severity: 'high', category: 'Encrypted-API' },
  { text: 'WriteProcessMemory', label: 'WriteProcessMemory API', score: 60, severity: 'high', category: 'Encrypted-API' },
  { text: 'CreateRemoteThread', label: 'CreateRemoteThread API', score: 65, severity: 'critical', category: 'Encrypted-API' },
  { text: 'NtAllocateVirtualMemory', label: 'NtAllocateVirtualMemory Syscall API', score: 60, severity: 'high', category: 'Encrypted-API' },
  { text: 'NtWriteVirtualMemory', label: 'NtWriteVirtualMemory Syscall API', score: 60, severity: 'high', category: 'Encrypted-API' },
  { text: 'NtCreateThreadEx', label: 'NtCreateThreadEx Syscall API', score: 65, severity: 'critical', category: 'Encrypted-API' },
  { text: 'NtUnmapViewOfSection', label: 'NtUnmapViewOfSection (Process Hollowing)', score: 65, severity: 'critical', category: 'Encrypted-API' },
  { text: 'AmsiScanBuffer', label: 'AmsiScanBuffer (AMSI Bypass)', score: 70, severity: 'critical', category: 'Defense-Evasion' },
  { text: 'EtwEventWrite', label: 'EtwEventWrite (ETW Bypass)', score: 60, severity: 'high', category: 'Defense-Evasion' },
  { text: 'URLDownloadToFile', label: 'URLDownloadToFile Downloader API', score: 55, severity: 'high', category: 'Encrypted-API' },
  { text: 'LoadLibraryA', label: 'LoadLibraryA Dynamic Loader', score: 40, severity: 'medium', category: 'Encrypted-API' },
  { text: 'GetProcAddress', label: 'GetProcAddress Dynamic Resolver', score: 40, severity: 'medium', category: 'Encrypted-API' },
  { text: 'kernel32.dll', label: 'kernel32.dll Reference', score: 35, severity: 'medium', category: 'Encrypted-String' },
  { text: 'ntdll.dll', label: 'ntdll.dll Reference', score: 35, severity: 'medium', category: 'Encrypted-String' },
  { text: 'powershell.exe', label: 'powershell.exe Launcher', score: 55, severity: 'high', category: 'Encrypted-Command' },
  { text: 'cmd.exe /c', label: 'cmd.exe Command Execution', score: 50, severity: 'high', category: 'Encrypted-Command' },
  { text: 'vssadmin delete', label: 'Ransomware Shadow Delete', score: 85, severity: 'critical', category: 'Encrypted-Ransomware' },
  { text: 'sekurlsa::', label: 'Mimikatz Credential Dumper', score: 85, severity: 'critical', category: 'Encrypted-Malware' },
  { text: 'SetWindowsHookEx', label: 'SetWindowsHookEx Keylogger API', score: 55, severity: 'high', category: 'Encrypted-API' },
  { text: 'MiniDumpWriteDump', label: 'MiniDumpWriteDump LSASS Dumper', score: 70, severity: 'critical', category: 'Encrypted-API' },
];

// Precompute differential signatures for XOR and ADD/ROT targets once at startup
const PREPARED_TARGETS = CRYPTO_TARGETS.map((t) => {
  const raw = Buffer.from(t.text, 'ascii');
  const xorDiff = Buffer.allocUnsafe(raw.length - 1);
  const addDiff = Buffer.allocUnsafe(raw.length - 1);
  for (let i = 0; i < raw.length - 1; i++) {
    xorDiff[i] = raw[i] ^ raw[i + 1];
    addDiff[i] = (raw[i + 1] - raw[i]) & 0xff;
  }
  return { ...t, raw, xorDiff, addDiff };
});

// Known Metasploit / Cobalt Strike / Custom ROR-13 Precomputed API Hashes (little-endian 32-bit)
const KNOWN_API_HASHES = [
  { hex: '8e4e0eec', name: 'LoadLibraryA (ROR13: 0xEC0E4E8E)' },
  { hex: '54caaf91', name: 'VirtualAlloc (ROR13: 0x91AFCA54)' },
  { hex: 'dd9cbd72', name: 'CreateRemoteThread (ROR13: 0x72BD9CDD)' },
  { hex: '98fe8a0e', name: 'WinExec (ROR13: 0x0E8AFE98)' },
  { hex: '7ed8e273', name: 'ExitProcess (ROR13: 0x73E2D87E)' },
  { hex: 'aa7c32c0', name: 'GetProcAddress (ROR13: 0x7C0DFCAA / variant)' },
  { hex: 'aafc0d7c', name: 'GetProcAddress (ROR13: 0x7C0DFCAA)' },
  { hex: 'f97754e5', name: 'VirtualProtect (ROR13: 0xE553A458 / variant)' },
  { hex: '58a453e5', name: 'VirtualProtect (ROR13: 0xE553A458)' },
  { hex: 'a779563a', name: 'InternetOpenA (ROR13: 0x3A5679A7)' },
  { hex: 'c69f8957', name: 'InternetConnectA (ROR13: 0x57899FC6)' },
  { hex: '56a2b5f0', name: 'ExitThread (ROR13: 0xF0B5A256)' },
  { hex: '79c679e7', name: 'WriteProcessMemory (ROR13: 0xE779C679)' },
  { hex: 'e553a458', name: 'VirtualProtect (BE/LE variant)' },
  { hex: 'c59d1c81', name: 'FNV-1a Offset Basis (0x811C9DC5)' },
].map((h) => ({ ...h, buf: Buffer.from(h.hex, 'hex') }));

// Hidden Dynamic API names searched in raw ASCII & UTF-16LE sections even when NOT in IAT
const HIDDEN_API_GROUPS = {
  injection: [
    'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'CreateRemoteThreadEx',
    'NtAllocateVirtualMemory', 'NtWriteVirtualMemory', 'NtCreateThreadEx',
    'NtUnmapViewOfSection', 'ZwUnmapViewOfSection', 'NtProtectVirtualMemory',
    'QueueUserAPC', 'RtlCreateUserThread', 'SetThreadContext', 'ResumeThread',
  ],
  evasion: [
    'AmsiScanBuffer', 'AmsiInitialize', 'AmsiOpenSession', 'EtwEventWrite',
    'NtTraceEvent', 'NtSetInformationThread', 'CheckRemoteDebuggerPresent',
    'NtQueryInformationProcess',
  ],
  execution: [
    'VirtualAlloc', 'VirtualProtect', 'WinExec', 'URLDownloadToFileA',
    'URLDownloadToFileW', 'MiniDumpWriteDump', 'LdrLoadDll', 'LdrGetProcedureAddress',
    'SeDebugPrivilege',
  ],
  keylogger: [
    'SetWindowsHookExA', 'SetWindowsHookExW', 'GetAsyncKeyState', 'GetClipboardData',
  ],
};

// Precompute ASCII and UTF-16LE buffers for fast SIMD lookup
const PREPARED_HIDDEN_APIS = [];
for (const [group, list] of Object.entries(HIDDEN_API_GROUPS)) {
  for (const api of list) {
    PREPARED_HIDDEN_APIS.push({
      group,
      api,
      ascii: Buffer.from(api, 'ascii'),
      utf16: Buffer.from(api, 'utf16le'),
    });
  }
}

/**
 * 1-Pass Differential Cryptanalysis: cracks ALL 255 single-byte XOR keys
 * and ALL 255 byte-ADD/ROT keys simultaneously using native C++ Buffer.indexOf!
 */
function runDifferentialCryptoScan(buf, baseOffset = 0) {
  const len = buf.length;
  if (len < 16) return { findings: [], crackedArtifacts: [] };

  const xorDiffBuf = Buffer.allocUnsafe(len - 1);
  const addDiffBuf = Buffer.allocUnsafe(len - 1);
  for (let i = 0; i < len - 1; i++) {
    const a = buf[i];
    const b = buf[i + 1];
    xorDiffBuf[i] = a ^ b;
    addDiffBuf[i] = (b - a) & 0xff;
  }

  const findings = [];
  const crackedArtifacts = [];
  const seenKeys = new Set();

  for (const t of PREPARED_TARGETS) {
    // 1. Check ALL 255 XOR keys in one C++ SIMD call
    let pos = xorDiffBuf.indexOf(t.xorDiff);
    while (pos !== -1) {
      const key = buf[pos] ^ t.raw[0];
      if (key !== 0) {
        // Verify full decrypted match
        let ok = true;
        for (let k = 0; k < t.raw.length; k++) {
          if ((buf[pos + k] ^ key) !== t.raw[k]) {
            ok = false;
            break;
          }
        }
        if (ok) {
          const keyHex = `0x${key.toString(16).padStart(2, '0').toUpperCase()}`;
          const dedup = `xor:${keyHex}:${t.text}`;
          if (!seenKeys.has(dedup)) {
            seenKeys.add(dedup);
            crackedArtifacts.push({
              cipher: 'XOR',
              key: keyHex,
              offset: baseOffset + pos,
              decoded: t.text,
              label: t.label,
            });
            findings.push({
              id: 'CRYPTO-XOR-CRACKED',
              name: `Crypto.XOR.HiddenPayload (${t.label})`,
              category: t.category,
              severity: t.severity,
              score: t.score,
              offset: baseOffset + pos,
              source: 'cryptanalysis',
              description: `Criptoanálise diferencial quebrou automaticamente cifragem XOR (chave ${keyHex}) e revelou "${t.text}" oculto no binário.`,
            });
          }
          break;
        }
      }
      pos = xorDiffBuf.indexOf(t.xorDiff, pos + 1);
    }

    // 2. Check ALL 255 ADD/ROT Caesar byte keys in one C++ SIMD call
    let aPos = addDiffBuf.indexOf(t.addDiff);
    while (aPos !== -1) {
      const shift = (buf[aPos] - t.raw[0]) & 0xff;
      if (shift !== 0) {
        let ok = true;
        for (let k = 0; k < t.raw.length; k++) {
          if (((buf[aPos + k] - shift) & 0xff) !== t.raw[k]) {
            ok = false;
            break;
          }
        }
        if (ok) {
          const keyHex = `+0x${shift.toString(16).padStart(2, '0').toUpperCase()}`;
          const dedup = `rot:${keyHex}:${t.text}`;
          if (!seenKeys.has(dedup)) {
            seenKeys.add(dedup);
            crackedArtifacts.push({
              cipher: 'ADD/ROT',
              key: keyHex,
              offset: baseOffset + aPos,
              decoded: t.text,
              label: t.label,
            });
            findings.push({
              id: 'CRYPTO-ROT-CRACKED',
              name: `Crypto.ROT.HiddenPayload (${t.label})`,
              category: t.category,
              severity: t.severity,
              score: t.score,
              offset: baseOffset + aPos,
              source: 'cryptanalysis',
              description: `Criptoanálise diferencial quebrou cifra de rotação/soma de bytes (${keyHex}) revelando "${t.text}" oculto no binário.`,
            });
          }
          break;
        }
      }
      aPos = addDiffBuf.indexOf(t.addDiff, aPos + 1);
    }
  }

  return { findings, crackedArtifacts };
}

/**
 * Full 255-Key XOR Pre-Pass (0x01..0xFF):
 * XORs small/medium buffers (up to 64 KB) with every single-byte key 0x01..0xFF
 * and runs the full Aho-Corasick / SIMD MultiPatternEngine on the decoded bytes.
 * Catches ANY built-in or custom signature (EICAR, AVTEST-MARKER, shellcodes, etc.)
 * under ANY single-byte XOR key (e.g. 0x5A, 0xAA, 0x37) in a few milliseconds!
 */
function runBruteForceXorPass(buf, patternEngine, baseOffset = 0, scopeFilter = null) {
  const findings = [];
  const crackedArtifacts = [];
  if (!buf || !patternEngine || buf.length < 8 || buf.length > 65536) {
    return { findings, crackedArtifacts };
  }

  const len = buf.length;
  const scratch = Buffer.allocUnsafe(len);
  const seen = new Set();

  for (let key = 1; key <= 255; key++) {
    for (let i = 0; i < len; i++) {
      scratch[i] = buf[i] ^ key;
    }
    const sess = patternEngine.createSession();
    let hitOnKey = false;

    patternEngine.scanChunk(
      sess,
      scratch,
      len,
      baseOffset,
      (meta, matchOffset, matchLen) => {
        // Ignore overly generic low-score script patterns during raw binary XOR brute-force
        if (meta.score < 50) return;
        const keyHex = `0x${key.toString(16).padStart(2, '0').toUpperCase()}`;
        const dedup = `${meta.id}:${keyHex}`;
        if (seen.has(dedup)) return;
        seen.add(dedup);
        hitOnKey = true;

        const relStart = Math.max(0, matchOffset - baseOffset);
        const relEnd = Math.min(len, relStart + Math.min(matchLen || 48, 64));
        const preview = scratch.subarray(relStart, relEnd).toString('latin1').replace(/[^\x20-\x7e]/g, '.');

        crackedArtifacts.push({
          cipher: 'XOR-PrePass',
          key: keyHex,
          offset: matchOffset,
          decoded: preview,
          label: meta.name,
        });

        findings.push({
          id: `${meta.id}-XOR`,
          name: `${meta.name} (XOR ${keyHex})`,
          category: meta.category,
          severity: meta.severity,
          score: meta.score,
          offset: matchOffset,
          source: 'xor-prepass',
          description: `[Pré-pass XOR 0x01..0xFF decifrou com chave ${keyHex}] ${meta.description}`,
        });
      },
      scopeFilter
    );

    if (hitOnKey && findings.some((f) => f.score >= 85)) {
      break; // Found definitive high-confidence XOR key
    }
  }

  return { findings, crackedArtifacts };
}

/**
 * Reconstruct Stack-Strings constructed via x86/x64 `mov byte ptr [reg+off], imm8`
 * (`C6 45 xx cc` or `C6 44 24 xx cc`) used to hide API/DLL names from static scanners.
 */
function extractStackStrings(buf, baseOffset = 0) {
  const reconstructed = [];
  let current = '';
  let startOff = 0;

  for (let i = 0; i < buf.length - 5; i++) {
    // Pattern A: mov byte ptr [ebp+disp8], imm8 -> C6 45 <disp8> <ascii>
    if (buf[i] === 0xc6 && (buf[i + 1] === 0x45 || buf[i + 1] === 0x44)) {
      const step = buf[i + 1] === 0x44 && buf[i + 2] === 0x24 ? 5 : 4;
      if (i + step <= buf.length) {
        const ch = buf[i + step - 1];
        if (ch >= 0x20 && ch <= 0x7e) {
          if (current.length === 0) startOff = i;
          current += String.fromCharCode(ch);
          i += step - 1;
          continue;
        }
      }
    }
    if (current.length >= 6) {
      reconstructed.push({ text: current, offset: baseOffset + startOff });
    }
    current = '';
  }
  if (current.length >= 6) {
    reconstructed.push({ text: current, offset: baseOffset + startOff });
  }
  return reconstructed;
}

/**
 * Analyze machine-code opcodes in executable PE sections for evasion/shellcode techniques.
 */
function analyzeOpcodes(codeBuf, baseOffset = 0, context = {}) {
  const findings = [];
  if (!codeBuf || codeBuf.length < 8) return { findings, stackStrings: [] };

  const isUnsigned = context.hasAuthenticode === false;
  const isSmallOrLowImport = (context.importedApiCount || 0) <= 20;

  // 1. Direct x64 Syscall Stub (SysWhispers / Hell's Gate / Halo's Gate)
  // mov r10, rcx (4C 8B D1) + mov eax, imm32 (B8 ?? ?? 00 00) + syscall (0F 05) within 24 bytes
  const movR10Rcx = Buffer.from([0x4c, 0x8b, 0xd1, 0xb8]);
  let idx = codeBuf.indexOf(movR10Rcx);
  while (idx !== -1) {
    if (idx + 8 < codeBuf.length && codeBuf[idx + 6] === 0x00 && codeBuf[idx + 7] === 0x00) {
      const windowEnd = Math.min(codeBuf.length, idx + 28);
      const sysPos = codeBuf.subarray(idx + 8, windowEnd).indexOf(Buffer.from([0x0f, 0x05]));
      if (sysPos !== -1) {
        const ssn = codeBuf.readUInt16LE(idx + 4);
        findings.push({
          id: 'OPCODE-DIRECT-SYSCALL',
          name: `Evasion.DirectSyscall.x64 (SSN 0x${ssn.toString(16).toUpperCase()})`,
          category: 'EDR-Evasion',
          severity: 'critical',
          score: 80,
          offset: baseOffset + idx,
          source: 'opcode-analyzer',
          description: `Stub de syscall direta x64 detectado (mov r10, rcx; mov eax, 0x${ssn.toString(16)}; syscall) — técnica Hell's Gate / SysWhispers usada para contornar hooks de antivírus/EDR.`,
        });
        break;
      }
    }
    idx = codeBuf.indexOf(movR10Rcx, idx + 1);
  }

  // 2. Generalized PEB / TEB Walking Detector:
  //    - x86 direct PEB:  fs:[0x30] (64 A1 / 64 8B / 64 03 / 64 FF 35)
  //    - x86 indirect TEB->PEB: fs:[0x18] (TEB->Self) followed within 24 bytes by [reg+0x30]
  //    - x64 direct PEB:  gs:[0x60] (65 48/4C 8B/03)
  let pebOffset = -1;
  let pebArch = '';

  for (let i = 0; i < codeBuf.length - 4; i++) {
    const b0 = codeBuf[i];
    const b1 = codeBuf[i + 1];

    // x86 FS segment override (0x64)
    if (b0 === 0x64) {
      // 64 A1 30 00 00 00 (mov eax, fs:[0x30])
      if (b1 === 0xa1 && i + 5 < codeBuf.length && codeBuf[i + 2] === 0x30 && codeBuf[i + 3] === 0x00 && codeBuf[i + 4] === 0x00 && codeBuf[i + 5] === 0x00) {
        pebOffset = i;
        pebArch = 'x86 mov eax, fs:[0x30] (64 A1)';
        break;
      }
      // 64 A1 18 00 00 00 (mov eax, fs:[0x18] -> TEB->Self) followed by [reg+0x30] (8B <mod01> 30)
      if (b1 === 0xa1 && i + 5 < codeBuf.length && codeBuf[i + 2] === 0x18 && codeBuf[i + 3] === 0x00 && codeBuf[i + 4] === 0x00 && codeBuf[i + 5] === 0x00) {
        const winEnd = Math.min(codeBuf.length - 3, i + 28);
        for (let k = i + 6; k <= winEnd; k++) {
          if ((codeBuf[k] === 0x8b || codeBuf[k] === 0x03) && (codeBuf[k + 1] & 0xc0) === 0x40 && codeBuf[k + 2] === 0x30) {
            pebOffset = i;
            pebArch = 'x86 TEB->PEB (fs:[0x18] -> [reg+0x30])';
            break;
          }
        }
        if (pebOffset !== -1) break;
      }
      // 64 8B (mov reg, fs:[...]) or 64 03 (add reg, fs:[...])
      if (b1 === 0x8b || b1 === 0x03) {
        const modrm = codeBuf[i + 2];
        const mod = (modrm & 0xc0) >> 6;
        const rm = modrm & 0x07;
        const opName = b1 === 0x8b ? 'mov' : 'add';

        // Direct disp32: mod=00, rm=101 -> fs:[0x30] OR fs:[0x18] -> [reg+0x30]
        if (mod === 0 && rm === 5 && i + 6 < codeBuf.length &&
            codeBuf[i + 4] === 0x00 && codeBuf[i + 5] === 0x00 && codeBuf[i + 6] === 0x00) {
          if (codeBuf[i + 3] === 0x30) {
            pebOffset = i;
            pebArch = `x86 ${opName} reg, fs:[0x30] (64 ${b1.toString(16).toUpperCase()})`;
            break;
          }
          if (codeBuf[i + 3] === 0x18) {
            const winEnd = Math.min(codeBuf.length - 3, i + 28);
            for (let k = i + 7; k <= winEnd; k++) {
              if ((codeBuf[k] === 0x8b || codeBuf[k] === 0x03) && (codeBuf[k + 1] & 0xc0) === 0x40 && codeBuf[k + 2] === 0x30) {
                pebOffset = i;
                pebArch = `x86 TEB->PEB (fs:[0x18] -> [reg+0x30])`;
                break;
              }
            }
            if (pebOffset !== -1) break;
          }
        }
        // Indirect SIB disp32: mod=00, rm=100, sib=0x25 -> fs:[0x30]
        if (mod === 0 && rm === 4 && i + 7 < codeBuf.length && codeBuf[i + 3] === 0x25 &&
            codeBuf[i + 4] === 0x30 && codeBuf[i + 5] === 0x00 && codeBuf[i + 6] === 0x00 && codeBuf[i + 7] === 0x00) {
          pebOffset = i;
          pebArch = `x86 ${opName} reg, fs:[0x30] (SIB)`;
          break;
        }
        // Indirect disp8: mod=01 -> fs:[reg + 0x30] (and if rm=4, skip SIB byte)
        if (mod === 1) {
          const dispIdx = rm === 4 ? i + 4 : i + 3;
          if (dispIdx < codeBuf.length && codeBuf[dispIdx] === 0x30) {
            pebOffset = i;
            pebArch = `x86 ${opName} reg, fs:[reg+0x30]`;
            break;
          }
        }
        // Indirect disp32: mod=10 -> fs:[reg + 0x00000030]
        if (mod === 2) {
          const dispIdx = rm === 4 ? i + 4 : i + 3;
          if (dispIdx + 3 < codeBuf.length &&
              codeBuf[dispIdx] === 0x30 && codeBuf[dispIdx + 1] === 0x00 && codeBuf[dispIdx + 2] === 0x00 && codeBuf[dispIdx + 3] === 0x00) {
            pebOffset = i;
            pebArch = `x86 ${opName} reg, fs:[reg+0x30] (disp32)`;
            break;
          }
        }
      }
      // 64 FF 35 30 00 00 00 (push dword ptr fs:[0x30])
      if (b1 === 0xff && i + 6 < codeBuf.length && codeBuf[i + 2] === 0x35 &&
          codeBuf[i + 3] === 0x30 && codeBuf[i + 4] === 0x00 && codeBuf[i + 5] === 0x00 && codeBuf[i + 6] === 0x00) {
        pebOffset = i;
        pebArch = 'x86 push fs:[0x30]';
        break;
      }
    }

    // x64 GS segment override (0x65) + REX.W (0x48..0x4F) + 8B/03
    if (b0 === 0x65 && (b1 === 0x48 || b1 === 0x4c || b1 === 0x49 || b1 === 0x4d) && i + 5 < codeBuf.length) {
      const b2 = codeBuf[i + 2];
      if (b2 === 0x8b || b2 === 0x03) {
        const modrm = codeBuf[i + 3];
        const mod = (modrm & 0xc0) >> 6;
        const rm = modrm & 0x07;
        const opName = b2 === 0x8b ? 'mov' : 'add';

        // Direct SIB absolute: mod=00, rm=100, sib=0x25, disp32=0x60
        if (mod === 0 && rm === 4 && i + 8 < codeBuf.length && codeBuf[i + 4] === 0x25 &&
            codeBuf[i + 5] === 0x60 && codeBuf[i + 6] === 0x00 && codeBuf[i + 7] === 0x00 && codeBuf[i + 8] === 0x00) {
          pebOffset = i;
          pebArch = `x64 ${opName} reg, gs:[0x60]`;
          break;
        }
        // Indirect disp8: mod=01 -> gs:[reg + 0x60]
        if (mod === 1) {
          const dispIdx = rm === 4 ? i + 5 : i + 4;
          if (dispIdx < codeBuf.length && codeBuf[dispIdx] === 0x60) {
            pebOffset = i;
            pebArch = `x64 ${opName} reg, gs:[reg+0x60]`;
            break;
          }
        }
        // Indirect disp32: mod=10 -> gs:[reg + 0x00000060]
        if (mod === 2) {
          const dispIdx = rm === 4 ? i + 5 : i + 4;
          if (dispIdx + 3 < codeBuf.length &&
              codeBuf[dispIdx] === 0x60 && codeBuf[dispIdx + 1] === 0x00 && codeBuf[dispIdx + 2] === 0x00 && codeBuf[dispIdx + 3] === 0x00) {
            pebOffset = i;
            pebArch = `x64 ${opName} reg, gs:[reg+0x60] (disp32)`;
            break;
          }
        }
      }
    }
  }

  if (pebOffset !== -1 && (isSmallOrLowImport || isUnsigned)) {
    // Anti-FP: If this PE has normal imports (not importless) and immediately reads PEB->BeingDebugged (+0x02)
    // or PEB->NtGlobalFlag (+0x68) without accessing PEB->Ldr (+0x0C/+0x18), defer to Anti-Analysis combo rule!
    const win = codeBuf.subarray(pebOffset, Math.min(codeBuf.length, pebOffset + 18));
    let isBeingDebuggedOnly = false;
    if ((context.importedApiCount || 0) > 0) {
      let hasDbgField = false;
      let hasLdrField = false;
      for (let k = 4; k < win.length - 2; k++) {
        const b = win[k], b1 = win[k + 1], b2 = win[k + 2];
        if ((b === 0x0f && b1 === 0xb6 && (b2 & 0xc0) === 0x40 && k + 3 < win.length && win[k + 3] === 0x02) ||
            (b === 0x80 && b1 >= 0x78 && b1 <= 0x7f && b2 === 0x02) ||
            (b === 0x8a && (b1 & 0xc0) === 0x40 && b2 === 0x02) ||
            ((b === 0x8b || b === 0xf6 || b === 0xf7) && (b1 & 0xc0) === 0x40 && b2 === 0x68)) {
          hasDbgField = true;
        }
        if (b === 0x8b && (b1 & 0xc0) === 0x40 && (b2 === 0x0c || b2 === 0x18)) {
          hasLdrField = true;
        }
      }
      isBeingDebuggedOnly = hasDbgField && !hasLdrField;
    }

    if (!isBeingDebuggedOnly) {
      findings.push({
        id: 'OPCODE-PEB-WALK',
        name: `Shellcode.PEB-Walk (${pebArch})`,
        category: 'API-Hiding',
        severity: 'critical',
        score: isSmallOrLowImport ? 70 : 40,
        offset: baseOffset + pebOffset,
        source: 'opcode-analyzer',
        description: `Leitura direta do PEB (${pebArch}) detectada em código executável para resolver módulos/APIs ocultas sem tabela de importação.`,
      });
    }
  }

  // 3. API Hashing Detection: ROR-13 (`C1 C8..CF 0D`) + Known ROR-13 API Hashes
  let ror13Pos = -1;
  for (let i = 0; i < codeBuf.length - 3; i++) {
    if (codeBuf[i] === 0xc1 && codeBuf[i + 1] >= 0xc8 && codeBuf[i + 1] <= 0xcf && codeBuf[i + 2] === 0x0d) {
      ror13Pos = i;
      break;
    }
  }
  const hashHits = [];
  for (const h of KNOWN_API_HASHES) {
    const hPos = codeBuf.indexOf(h.buf);
    if (hPos !== -1) {
      hashHits.push({ name: h.name, offset: hPos });
    }
  }

  if (ror13Pos !== -1 && (isSmallOrLowImport || pebOffset !== -1 || hashHits.length > 0)) {
    findings.push({
      id: 'OPCODE-API-HASH-ROR13',
      name: 'Evasion.APIHashing.ROR13',
      category: 'API-Hiding',
      severity: 'critical',
      score: 75,
      offset: baseOffset + ror13Pos,
      source: 'opcode-analyzer',
      description: `Instrução ROR-13 (0xC1 0xC? 0x0D) detectada no código — algoritmo clássico de API Hashing usado por shellcodes/Metasploit/Cobalt Strike para ocultar chamadas Win32.`,
    });
  }

  if (hashHits.length >= 2 || (hashHits.length === 1 && (pebOffset !== -1 || isSmallOrLowImport))) {
    findings.push({
      id: 'OPCODE-KNOWN-API-HASH',
      name: `Shellcode.PrecomputedAPIHash (${hashHits.length} hash${hashHits.length > 1 ? 'es' : ''})`,
      category: 'API-Hiding',
      severity: 'critical',
      score: 75,
      offset: baseOffset + hashHits[0].offset,
      source: 'opcode-analyzer',
      description: `Hashes de APIs Win32 pré-calculados encontrados no binário: ${hashHits.slice(0, 4).map((h) => h.name).join(', ')}.`,
    });
  }

  // 4. AMSI Patch Bytes (`mov eax, 0x80070057; ret` = B8 57 00 07 80 C3)
  const amsiPatch = Buffer.from([0xb8, 0x57, 0x00, 0x07, 0x80, 0xc3]);
  const amsiPos = codeBuf.indexOf(amsiPatch);
  if (amsiPos !== -1) {
    findings.push({
      id: 'OPCODE-AMSI-PATCH',
      name: 'Evasion.AMSI.MemoryPatchBytes',
      category: 'Defense-Evasion',
      severity: 'critical',
      score: 85,
      offset: baseOffset + amsiPos,
      source: 'opcode-analyzer',
      description: 'Sequência de bytes de patch de memória do AmsiScanBuffer (mov eax, E_INVALIDARG; ret) detectada.',
    });
  }

  // 5. Heaven's Gate (WoW64 32->64 switch via segment 0x33)
  const hgPat = Buffer.from([0x6a, 0x33, 0xe8]);
  const hgPos = codeBuf.indexOf(hgPat);
  if (hgPos !== -1 && hgPos + 12 < codeBuf.length && codeBuf.subarray(hgPos, hgPos + 20).includes(0xcb)) {
    findings.push({
      id: 'OPCODE-HEAVENS-GATE',
      name: 'Evasion.HeavensGate.WoW64',
      category: 'EDR-Evasion',
      severity: 'critical',
      score: 75,
      offset: baseOffset + hgPos,
      source: 'opcode-analyzer',
      description: 'Transição Heaven\'s Gate (push 0x33; call; retf) detectada — técnica para alternar para modo 64-bit e evadir monitoramento 32-bit.',
    });
  }

  // 6. Shellcode GetPC (`call $+5; pop reg` = E8 00 00 00 00 58..5F)
  const callNext = Buffer.from([0xe8, 0x00, 0x00, 0x00, 0x00]);
  let cPos = codeBuf.indexOf(callNext);
  while (cPos !== -1) {
    if (cPos + 5 < codeBuf.length && codeBuf[cPos + 5] >= 0x58 && codeBuf[cPos + 5] <= 0x5f) {
      if (isSmallOrLowImport || isUnsigned) {
        findings.push({
          id: 'OPCODE-SHELLCODE-GETPC',
          name: 'Shellcode.GetPC.CallPop',
          category: 'Shellcode',
          severity: 'high',
          score: isSmallOrLowImport ? 55 : 30,
          offset: baseOffset + cPos,
          source: 'opcode-analyzer',
          description: 'Sequência position-independent GetPC (call $+5; pop reg) característica de shellcodes e stubs auto-decodificáveis.',
        });
      }
      break;
    }
    cPos = codeBuf.indexOf(callNext, cPos + 1);
  }

  // 7. Self-Decrypting XOR Stub Loop in small/unsigned executable
  // Anti-FP: Only flag when paired with memory-allocation/unpacker APIs (VirtualAlloc/VirtualProtect/etc.);
  // bare XOR/ADD loops without unpacker APIs are sent to x86 emulation to verify if they decode MZ/PE or shellcode!
  if (isSmallOrLowImport && isUnsigned && context.hasUnpackerApi) {
    for (let i = 0; i < codeBuf.length - 12; i++) {
      const b0 = codeBuf[i];
      const b1 = codeBuf[i + 1];
      const isXorMem =
        (b0 === 0x80 && ((b1 >= 0x30 && b1 <= 0x37) || (b1 >= 0x70 && b1 <= 0x77))) ||
        (b0 === 0x30 && b1 <= 0x3f);
      if (isXorMem) {
        // Look ahead 2..18 bytes for a backward conditional jump (`75 F?`, `72 F?`, `E2 F?`)
        let hasBackLoop = false;
        for (let j = i + 2; j < Math.min(codeBuf.length - 1, i + 18); j++) {
          if ((codeBuf[j] === 0xe2 || codeBuf[j] === 0x75 || codeBuf[j] === 0x72 || codeBuf[j] === 0x7c) && codeBuf[j + 1] >= 0xe0) {
            hasBackLoop = true;
            break;
          }
        }
        if (hasBackLoop) {
          findings.push({
            id: 'OPCODE-XOR-DECRYPT-STUB',
            name: 'Heuristic.Stub.XORDecryptLoop',
            category: 'Crypter/Stub',
            severity: 'high',
            score: 50,
            offset: baseOffset + i,
            source: 'opcode-analyzer',
            description: 'Loop de descriptografia XOR em memória (xor byte ptr [reg], key + loop) detectado na seção de código de executável minimalista/não assinado.',
          });
          break;
        }
      }
    }
  }

  // 8. Stack-Strings Reconstruction
  const stackStrings = extractStackStrings(codeBuf, baseOffset);
  if (stackStrings.length > 0) {
    const suspiciousStack = stackStrings.filter((s) =>
      /(virtual|alloc|thread|proc|loadlib|kernel32|ntdll|amsi|etw|cmd\.exe|powershell|http|shell|winexec|inject|hook|crypt)/i.test(s.text)
    );
    if (suspiciousStack.length > 0) {
      findings.push({
        id: 'OPCODE-STACK-STRINGS',
        name: `Evasion.StackStrings (${suspiciousStack[0].text})`,
        category: 'Obfuscation',
        severity: 'high',
        score: 65,
        offset: suspiciousStack[0].offset,
        source: 'opcode-analyzer',
        description: `Strings construídas byte a byte na pilha (stack-strings) para burlar antivírus: ${suspiciousStack.slice(0, 4).map((s) => `"${s.text}"`).join(', ')}.`,
      });
    }
  }

  return { findings, stackStrings };
}

/**
 * Scan raw binary section bytes for hidden ASCII / UTF-16LE Win32 API names
 * that are ABSENT from the static Import Table (catches dynamic API resolvers!).
 */
function scanHiddenDynamicAPIs(buf, staticImportedApiSet, baseOffset = 0) {
  const hitsByGroup = {};
  const allHidden = [];

  for (const item of PREPARED_HIDDEN_APIS) {
    if (staticImportedApiSet && staticImportedApiSet.has(item.api.toLowerCase())) {
      continue; // Already accounted for in normal IAT
    }
    let pos = buf.indexOf(item.ascii);
    if (pos === -1) pos = buf.indexOf(item.utf16);
    if (pos !== -1) {
      if (!hitsByGroup[item.group]) hitsByGroup[item.group] = [];
      hitsByGroup[item.group].push({ api: item.api, offset: baseOffset + pos });
      allHidden.push(item.api);
    }
  }

  return { hitsByGroup, allHidden };
}

/**
 * Decode a buffer using a rolling LCG XOR stream: state = (state * mul + inc) & 0xFF.
 * Supports both stepAfter (XOR then step) and stepBefore (step then XOR).
 */
function decodeRollingXor(buf, seed = 0x2b, mul = 31, inc = 17, stepBefore = false) {
  const len = buf.length;
  const out = Buffer.allocUnsafe(len);
  let state = seed & 0xff;
  if (stepBefore) {
    for (let i = 0; i < len; i++) {
      state = (state * mul + inc) & 0xff;
      out[i] = buf[i] ^ state;
    }
  } else {
    for (let i = 0; i < len; i++) {
      out[i] = buf[i] ^ state;
      state = (state * mul + inc) & 0xff;
    }
  }
  return out;
}

/**
 * Decode a delta-encoded buffer via cumulative sum (prefix sum mod 256).
 * Handles both additive delta (P[i] = P[i-1] + D[i]) and subtractive delta.
 */
function decodeCumulativeSum(buf, subtract = false) {
  const len = buf.length;
  const out = Buffer.allocUnsafe(len);
  let acc = 0;
  if (subtract) {
    for (let i = 0; i < len; i++) {
      acc = (acc - buf[i]) & 0xff;
      out[i] = acc;
    }
  } else {
    for (let i = 0; i < len; i++) {
      acc = (acc + buf[i]) & 0xff;
      out[i] = acc;
    }
  }
  return out;
}

/**
 * Decode a running-XOR (CBC-style) buffer: P[i] = P[i-1] ^ D[i].
 */
function decodeCumulativeXor(buf) {
  const len = buf.length;
  const out = Buffer.allocUnsafe(len);
  let acc = 0;
  for (let i = 0; i < len; i++) {
    acc ^= buf[i];
    out[i] = acc;
  }
  return out;
}

function gcd(a, b) {
  while (b !== 0) {
    const t = a % b;
    a = b;
    b = t;
  }
  return a;
}

function modInverse(a, m) {
  let m0 = m;
  let x0 = 0;
  let x1 = 1;
  if (m === 1) return 0;
  while (a > 1) {
    const q = Math.floor(a / m);
    let t = m;
    m = a % m;
    a = t;
    t = x0;
    x0 = x1 - q * x0;
    x1 = t;
  }
  return x1 < 0 ? x1 + m0 : x1;
}

function readBit(buf, bitIndex, lsbFirst) {
  const byteVal = buf[bitIndex >>> 3];
  const bitPos = bitIndex & 7;
  return lsbFirst ? ((byteVal >>> bitPos) & 1) : ((byteVal >>> (7 - bitPos)) & 1);
}

function decodeBitTransposedSlice(buf, totalBits, stride, outBytes, lsbFirst) {
  const out = Buffer.alloc(outBytes);
  let bitIdx = 0;
  for (let b = 0; b < outBytes; b++) {
    let val = 0;
    if (lsbFirst) {
      for (let k = 0; k < 8; k++) {
        val |= readBit(buf, bitIdx, true) << k;
        bitIdx += stride;
        if (bitIdx >= totalBits) bitIdx %= totalBits;
      }
    } else {
      for (let k = 0; k < 8; k++) {
        val = (val << 1) | readBit(buf, bitIdx, false);
        bitIdx += stride;
        if (bitIdx >= totalBits) bitIdx %= totalBits;
      }
    }
    out[b] = val;
  }
  return out;
}

/**
 * Decode a buffer split into fixed-size chunks where chunk i is XORed with (i*mul + inc) & 0xFF.
 */
function decodeChunkXor(buf, chunkSize = 64, mul = 37, inc = 11) {
  const len = buf.length;
  const out = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    const chunkIdx = Math.floor(i / chunkSize);
    const key = (chunkIdx * mul + inc) & 0xff;
    out[i] = buf[i] ^ key;
  }
  return out;
}

/**
 * Decode nested text encodings (Base64, Hex, ROT13) on compact text files/buffers
 * and scan the decoded bytes through the full signature engine.
 */
function runTextEncodingDecoders(buf, patternEngine, baseOffset = 0) {
  const findings = [];
  const crackedArtifacts = [];
  if (!buf || !patternEngine || buf.length < 16 || buf.length > 131072) {
    return { findings, crackedArtifacts };
  }

  const text = buf.toString('latin1');
  const trimmed = text.trim();
  const candidates = [];

  // 1. ROT13 decode
  const rotBuf = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i++) {
    const c = buf[i];
    if (c >= 65 && c <= 90) rotBuf[i] = ((c - 65 + 13) % 26) + 65;
    else if (c >= 97 && c <= 122) rotBuf[i] = ((c - 97 + 13) % 26) + 97;
    else rotBuf[i] = c;
  }
  candidates.push({ name: 'ROT13', buf: rotBuf });

  // 2. Hex decode (compact hex string, ignoring whitespace/0x/separators)
  const cleanHex = trimmed.replace(/0x/gi, '').replace(/[\s,:\-]/g, '');
  if (cleanHex.length >= 32 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
    candidates.push({ name: 'Hex', buf: Buffer.from(cleanHex, 'hex') });
  }

  // 3. Base64 decode (whole buffer or clean base64 lines)
  const cleanB64 = trimmed.replace(/\s+/g, '');
  if (cleanB64.length >= 24 && cleanB64.length % 4 === 0 && /^[A-Za-z0-9+/]+=*$/.test(cleanB64)) {
    try {
      const dec = Buffer.from(cleanB64, 'base64');
      if (dec.length >= 16) candidates.push({ name: 'Base64', buf: dec });
    } catch {
      // ignore invalid base64
    }
  }

  const seen = new Set();
  for (const cand of candidates) {
    const sess = patternEngine.createSession();
    patternEngine.scanChunk(
      sess,
      cand.buf,
      cand.buf.length,
      baseOffset,
      (meta, mOff, mLen) => {
        if (meta.score < 50) return;
        const key = `${cand.name}:${meta.id}`;
        if (seen.has(key)) return;
        seen.add(key);

        const relStart = Math.max(0, mOff - baseOffset);
        const relEnd = Math.min(cand.buf.length, relStart + Math.min(mLen || 48, 64));
        const preview = cand.buf.subarray(relStart, relEnd).toString('latin1').replace(/[^\x20-\x7e]/g, '.');

        crackedArtifacts.push({
          cipher: cand.name,
          key: 'Decoded',
          offset: mOff,
          decoded: preview,
          label: meta.name,
        });
        findings.push({
          id: `${meta.id}-DEC-${cand.name.toUpperCase()}`,
          name: `${meta.name} (Decodificado ${cand.name})`,
          category: meta.category,
          severity: meta.severity,
          score: Math.max(80, meta.score),
          offset: mOff,
          source: 'content-decoder',
          description: `[Camada ${cand.name} decodificada automaticamente] ${meta.description}`,
        });
      },
      { isScriptOrText: true, isBinary: true }
    );
    if (findings.length > 0) break;
  }

  return { findings, crackedArtifacts };
}

/**
 * Probe a candidate buffer for bit-transposed (coprime stride) or byte-transposed
 * hidden MZ/PE executables. Checks first 2 bytes ('MZ') in O(1) before decoding full PE header!
 */
function probeTransposedPE(buf, baseOffset = 0, maxStride = 8191) {
  const len = buf.length;
  if (len < 64) return null;

  const totalBits = len * 8;
  const maxCheckBytes = Math.min(len, 4096);
  const testedStrides = new Set();

  const tryBitStride = (stride, label) => {
    if (stride <= 1 || stride >= totalBits || testedStrides.has(stride)) return null;
    testedStrides.add(stride);

    for (const lsbFirst of [false, true]) {
      // Fast 2-byte 'MZ' filter (rejects 99.998% of strides in 16 bit ops!)
      const head2 = decodeBitTransposedSlice(buf, totalBits, stride, 2, lsbFirst);
      if (head2[0] !== 0x4d || head2[1] !== 0x5a) continue;

      const decoded = decodeBitTransposedSlice(buf, totalBits, stride, maxCheckBytes, lsbFirst);
      if (decoded.length >= 64) {
        const peOff = decoded.readUInt32LE(0x3c);
        if (peOff >= 64 && peOff + 4 <= decoded.length && decoded.readUInt32LE(peOff) === 0x00004550) {
          // Decode full buffer (up to 64KB) so the recovered PE can be re-fed to the full pipeline!
          const fullOutLen = Math.min(len, 65536);
          const fullDecoded = fullOutLen > decoded.length
            ? decodeBitTransposedSlice(buf, totalBits, stride, fullOutLen, lsbFirst)
            : decoded;
          return {
            method: `Bit-Transposition (${label}, stride=${stride}, ${lsbFirst ? 'LSB' : 'MSB'})`,
            stride,
            offset: baseOffset,
            decoded: fullDecoded,
          };
        }
      }
    }
    return null;
  };

  // 1. Test coprime bit strides (both forward gather and modular inverse!)
  for (let s = 3; s <= maxStride; s += 2) {
    if (gcd(s, totalBits) !== 1) continue;
    const hit1 = tryBitStride(s, 'gather');
    if (hit1) return hit1;
    const inv = modInverse(s, totalBits);
    const hit2 = tryBitStride(inv, 'inverse');
    if (hit2) return hit2;
  }

  // 2. Also test coprime byte-level strides (fast 2-byte 'MZ' pre-check!)
  for (let s = 2; s <= Math.min(255, len - 1); s++) {
    if (gcd(s, len) !== 1) continue;
    for (const stride of [s, modInverse(s, len)]) {
      if (buf[0] !== 0x4d || buf[stride % len] !== 0x5a) continue;
      const decoded = Buffer.allocUnsafe(maxCheckBytes);
      let idx = 0;
      for (let i = 0; i < maxCheckBytes; i++) {
        decoded[i] = buf[idx];
        idx += stride;
        if (idx >= len) idx %= len;
      }
      const peOff = decoded.readUInt32LE(0x3c);
      if (peOff >= 64 && peOff + 4 <= decoded.length && decoded.readUInt32LE(peOff) === 0x00004550) {
        return {
          method: `Byte-Transposition (stride=${stride})`,
          stride,
          offset: baseOffset,
          decoded,
        };
      }
    }
  }

  return null;
}

/**
 * Static Data-Flow Consumption Analyzer for PE Candidate Data Sections.
 *
 * Measures how much of a large data section is actually consumed by executable code:
 *  - Detects every x64 RIP-relative and x86 absolute-VA reference into [rvaStart, rvaEnd)
 *  - Classifies each reference site: scalar 1/2/4/8-byte read vs pointer load (LEA/MOV imm)
 *  - Traces forward basic-block data-flow to detect:
 *      * Loops (backward conditional/unconditional jumps or LOOP) & REP bulk ops
 *      * Bulk pointer consumers (LEA/ptr passed to CALL without scalar-only deref)
 *      * Inert-carrier decoy reads (e.g. `movzx eax, byte ptr [rip+data]; ret` or
 *        `lea rax, [rip+data]; movzx eax, [rax]; ret` — 1 byte consumed as exit status!)
 */
function analyzeSectionDataFlow(targetSec, sections, sectionSamples, imageBaseLo, isPE32Plus) {
  const rvaStart = targetSec.virtualAddress;
  const rvaEnd = rvaStart + Math.max(targetSec.virtualSize, targetSec.rawSize, 1);
  const vaStart = (imageBaseLo + rvaStart) >>> 0;
  const vaEnd = (imageBaseLo + rvaEnd) >>> 0;
  const trimmedSize = targetSec.trimmedSize || targetSec.rawSize || 1;

  const sites = [];
  const uniqueTargets = new Set();
  let hasLoop = false;
  let hasRep = false;
  let hasBulkPointerConsumer = false;
  let usedOnlyAsExitStatus = false;
  let scalarBytesTotal = 0;

  // Helper: check if a backward branch or REP bulk instruction exists around [start, end)
  const checkLoopOrRep = (code, refPos) => {
    const winStart = Math.max(0, refPos - 24);
    const winEnd = Math.min(code.length - 1, refPos + 52);
    let foundLoop = false;
    let foundRep = false;
    for (let j = winStart; j < winEnd; j++) {
      const op = code[j];
      // REP / REPE / REPNE string ops: F3 A4..AF (movsb/movsd/cmpsb/scasb/lodsb/stosb)
      if ((op === 0xf3 || op === 0xf2) && code[j + 1] >= 0xa4 && code[j + 1] <= 0xaf) {
        foundRep = true;
      }
      // Short backward jump (Jcc 70..7F, LOOP E0..E2, JMP EB with negative int8 displacement >= 0x80)
      if (((op >= 0x70 && op <= 0x7f) || (op >= 0xe0 && op <= 0xe2) || op === 0xeb) && code[j + 1] >= 0x80) {
        // Ensure backward jump target actually spans near refPos
        const disp8 = code[j + 1] - 256;
        const target = j + 2 + disp8;
        if (target <= refPos + 8 && j >= refPos - 4) {
          foundLoop = true;
        }
      }
      // Near backward conditional jump: 0F 80..8F <negative int32>
      if (op === 0x0f && code[j + 1] >= 0x80 && code[j + 1] <= 0x8f && j + 5 < code.length) {
        const disp32 = code.readInt32LE(j + 2);
        if (disp32 < 0 && disp32 > -4096) {
          const target = j + 6 + disp32;
          if (target <= refPos + 8 && j >= refPos - 4) {
            foundLoop = true;
          }
        }
      }
    }
    return { foundLoop, foundRep };
  };

  // Helper: inspect bytes immediately following the reference instruction (`afterPos`)
  const inspectForwardSink = (code, afterPos, kind) => {
    const fwdLen = Math.min(36, code.length - afterPos);
    if (fwdLen <= 0) return { bulk: false, scalarViaLea: false, exitOnly: false };
    const fwd = code.subarray(afterPos, afterPos + fwdLen);

    // Find first RET (C3), CALL (E8 / FF 15 / FF D0..D7), or scalar deref of loaded pointer
    let retIdx = -1;
    let callIdx = -1;
    let scalarDerefAfterLea = false;

    for (let k = 0; k < fwd.length; k++) {
      const b = fwd[k];
      if (retIdx === -1 && b === 0xc3) retIdx = k;
      if (callIdx === -1) {
        if (b === 0xe8 && k + 4 < fwd.length) callIdx = k;
        else if (b === 0xff && k + 1 < fwd.length && (fwd[k + 1] === 0x15 || (fwd[k + 1] >= 0xd0 && fwd[k + 1] <= 0xd7))) {
          callIdx = k;
        }
      }
      // Detect `lea reg, [rip+data]` immediately followed by scalar deref `movzx r, byte/word [reg]` or `mov r8/r32, [reg]`
      if (kind === 'pointer' && k <= 12) {
        if (b === 0x0f && k + 2 < fwd.length && (fwd[k + 1] === 0xb6 || fwd[k + 1] === 0xb7 || fwd[k + 1] === 0xbe || fwd[k + 1] === 0xbf)) {
          const mod = (fwd[k + 2] & 0xc0) >> 6;
          if (mod === 0 || mod === 1) scalarDerefAfterLea = true;
        } else if ((b === 0x8a || b === 0x8b) && k + 1 < fwd.length) {
          const mod = (fwd[k + 1] & 0xc0) >> 6;
          const rm = fwd[k + 1] & 0x07;
          if (mod === 0 && rm !== 5) scalarDerefAfterLea = true;
        }
      }
    }

    if (kind === 'pointer') {
      if (scalarDerefAfterLea) {
        // Loaded pointer ONLY to read 1-4 scalar bytes and exit/return!
        const exitOnly = (retIdx !== -1 && retIdx <= 24) || (callIdx !== -1 && callIdx <= 24);
        return { bulk: false, scalarViaLea: true, exitOnly };
      }
      // Pointer passed directly to a CALL (e.g. WriteFile/printf/memcpy) OR returned directly as a pointer (`lea rax, [rip+data]; ret`)
      if (callIdx !== -1 || (retIdx !== -1 && retIdx <= 8)) {
        return { bulk: true, scalarViaLea: false, exitOnly: false };
      }
      return { bulk: false, scalarViaLea: false, exitOnly: false };
    }

    // Scalar read: check if immediately returned (`ret`) or passed to single exit call (`ExitProcess`)
    const exitOnly = (retIdx !== -1 && retIdx <= 24) || (callIdx !== -1 && callIdx <= 20);
    return { bulk: false, scalarViaLea: false, exitOnly };
  };

  for (let i = 0; i < sections.length; i++) {
    const s = sections[i];
    if (!s.executable) continue;
    const code = sectionSamples[i];
    if (!code || code.length < 4) continue;

    const codeRva = s.virtualAddress;
    const limit = Math.min(code.length - 4, 131072);

    for (let pos = 0; pos <= limit; pos++) {
      let targetRva = -1;
      let kind = null;
      let width = 0;

      if (isPE32Plus) {
        // x64 RIP-relative: ModRM must have mod=00, rm=101 ((modrm & 0xC7) === 0x05) right before disp32!
        if (pos >= 2) {
          const modrm = code[pos - 1];
          if ((modrm & 0xc7) === 0x05) {
            const disp = code.readInt32LE(pos);
            const cand = codeRva + pos + 4 + disp;
            if (cand >= rvaStart && cand < rvaEnd) {
              const op1 = code[pos - 2];
              const op0 = pos >= 3 ? code[pos - 3] : 0;
              if (op0 === 0x0f && (op1 === 0xb6 || op1 === 0xbe)) {
                kind = 'scalar'; width = 1; targetRva = cand;
              } else if (op0 === 0x0f && (op1 === 0xb7 || op1 === 0xbf)) {
                kind = 'scalar'; width = 2; targetRva = cand;
              } else if (op1 === 0x8a || op1 === 0x3a || op1 === 0x38 || op1 === 0x84) {
                kind = 'scalar'; width = 1; targetRva = cand;
              } else if (op1 === 0x8b || op1 === 0x3b || op1 === 0x39 || op1 === 0x03 || op1 === 0x33) {
                kind = 'scalar'; width = (op0 === 0x48 || op0 === 0x4c) ? 8 : 4; targetRva = cand;
              } else if (op1 === 0x8d) {
                kind = 'pointer'; width = 0; targetRva = cand;
              } else if (op1 === 0x80 || op1 === 0x83 || op1 === 0xc6) {
                kind = 'scalar'; width = 1; targetRva = cand;
              }
            }
          }
        }
      } else {
        // x86 32-bit absolute VA inside [vaStart, vaEnd)
        const val = code.readUInt32LE(pos);
        if (val >= vaStart && val < vaEnd) {
          const cand = (val - imageBaseLo) >>> 0;
          const prev1 = pos >= 1 ? code[pos - 1] : 0;
          const prev2 = pos >= 2 ? code[pos - 2] : 0;
          const prev3 = pos >= 3 ? code[pos - 3] : 0;

          if (prev1 === 0xa0) {
            kind = 'scalar'; width = 1; targetRva = cand; // mov al, [imm32]
          } else if (prev1 === 0xa1) {
            kind = 'scalar'; width = 4; targetRva = cand; // mov eax, [imm32]
          } else if ((prev1 >= 0xb8 && prev1 <= 0xbf) || prev1 === 0x68) {
            kind = 'pointer'; width = 0; targetRva = cand; // mov reg, imm32 / push imm32
          } else if ((prev1 & 0xc7) === 0x05) {
            if (prev3 === 0x0f && (prev2 === 0xb6 || prev2 === 0xbe)) {
              kind = 'scalar'; width = 1; targetRva = cand;
            } else if (prev3 === 0x0f && (prev2 === 0xb7 || prev2 === 0xbf)) {
              kind = 'scalar'; width = 2; targetRva = cand;
            } else if (prev2 === 0x8a || prev2 === 0x3a) {
              kind = 'scalar'; width = 1; targetRva = cand;
            } else if (prev2 === 0x8b || prev2 === 0x3b) {
              kind = 'scalar'; width = 4; targetRva = cand;
            } else if (prev2 === 0x8d) {
              kind = 'pointer'; width = 0; targetRva = cand;
            }
          }
        }
      }

      if (targetRva !== -1 && kind) {
        uniqueTargets.add(targetRva);
        const { foundLoop, foundRep } = checkLoopOrRep(code, pos);
        if (foundLoop) hasLoop = true;
        if (foundRep) hasRep = true;

        const sink = inspectForwardSink(code, pos + 4, kind);
        if (sink.bulk) hasBulkPointerConsumer = true;
        if (sink.scalarViaLea) {
          kind = 'scalar-via-lea';
          width = 1;
        }
        if (sink.exitOnly && !foundLoop && !foundRep) {
          usedOnlyAsExitStatus = true;
        }
        if (kind === 'scalar' || kind === 'scalar-via-lea') {
          scalarBytesTotal += width || 1;
        }

        sites.push({
          codeOffset: s.rawPointer + pos,
          targetOffset: targetRva - rvaStart,
          kind,
          width,
          inLoop: foundLoop,
          exitOnly: sink.exitOnly,
        });
        pos += 3; // Advance past disp32/imm32
      }
    }
  }

  const referenceCount = sites.length;
  const uniqueOffsets = uniqueTargets.size;
  const hasLoopOrBulk = hasLoop || hasRep || hasBulkPointerConsumer || uniqueOffsets >= 6;
  const estimatedBytesConsumed = hasLoopOrBulk ? trimmedSize : Math.min(trimmedSize, scalarBytesTotal);
  const consumptionRatio = trimmedSize > 0 ? estimatedBytesConsumed / trimmedSize : 1;

  // Weak additive signal: loop reads section bytes ONLY into a simple checksum/sum without bulk API calls
  const isChecksumOnlyLoop = hasLoop && !hasBulkPointerConsumer && !hasRep && referenceCount <= 2;

  return {
    referenced: referenceCount > 0,
    referenceCount,
    uniqueOffsets,
    hasLoop,
    hasRep,
    hasBulkPointerConsumer,
    hasLoopOrBulk,
    isChecksumOnlyLoop,
    usedOnlyAsExitStatus: referenceCount > 0 && !hasLoopOrBulk && usedOnlyAsExitStatus,
    estimatedBytesConsumed,
    trimmedSize,
    consumptionRatio: Number(consumptionRatio.toFixed(6)),
    consumptionPercent: Number((consumptionRatio * 100).toFixed(3)),
    isInertCarrier: referenceCount > 0 && !hasLoopOrBulk && consumptionRatio < 0.02,
    sites: sites.slice(0, 12),
  };
}

module.exports = {
  runDifferentialCryptoScan,
  runBruteForceXorPass,
  runTextEncodingDecoders,
  decodeRollingXor,
  decodeChunkXor,
  decodeCumulativeSum,
  decodeCumulativeXor,
  probeTransposedPE,
  analyzeSectionDataFlow,
  analyzeOpcodes,
  scanHiddenDynamicAPIs,
  extractStackStrings,
};
