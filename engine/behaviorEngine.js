'use strict';

const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', 'data');
const AUDIT_LOG_PATH = path.join(DATA_DIR, 'audit.jsonl');

// ============================================================================
// 1. Behavioral API N-Gram & Sequence Rules (Emulator Trace Evaluator)
// ============================================================================
function evaluateApiTraceNGrams(apiTrace) {
  const findings = [];
  if (!Array.isArray(apiTrace) || apiTrace.length === 0) return findings;

  const norm = apiTrace.map((e) => ({
    name: String(e.api || '').toLowerCase(),
    strArg: String(e.strArg || '').toLowerCase(),
    step: e.step || 0,
  }));

  const findSeqWithin = (groups, maxWindow = 6) => {
    for (let i = 0; i < norm.length; i++) {
      if (!groups[0].some((g) => norm[i].name.includes(g))) continue;
      let gIdx = 1;
      let last = i;
      for (let j = i + 1; j < Math.min(norm.length, i + maxWindow) && gIdx < groups.length; j++) {
        if (groups[gIdx].some((g) => norm[j].name.includes(g))) {
          gIdx++;
          last = j;
        }
      }
      if (gIdx === groups.length) {
        return norm.slice(i, last + 1).map((x) => x.name).join(' -> ');
      }
    }
    return null;
  };

  // Rule 1: Process Injection Sequence (AllocVM -> WriteVM -> CreateRemoteThread within 6 calls)
  const injSeq = findSeqWithin([
    ['virtualallocex', 'ntallocatevirtualmemory'],
    ['writeprocessmemory', 'ntwritevirtualmemory'],
    ['createremotethread', 'ntcreatethreadex', 'rtlcreateuserthread'],
  ], 6);
  if (injSeq) {
    findings.push({
      id: 'BEH-NGRAM-INJECT',
      name: 'Behavior.Sequence.ProcessInjection',
      category: 'Behavioral-Injection',
      severity: 'critical',
      score: 90,
      offset: 0,
      source: 'behavior-engine',
      description: `Sequência comportamental de injeção de processo capturada no emulador: ${injSeq}.`,
    });
  }

  // Rule 2: Network Dropper Sequence (URLDownloadToFile -> WinExec/CreateProcess/ShellExecute)
  const dropSeq = findSeqWithin([
    ['urldownloadtofile'],
    ['winexec', 'createprocess', 'shellexecute'],
  ], 6);
  if (dropSeq) {
    findings.push({
      id: 'BEH-NGRAM-DROPPER',
      name: 'Behavior.Sequence.DownloadAndExecute',
      category: 'Behavioral-Dropper',
      severity: 'critical',
      score: 85,
      offset: 0,
      source: 'behavior-engine',
      description: `Cadeia comportamental de download e execução capturada no emulador: ${dropSeq}.`,
    });
  }

  // Rule 3: Dynamic Resolution of Dangerous APIs via GetProcAddress
  const dangerousResolved = norm.filter(
    (e) => e.name === 'getprocaddress' && /(virtualalloc|writeprocessmemory|createremotethread|ntallocate|ntcreate|amsiscanbuffer|winexec)/i.test(e.strArg)
  );
  if (dangerousResolved.length >= 2) {
    findings.push({
      id: 'BEH-NGRAM-DYNAPI',
      name: 'Behavior.DynamicAPI.DangerousResolution',
      category: 'Behavioral-Evasion',
      severity: 'critical',
      score: 80,
      offset: 0,
      source: 'behavior-engine',
      description: `Emulador capturou resolução dinâmica via GetProcAddress de APIs críticas: ${dangerousResolved.map((d) => d.strArg).join(', ')}.`,
    });
  }

  // Rule 4: Drop + Registry Persistence Sequence
  const persistSeq = findSeqWithin([
    ['createfile'],
    ['writefile'],
    ['regsetvalueex'],
  ], 8);
  if (persistSeq) {
    findings.push({
      id: 'BEH-NGRAM-PERSIST',
      name: 'Behavior.Sequence.FileDropAndPersist',
      category: 'Behavioral-Persistence',
      severity: 'high',
      score: 75,
      offset: 0,
      source: 'behavior-engine',
      description: `Sequência de gravação em disco seguida de escrita no registro capturada: ${persistSeq}.`,
    });
  }

  return findings;
}

// ============================================================================
// Shared Helper: Suspicious Persistence Target Check (excludes Program Files / System32)
// ============================================================================
function isSuspiciousPersistenceTarget(str) {
  if (!str || typeof str !== 'string') return false;
  const s = str.trim();
  if (!s) return false;

  // Obfuscated LOLBin commands are always suspicious regardless of directory
  if (/(powershell(?:\.exe)?\s+[^"'\r\n]*(?:-enc|-encodedcommand|-w\s+hidden|downloadstring|iex\b|bypass)|mshta(?:\.exe)?\s+http|regsvr32(?:\.exe)?\s+[^"'\r\n]*\/i:http|rundll32(?:\.exe)?\s+javascript:|mshtml,runhtmlapplication)/i.test(s)) {
    return true;
  }

  // Explicit suspicious user/temp/protocol locations
  if (/(%temp%|%tmp%|\\temp\\|%appdata%|\\appdata\\|%localappdata%|\\downloads\\|%public%|\\users\\public\\|\\startup\\|^file:|^javascript:|^vbscript:)/i.test(s)) {
    return true;
  }

  // Trusted system / Program Files locations without LOLBin flags -> benign!
  const inTrustedDir = /([a-z]:\\program files(?: \(x86\))?\\|[a-z]:\\windows\\system32\\|[a-z]:\\windows\\syswow64\\|%programfiles%|%windir%\\system32)/i.test(s);
  if (inTrustedDir) return false;

  // Executable or script file NOT in Program Files / Windows\System32
  if (/\.(exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|hta|jar|py|scr)\b/i.test(s)) {
    return true;
  }

  return false;
}

// ============================================================================
// 2. Anti-Analysis & Encoded Shellcode (Tightened — Combination & Emulation-Confirmed!)
// ============================================================================
function detectAntiAnalysisAndShellcode(buf, baseOffset = 0, isUnsigned = true, context = {}) {
  const findings = [];
  const encoderSignals = [];
  const antiAnalysisSignals = [];
  if (!buf || buf.length < 16) return { findings, encoderSignals, antiAnalysisSignals };

  const ascii = buf.toString('latin1');
  const hasSuspiciousBehavior = Boolean(context.hasSuspiciousBehavior);
  const importedAntiDebug = Array.isArray(context.antidebugApis) ? context.antidebugApis : [];

  // 1. FNSTENV / FSTENV GetPC (`D9 74 24 F4`, `D9 74 24 FC`, `D9 34 24`)
  //    Recorded as encoderSignal so emulator runs & confirms payload; never flags benign isolated FPU opcode alone!
  const fnstenvPats = [
    { pat: Buffer.from([0xd9, 0x74, 0x24, 0xf4]), label: 'FNSTENV [esp-0xC]' },
    { pat: Buffer.from([0xd9, 0x74, 0x24, 0xfc]), label: 'FSTENV [esp-0x4]' },
    { pat: Buffer.from([0xd9, 0x34, 0x24]), label: 'FNSTENV [esp]' },
  ];
  for (const fp of fnstenvPats) {
    const fPos = buf.indexOf(fp.pat);
    if (fPos !== -1) {
      let hasPop = false;
      for (let k = fPos + fp.pat.length; k < Math.min(buf.length, fPos + fp.pat.length + 8); k++) {
        if (buf[k] >= 0x58 && buf[k] <= 0x5f) { hasPop = true; break; }
      }
      if (hasPop) {
        encoderSignals.push({ type: 'fnstenv', label: fp.label, offset: baseOffset + fPos });
      }
      break;
    }
  }

  // 2. Polymorphic XOR+ADD/SUB/ROL/ROR Decoder Loop -> recorded as encoderSignal for emulator confirmation!
  if (isUnsigned) {
    for (let i = 0; i < buf.length - 10; i++) {
      const b0 = buf[i];
      const b1 = buf[i + 1];
      const isXorMem =
        (b0 === 0x80 && ((b1 >= 0x30 && b1 <= 0x37) || (b1 >= 0x70 && b1 <= 0x77))) ||
        ((b0 === 0x30 || b0 === 0x31) && b1 <= 0x3f);
      if (isXorMem) {
        let hasMutator = false;
        let hasLoop = false;
        const winEnd = Math.min(buf.length - 2, i + 24);
        for (let j = i + 2; j < winEnd; j++) {
          if ((buf[j] === 0x80 && (buf[j + 1] <= 0x07 || (buf[j + 1] >= 0x28 && buf[j + 1] <= 0x2f) || (buf[j + 1] >= 0x40 && buf[j + 1] <= 0x47))) ||
              buf[j] === 0xc0 || buf[j] === 0xc1 || (buf[j] === 0x83 && buf[j + 1] >= 0xc0)) {
            hasMutator = true;
          }
          if ((buf[j] === 0xe2 || buf[j] === 0x75 || buf[j] === 0x72 || buf[j] === 0x7c) && buf[j + 1] >= 0xd8) {
            hasLoop = true;
          }
        }
        if (hasMutator && hasLoop) {
          encoderSignals.push({ type: 'polymorphic_loop', label: 'XOR+ADD/ROL Loop', offset: baseOffset + i });
          break;
        }
      }
    }
  }

  // 3. Alphanumeric / alpha_mixed Shellcode:
  //    Exact known Metasploit alpha_mixed stubs are unambiguous; generic alnum runs only trigger emulation!
  if (/(TYIIIIIIIIIIIIIIII7QZjAXP|PYIIIIIIIIIIIIIIII7QZjAXP|jAXP0A0AkAAQ2AB2BB0BBABXP)/.test(ascii)) {
    findings.push({
      id: 'SHELLCODE-ALPHA-MIXED',
      name: 'Shellcode.Encoder.AlphaMixed',
      category: 'Encoded-Shellcode',
      severity: 'critical',
      score: 85,
      offset: baseOffset,
      source: 'anti-analysis',
      description: 'Stub de shellcode alfanumérico conhecido (alpha_mixed / Metasploit) detectado.',
    });
  } else if (isUnsigned) {
    let runLen = 0, runStart = 0, hasU = false, hasL = false, hasD = false;
    for (let i = 0; i < buf.length; i++) {
      const c = buf[i];
      const u = c >= 0x41 && c <= 0x5a, l = c >= 0x61 && c <= 0x7a, d = c >= 0x30 && c <= 0x39;
      if (u || l || d) {
        if (runLen === 0) { runStart = i; hasU = false; hasL = false; hasD = false; }
        runLen++;
        if (u) hasU = true; if (l) hasL = true; if (d) hasD = true;
        if (runLen >= 64 && hasU && hasL && hasD) {
          encoderSignals.push({ type: 'alpha_mixed', label: 'Alphanumeric Run', offset: baseOffset + runStart });
          break;
        }
      } else {
        runLen = 0;
      }
    }
  }

  if (!isUnsigned) return { findings, encoderSignals, antiAnalysisSignals };

  // 4. Collect Distinct Anti-Analysis Signals (NEVER flag isolated CPUID / RDTSC / single API!)
  // 4a: CPUID Hypervisor Leaf 0x40000000
  const cpuidLeaf = Buffer.from([0xb8, 0x00, 0x00, 0x00, 0x40]);
  const cPos = buf.indexOf(cpuidLeaf);
  if (cPos !== -1 && buf.subarray(cPos + 5, Math.min(buf.length, cPos + 20)).includes(Buffer.from([0x0f, 0xa2]))) {
    antiAnalysisSignals.push('CPUID(0x40000000)');
  }

  // 4b: RDTSC Timing Check Pair (`0F 31` twice within 96 bytes)
  const rdtscPat = Buffer.from([0x0f, 0x31]);
  const r1 = buf.indexOf(rdtscPat);
  const r2 = r1 !== -1 ? buf.indexOf(rdtscPat, r1 + 2) : -1;
  if (r2 !== -1 && r2 - r1 <= 96) {
    antiAnalysisSignals.push('RDTSC-Timing');
  }

  // 4b-2: RDTSC delta + immediate threshold branch -> VM/sandbox timing check.
  //        Needs timestamp subtraction, cmp against an immediate, threshold jcc and
  //        a "detected" sentinel return; an isolated RDTSC pair stays clean.
  if (r1 !== -1 && r2 !== -1 && r2 - r1 <= 16) {
    const after2 = r2 + 2;
    let foundDelta = -1;
    for (let k = after2; k < Math.min(buf.length - 1, after2 + 16); k++) {
      const op = buf[k];
      const modrm = buf[k + 1];
      if ((op === 0x2b || op === 0x1b || op === 0x29 || op === 0x19) && (modrm & 0xc0) === 0xc0) {
        foundDelta = k;
        break;
      }
    }
    if (foundDelta !== -1) {
      const cmpStart = foundDelta + 2;
      let jccStart = -1;
      for (let k = cmpStart; k < Math.min(buf.length - 5, cmpStart + 16); k++) {
        const isCmpImm = buf[k] === 0x3d ||
          ((buf[k] === 0x81 || buf[k] === 0x83) && buf[k + 1] >= 0xf8 && buf[k + 1] <= 0xff);
        if (!isCmpImm) continue;
        const j = k + (buf[k] === 0x3d ? 5 : buf[k] === 0x81 ? 6 : 3);
        if (j + 2 <= buf.length && ((buf[j] >= 0x76 && buf[j] <= 0x7f) ||
            (buf[j] === 0x0f && buf[j + 1] >= 0x86 && buf[j + 1] <= 0x8f))) {
          jccStart = j;
          break;
        }
      }
      if (jccStart !== -1) {
        const tail = buf.subarray(jccStart, Math.min(buf.length, jccStart + 32));
        const hasDetectedSentinel = tail.includes(Buffer.from([0xb8, 0xff, 0xff, 0xff, 0xff])) ||
          tail.includes(Buffer.from([0x83, 0xc8, 0xff])) ||
          tail.includes(Buffer.from([0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff])) ||
          tail.includes(Buffer.from([0x31, 0xc0]));
        if (hasDetectedSentinel) {
          findings.push({
            id: 'ANTI-ANALYSIS-RDTSC-DELTA',
            name: 'AntiAnalysis.RDTSC.TimingDeltaCheck',
            category: 'Anti-Analysis',
            severity: 'high',
            score: 65,
            offset: baseOffset + r1,
            source: 'anti-analysis',
            description: 'Checagem de tempo RDTSC com subtração de delta, comparação contra threshold e retorno de detecção de sandbox/VM.',
          });
        }
      }
    }
  }

  // 4c: PEB BeingDebugged (+0x02) / NtGlobalFlag (+0x68)
  const hasPebRead = buf.includes(Buffer.from([0x64, 0xa1, 0x30, 0x00, 0x00, 0x00])) ||
    buf.includes(Buffer.from([0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]));
  if (hasPebRead) {
    for (let i = 0; i < buf.length - 3; i++) {
      if ((buf[i] === 0x0f && buf[i + 1] === 0xb6 && (buf[i + 2] & 0xc0) === 0x40 && buf[i + 3] === 0x02) ||
          (buf[i] === 0x80 && buf[i + 1] >= 0x78 && buf[i + 1] <= 0x7f && buf[i + 2] === 0x02) ||
          (buf[i] === 0x8a && (buf[i + 1] & 0xc0) === 0x40 && buf[i + 2] === 0x02) ||
          ((buf[i] === 0x8b || buf[i] === 0xf6 || buf[i] === 0xf7) && (buf[i + 1] & 0xc0) === 0x40 && buf[i + 2] === 0x68)) {
        antiAnalysisSignals.push('PEB-BeingDebugged/NtGlobalFlag');
        break;
      }
    }
  }

  // 4d: VM MAC OUI checks
  if (/(00:05:69|00:0C:29|08:00:27)/i.test(ascii)) {
    antiAnalysisSignals.push('VM-MAC-OUI');
  }

  // 4e: VM Registry / Vendor Environment strings (>= 2 distinct vendors or Disk\Enum/VBoxGuest)
  const vmMarkers = ['VMware', 'VBOX', 'VirtualBox', 'QEMU', 'Xen', 'Hyper-V', 'SbieDll.dll', 'VBoxGuest', 'Disk\\Enum'];
  const vmHits = vmMarkers.filter((m) => ascii.includes(m));
  if (vmHits.length >= 2) {
    antiAnalysisSignals.push(`VM-Strings(${vmHits.slice(0, 2).join(',')})`);
  }

  // 4f: Anti-Debug / Adapter API Imports
  if (importedAntiDebug.length > 0) {
    antiAnalysisSignals.push(`AntiDebug-APIs(${importedAntiDebug.slice(0, 2).join(',')})`);
  }

  // Tightened Anti-Analysis Rule: requires >= 3 distinct anti-analysis signals OR (>= 1 signal + suspicious behavior)!
  if (antiAnalysisSignals.length >= 3 || (antiAnalysisSignals.length >= 1 && hasSuspiciousBehavior)) {
    findings.push({
      id: 'ANTI-ANALYSIS-COMBO',
      name: `AntiAnalysis.CombinedEvasion (${antiAnalysisSignals.length} sinais)`,
      category: 'Anti-Analysis',
      severity: 'high',
      score: 70,
      offset: baseOffset,
      source: 'anti-analysis',
      description: `Combinação de técnicas anti-análise detectada (${antiAnalysisSignals.join(', ')})${hasSuspiciousBehavior ? ' combinada com comportamento/APIs suspeitas' : ''}.`,
    });
  }

  return { findings, encoderSignals, antiAnalysisSignals };
}

// ============================================================================
// 3. Living-off-the-Land (LotL) Chains & Windows Persistence Matrix (Tightened)
// ============================================================================
function detectLotlAndPersistence(text, isExecutableScript = false) {
  const findings = [];
  if (!text || text.length < 16 || !isExecutableScript) return findings;
  const lower = text.toLowerCase();

  // LotL 1: MSBuild Inline C# Task (<UsingTask + CodeTaskFactory or inline <Code> with exec API)
  if (lower.includes('<usingtask') && (lower.includes('codetaskfactory') || (lower.includes('<code') && (lower.includes('assembly.load') || lower.includes('virtualalloc') || lower.includes('process.start'))))) {
    findings.push({
      id: 'LOTL-MSBUILD-INLINE',
      name: 'LotL.MSBuild.InlineTaskExecution',
      category: 'Living-off-the-Land',
      severity: 'critical',
      score: 80,
      offset: 0,
      source: 'behavior-engine',
      description: 'Tarefa C# inline em arquivo MSBuild (<UsingTask> / CodeTaskFactory) usada para execução fileless.',
    });
  }

  // LotL 2: WMI Event Subscription — requires eventfilter + CommandLineEventConsumer + suspicious CommandLineTemplate!
  const hasWmiFilter = lower.includes('__eventfilter') || lower.includes('eventfilter create') || lower.includes('root\\subscription');
  const hasWmiConsumer = lower.includes('commandlineeventconsumer');
  if (hasWmiFilter && hasWmiConsumer) {
    const tplMatch = text.match(/CommandLineTemplate\s*=\s*["']([^"']+)["']/i);
    const tplCmd = tplMatch ? tplMatch[1] : text;
    const hasSuspWmiCmd = /\b(powershell|pwsh|cmd(?:\.exe)?\s+\/c|rundll32|wscript|cscript|mshta|regsvr32|certutil|bitsadmin)\b/i.test(tplCmd) ||
      isSuspiciousPersistenceTarget(tplCmd);
    if (hasSuspWmiCmd) {
      findings.push({
        id: 'LOTL-WMI-PERSISTENCE',
        name: 'LotL.WMI.EventSubscriptionPersistence',
        category: 'Persistence',
        severity: 'critical',
        score: 80,
        offset: 0,
        source: 'behavior-engine',
        description: 'Assinatura de eventos WMI (__EventFilter + CommandLineEventConsumer) com comando suspeito no CommandLineTemplate.',
      });
    }
  }

  // LotL 3: regsvr32 Squiblydoo (/i:http + scrobj.dll) OR weaponized .sct Scriptlet executing shell/ActiveX
  if ((lower.includes('regsvr32') && (/\/i:https?:\/\//i.test(text) || lower.includes('scrobj.dll'))) ||
      (lower.includes('<scriptlet') && (lower.includes('wscript.shell') || lower.includes('shell.application')))) {
    findings.push({
      id: 'LOTL-REGSVR32-SQUID',
      name: 'LotL.Regsvr32.RemoteScriptlet',
      category: 'Living-off-the-Land',
      severity: 'critical',
      score: 80,
      offset: 0,
      source: 'behavior-engine',
      description: 'Técnica Squiblydoo (regsvr32 /i:http / scriptlet .sct com WScript.Shell) para execução remota ou bypass.',
    });
  }

  // LotL 4: rundll32 javascript: / mshtml,RunHTMLApplication / mshta vbscript:
  if (/rundll32(?:\.exe)?\s+javascript:/i.test(text) || /mshta(?:\.exe)?\s+(?:vbscript|javascript):/i.test(text) || lower.includes('runhtmlapplication')) {
    findings.push({
      id: 'LOTL-RUNDLL32-JS',
      name: 'LotL.Rundll32-MSHTA.ScriptProtocol',
      category: 'Living-off-the-Land',
      severity: 'critical',
      score: 80,
      offset: 0,
      source: 'behavior-engine',
      description: 'Execução via rundll32 javascript: / mshtml,RunHTMLApplication ou protocolo mshta para execução fileless.',
    });
  }

  // LotL 5: Download -> Execute chain in same script
  const hasDownload = /\b(bitsadmin\s+\/transfer|certutil\s+-urlcache|curl\s+-|wget\s+http|invoke-webrequest|downloadfile|downloadstring)\b/i.test(text);
  const hasExec = /\b(start-process|invoke-expression|\biex\b|chmod\s+\+x|wmic\s+process\s+call\s+create|cmd\s+\/c|&&\s*\.\/|\|\s*(ba)?sh)\b/i.test(text);
  if (hasDownload && hasExec) {
    findings.push({
      id: 'LOTL-CHAIN-DL-EXEC',
      name: 'LotL.Chain.DownloadAndExecute',
      category: 'Living-off-the-Land',
      severity: 'high',
      score: 75,
      offset: 0,
      source: 'behavior-engine',
      description: 'Cadeia Living-off-the-Land de download remoto seguida de execução imediata no mesmo script.',
    });
  }

  // Persistence Matrix — STRICTLY requires suspicious target path (NOT Program Files / System32!)
  const scMatch = text.match(/\bsc(?:\.exe)?\s+create\b[^\r\n]*?binpath\s*=\s*["']?([^"'\r\n]+)["']?/i);
  if (scMatch && isSuspiciousPersistenceTarget(scMatch[1])) {
    findings.push({
      id: 'PERSIST-SERVICE-CREATE',
      name: 'Persistence.Windows.ServiceCreation',
      category: 'Persistence',
      severity: 'high',
      score: 75,
      offset: 0,
      source: 'behavior-engine',
      description: `Criação de serviço Windows (sc create) apontando para binPath suspeito: "${scMatch[1].trim().slice(0, 80)}".`,
    });
  }

  const taskMatch = text.match(/\bschtasks(?:\.exe)?\s+\/create\b[^\r\n]*?\/tr\s+["']?([^"'\r\n]+)["']?/i);
  if (taskMatch && isSuspiciousPersistenceTarget(taskMatch[1])) {
    findings.push({
      id: 'PERSIST-SCHTASKS-CREATE',
      name: 'Persistence.Windows.ScheduledTask',
      category: 'Persistence',
      severity: 'high',
      score: 75,
      offset: 0,
      source: 'behavior-engine',
      description: `Tarefa agendada (schtasks /create) aponta para alvo suspeito: "${taskMatch[1].trim().slice(0, 80)}".`,
    });
  }

  const hasWriteCtx = /\b(reg\s+add|set-itemproperty|new-itemproperty)\b/i.test(text);
  if (hasWriteCtx) {
    const persistTargets = [
      { key: 'image file execution options', label: 'IFEO Debugger Hijack', score: 80, alwaysSusp: true },
      { key: 'appinit_dlls', label: 'AppInit_DLLs Injection', score: 80, alwaysSusp: true },
      { key: 'microsoft\\windows nt\\currentversion\\winlogon', label: 'Winlogon Shell/Userinit', score: 75, alwaysSusp: false },
      { key: 'software\\classes\\clsid', label: 'COM InprocServer32 Hijacking', score: 75, alwaysSusp: false },
      { key: 'currentversion\\runonce', label: 'Registry RunOnce', score: 75, alwaysSusp: false },
      { key: 'currentversion\\run', label: 'Registry Run Key', score: 75, alwaysSusp: false },
    ];
    const dataMatch = text.match(/\/d\s+["']?([^"'\r\n]+)["']?/i);
    const dataVal = dataMatch ? dataMatch[1] : text;
    for (const pt of persistTargets) {
      if (lower.includes(pt.key) && (pt.alwaysSusp || isSuspiciousPersistenceTarget(dataVal))) {
        findings.push({
          id: 'PERSIST-WINDOWS-WRITE',
          name: `Persistence.Windows.${pt.label.replace(/[^A-Za-z0-9]/g, '')}`,
          category: 'Persistence',
          severity: pt.score >= 75 ? 'critical' : 'high',
          score: pt.score,
          offset: 0,
          source: 'behavior-engine',
          description: `Escrita de persistência do Windows detectada (${pt.label}).`,
        });
        break;
      }
    }
  }

  return findings;
}

// ============================================================================
// 4. Structured JSONL Audit Logger
// ============================================================================
function appendAuditLog(result) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const record = {
      ts: result.scannedAt || new Date().toISOString(),
      file: result.fileName,
      path: result.filePath,
      size: result.size,
      sha256: result.sha256 || null,
      status: result.status,
      score: result.score || 0,
      durationMs: result.durationMs || 0,
      primaryThreat: result.primaryThreat || null,
      findingIds: (result.findings || []).map((f) => f.id),
      emulator: result.peInfo?.emulatorStats || null,
    };
    fs.appendFileSync(AUDIT_LOG_PATH, JSON.stringify(record) + '\n', 'utf8');
  } catch {
    // Non-fatal if audit log write fails
  }
}

module.exports = {
  isSuspiciousPersistenceTarget,
  evaluateApiTraceNGrams,
  detectAntiAnalysisAndShellcode,
  detectLotlAndPersistence,
  appendAuditLog,
  AUDIT_LOG_PATH,
};
