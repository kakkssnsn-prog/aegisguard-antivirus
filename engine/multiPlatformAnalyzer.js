'use strict';

const path = require('path');

/**
 * Multi-Platform & Supply-Chain Threat Analyzer:
 *  1. Linux ELF Malware (Rootkits, Mirai/IoT Botnets, DDoS, Wipers, Backdoors)
 *  2. macOS Mach-O Malware (Keychain/Browser InfoStealers, LaunchAgent Backdoors)
 *  3. Legacy Microsoft Office OLE2 Compound Documents (Macro Viruses & Droppers)
 *  4. Supply-Chain Attacks (Malicious npm package.json hooks & PyPI setup.py overrides)
 */

function analyzeELF(headerSample) {
  const findings = [];
  if (!headerSample || headerSample.length < 64) return findings;
  const text = headerSample.toString('latin1');
  const lower = text.toLowerCase();

  // 1. Linux Kernel / Userland Rootkit Indicators
  const rootkitHits = [];
  if (text.includes('sys_call_table')) rootkitHits.push('sys_call_table');
  if (text.includes('module_hide') || text.includes('hide_pid') || text.includes('rk_hide')) rootkitHits.push('module/pid hiding');
  if (text.includes('/etc/ld.so.preload') || text.includes('LD_PRELOAD')) rootkitHits.push('LD_PRELOAD hijack');
  if (text.includes('kallsyms_lookup_name') && text.includes('ftrace_set_filter_ip')) rootkitHits.push('ftrace kernel hook');
  if (text.includes('/usr/bin/.') && text.includes('NETLINK')) rootkitHits.push('hidden dir + NETLINK');

  if (rootkitHits.length >= 2 || text.includes('sys_call_table') || text.includes('module_hide')) {
    findings.push({
      id: 'ELF-ROOTKIT-001',
      name: 'Rootkit.Linux.ELF-Artifact',
      category: 'Rootkit',
      severity: 'critical',
      score: 80,
      offset: 0,
      source: 'multi-platform',
      description: `Indicadores de rootkit Linux ELF detectados: ${rootkitHits.join(', ')}.`,
    });
  }

  // 2. IoT / Mirai Botnet & DDoS Flooder Indicators
  const botSignals = [];
  if (lower.includes('pr_set_name') || text.includes('/bin/busybox')) botSignals.push('process masquerading');
  const hasCredList = (lower.includes('root') && lower.includes('xc3511')) ||
    (lower.includes('vizxv') && lower.includes('admin')) ||
    (lower.includes('root:root') && lower.includes('admin:admin'));
  if (hasCredList) botSignals.push('Telnet brute-force creds');
  const hasDdos = (text.includes('UDP') && text.includes('SYN') && lower.includes('flood')) ||
    lower.includes('attack_tcp_syn') || lower.includes('attack_udp_plain');
  if (hasDdos) botSignals.push('DDoS flood vectors');
  if (text.includes('/dev/watchdog') && text.includes('/dev/misc/watchdog')) botSignals.push('IoT watchdog disable');

  if (botSignals.length >= 2 || hasCredList) {
    findings.push({
      id: 'ELF-BOTNET-MIRAI',
      name: 'Botnet.Linux.Mirai-Variant',
      category: 'Botnet/DDoS',
      severity: 'critical',
      score: 85,
      offset: 0,
      source: 'multi-platform',
      description: `Características de botnet Linux/IoT (Mirai/DDoS) encontradas no binário ELF: ${botSignals.join(', ')}.`,
    });
  }

  // 3. Linux Wiper (raw disk destruction)
  if ((text.includes('/dev/sda') || text.includes('/dev/nvme0n1')) && (text.includes('/dev/zero') || text.includes('/dev/urandom') || lower.includes('shred'))) {
    findings.push({
      id: 'ELF-WIPER-001',
      name: 'Wiper.Linux.DiskDestroyer',
      category: 'Wiper',
      severity: 'critical',
      score: 90,
      offset: 0,
      source: 'multi-platform',
      description: 'Binário ELF referencia sobrescrita destrutiva direta de dispositivo de disco bruto (/dev/sda / /dev/zero).',
    });
  }

  return findings;
}

function analyzeMachO(headerSample) {
  const findings = [];
  if (!headerSample || headerSample.length < 64) return findings;
  const text = headerSample.toString('latin1');

  // 1. macOS InfoStealer (Keychain + Browser / Wallet + Exfil)
  const hasKeychain = text.includes('SecKeychainSearchCopyNext') || text.includes('SecItemCopyMatching') || text.includes('login.keychain-db');
  const hasBrowser = text.includes('/Library/Application Support/Google/Chrome') ||
    text.includes('/Library/Application Support/BraveSoftware') ||
    text.includes('Cookies.binarycookies');
  const hasExfil = text.includes('discord.com/api/webhooks/') || text.includes('api.telegram.org/bot') || text.includes('curl -F');

  if ((hasKeychain && hasBrowser) || (hasBrowser && hasExfil) || (hasKeychain && hasExfil)) {
    findings.push({
      id: 'MACHO-STEALER-001',
      name: 'InfoStealer.macOS.KeychainBrowser',
      category: 'InfoStealer',
      severity: 'critical',
      score: 85,
      offset: 0,
      source: 'multi-platform',
      description: 'Binário Mach-O macOS combina acesso ao Keychain/perfis de navegador com indícios de exfiltração de credenciais.',
    });
  }

  // 2. macOS LaunchAgent Persistence + osascript / bash dropper
  if ((text.includes('/Library/LaunchAgents/') || text.includes('/Library/LaunchDaemons/')) &&
      (text.includes('osascript -e') || text.includes('/dev/tcp/') || text.includes('chmod +x'))) {
    findings.push({
      id: 'MACHO-BACKDOOR-001',
      name: 'Backdoor.macOS.LaunchAgentDropper',
      category: 'Backdoor',
      severity: 'high',
      score: 70,
      offset: 0,
      source: 'multi-platform',
      description: 'Binário macOS combina persistência em LaunchAgents/LaunchDaemons com execução de shell/osascript.',
    });
  }

  return findings;
}

function analyzeOLE2Office(headerSample) {
  const findings = [];
  if (!headerSample || headerSample.length < 512) return findings;
  const text = headerSample.toString('latin1');
  const lower = text.toLowerCase();

  const hasAutoMacro = /\b(autoopen|auto_open|document_open|workbook_open|autoexec|autoclose)\b/i.test(text);
  const hasExecSink = lower.includes('wscript.shell') || lower.includes('powershell') ||
    lower.includes('cmd.exe') || lower.includes('urldownloadtofile') ||
    lower.includes('mshta') || lower.includes('adodb.stream') || /\bshell\s*\(/i.test(text);
  const hasVbaStream = text.includes('_VBA_PROJECT') || text.includes('Macros') || text.includes('VBA');

  if (hasAutoMacro && hasExecSink) {
    findings.push({
      id: 'OLE2-MACRO-DROPPER',
      name: 'MacroVirus.Office.AutoExecDropper',
      category: 'Macro-Malware',
      severity: 'critical',
      score: 85,
      offset: 0,
      source: 'multi-platform',
      description: 'Documento Office OLE2 contém macro de execução automática (AutoOpen/Document_Open) combinada com disparo de shell/PowerShell/download.',
    });
  } else if (hasVbaStream && hasExecSink) {
    findings.push({
      id: 'OLE2-MACRO-SUSP',
      name: 'Heuristic.Office.SuspiciousVBAMacro',
      category: 'Macro-Malware',
      severity: 'high',
      score: 60,
      offset: 0,
      source: 'multi-platform',
      description: 'Documento Office OLE2 contém projeto VBA com chamadas de execução externa (Shell/WScript/PowerShell).',
    });
  }

  return findings;
}

function analyzeSupplyChain(fileName, headerSample) {
  const findings = [];
  if (!headerSample || headerSample.length === 0) return findings;
  const base = path.basename(fileName).toLowerCase();

  // 1. Malicious npm package.json lifecycle hooks
  if (base === 'package.json') {
    const text = headerSample.toString('utf8');
    try {
      const pkg = JSON.parse(text);
      const scripts = pkg && typeof pkg.scripts === 'object' ? pkg.scripts : null;
      if (scripts) {
        const hooks = ['preinstall', 'install', 'postinstall', 'prepare'];
        for (const h of hooks) {
          const cmd = String(scripts[h] || '');
          if (!cmd) continue;
          const lower = cmd.toLowerCase();
          const dangerous =
            /curl\s+[^|]+\|\s*(ba)?sh/i.test(cmd) ||
            /wget\s+[^|]+\|\s*(ba)?sh/i.test(cmd) ||
            (lower.includes('powershell') && (lower.includes('-enc') || lower.includes('hidden') || lower.includes('iex') || lower.includes('downloadstring'))) ||
            (lower.includes('node -e') && (lower.includes('from(') || lower.includes('base64') || lower.includes('child_process') || lower.includes('http'))) ||
            lower.includes('discord.com/api/webhooks') ||
            lower.includes('api.telegram.org/bot');

          if (dangerous) {
            findings.push({
              id: 'SUPPLYCHAIN-NPM-HOOK',
              name: `Trojan.SupplyChain.NpmHook (${h})`,
              category: 'Supply-Chain',
              severity: 'critical',
              score: 85,
              offset: 0,
              source: 'multi-platform',
              description: `Script de ciclo de vida npm "${h}" em package.json executa comando remoto/ofuscado suspeito durante npm install.`,
            });
            break;
          }
        }
      }
    } catch {
      // Malformed JSON — ignore
    }
  }

  // 2. Malicious PyPI setup.py install override
  if (base === 'setup.py') {
    const text = headerSample.toString('utf8');
    const lower = text.toLowerCase();
    const overridesInstall = lower.includes('cmdclass') && (lower.includes('install') || lower.includes('develop'));
    const hasExecPayload =
      (lower.includes('base64.b64decode') && (lower.includes('exec(') || lower.includes('eval('))) ||
      (lower.includes('subprocess') && (lower.includes('curl') || lower.includes('powershell') || lower.includes('http://') || lower.includes('https://'))) ||
      (lower.includes('urllib') && lower.includes('exec(')) ||
      lower.includes('discord.com/api/webhooks') ||
      lower.includes('api.telegram.org/bot');

    if (overridesInstall && hasExecPayload) {
      findings.push({
        id: 'SUPPLYCHAIN-PYPI-SETUP',
        name: 'Trojan.SupplyChain.PyPISetupBackdoor',
        category: 'Supply-Chain',
        severity: 'critical',
        score: 85,
        offset: 0,
        source: 'multi-platform',
        description: 'Arquivo setup.py sobrescreve cmdclass (install) para executar payload oculto/remoto automaticamente durante pip install.',
      });
    }
  }

  return findings;
}

module.exports = {
  analyzeELF,
  analyzeMachO,
  analyzeOLE2Office,
  analyzeSupplyChain,
};
