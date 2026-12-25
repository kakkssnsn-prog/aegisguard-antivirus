'use strict';

const path = require('path');

const SCRIPT_EXTENSIONS = new Set([
  '.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse',
  '.mjs', '.cjs', '.hta', '.wsf', '.sct', '.sh', '.bash', '.zsh', '.py', '.rb',
  '.pl', '.php', '.lua', '.au3', '.asp', '.aspx', '.jsp', '.html', '.htm', '.svg', '.reg',
]);

const COMPRESSED_OR_MEDIA_EXTS = new Set([
  '.zip', '.7z', '.rar', '.gz', '.bz2', '.xz', '.zst', '.tar', '.cab', '.iso', '.img',
  '.mp4', '.mkv', '.avi', '.mov', '.webm', '.mp3', '.flac', '.ogg', '.aac', '.wav',
  '.jpg', '.jpeg', '.png', '.webp', '.gif', '.avif', '.heic',
  '.pdf', '.docx', '.xlsx', '.pptx', '.odt', '.ods', '.jar', '.apk', '.whl', '.nupkg',
  '.woff', '.woff2', '.ttf', '.otf', '.pak', '.vpk', '.unity3d', '.bin', '.dat',
]);

const DOCUMENT_OR_IMAGE_EXTS = new Set([
  '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.pdf', '.txt',
  '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.mp3', '.mp4', '.wav',
]);

const DOUBLE_EXT_REGEX = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp3|mp4|zip|rar)\.(exe|scr|bat|cmd|vbs|vbe|js|jse|ps1|hta|com|pif|lnk)$/i;

/**
 * Identify true file type from magic header bytes.
 */
function detectMagicType(headerBuf) {
  if (!headerBuf || headerBuf.length === 0) {
    return { type: 'empty', label: 'Arquivo Vazio', isBinary: false, isCompressed: false };
  }

  const b0 = headerBuf[0];
  const b1 = headerBuf[1];
  const b2 = headerBuf[2];
  const b3 = headerBuf[3];

  if (b0 === 0x4d && b1 === 0x5a) {
    return { type: 'pe', label: 'Windows PE Executable (MZ)', isBinary: true, isExecutable: true, isCompressed: false };
  }
  if (b0 === 0x7f && b1 === 0x45 && b2 === 0x4c && b3 === 0x46) {
    return { type: 'elf', label: 'Linux/Unix ELF Executable', isBinary: true, isExecutable: true, isCompressed: false };
  }
  if ((b0 === 0xfe && b1 === 0xed && b2 === 0xfa && (b3 === 0xce || b3 === 0xcf)) ||
      (b0 === 0xcf && b1 === 0xfa && b2 === 0xed && b3 === 0xfe)) {
    return { type: 'macho', label: 'macOS Mach-O Binary', isBinary: true, isExecutable: true, isCompressed: false };
  }
  if (b0 === 0x50 && b1 === 0x4b && (b2 === 0x03 || b2 === 0x05 || b2 === 0x07)) {
    return { type: 'zip', label: 'ZIP / Office / JAR Archive', isBinary: true, isCompressed: true };
  }
  if (b0 === 0x25 && b1 === 0x50 && b2 === 0x44 && b3 === 0x46) {
    return { type: 'pdf', label: 'PDF Document', isBinary: true, isCompressed: true };
  }
  if (b0 === 0x4c && b1 === 0x00 && b2 === 0x00 && b3 === 0x00 && headerBuf.length >= 20 &&
      headerBuf[4] === 0x01 && headerBuf[5] === 0x14 && headerBuf[6] === 0x02) {
    return { type: 'lnk', label: 'Windows Shortcut (.LNK)', isBinary: true, isCompressed: false };
  }
  if (b0 === 0x89 && b1 === 0x50 && b2 === 0x4e && b3 === 0x47) {
    return { type: 'png', label: 'PNG Image', isBinary: true, isCompressed: true };
  }
  if (b0 === 0xff && b1 === 0xd8 && b2 === 0xff) {
    return { type: 'jpeg', label: 'JPEG Image', isBinary: true, isCompressed: true };
  }
  if (b0 === 0x47 && b1 === 0x49 && b2 === 0x46 && b3 === 0x38) {
    return { type: 'gif', label: 'GIF Image', isBinary: true, isCompressed: true };
  }
  if (b0 === 0x1f && b1 === 0x8b) {
    return { type: 'gzip', label: 'GZIP Archive', isBinary: true, isCompressed: true };
  }
  if (b0 === 0x37 && b1 === 0x7a && b2 === 0xbc && b3 === 0xaf) {
    return { type: '7z', label: '7-Zip Archive', isBinary: true, isCompressed: true };
  }
  if (b0 === 0x52 && b1 === 0x61 && b2 === 0x72 && b3 === 0x21) {
    return { type: 'rar', label: 'RAR Archive', isBinary: true, isCompressed: true };
  }
  if (b0 === 0xd0 && b1 === 0xcf && b2 === 0x11 && b3 === 0xe0) {
    return { type: 'ole', label: 'Microsoft OLE2 Compound (Legacy Office/MSI)', isBinary: true, isCompressed: false };
  }
  if (b0 === 0x7b && b1 === 0x5c && b2 === 0x72 && b3 === 0x74 && headerBuf[4] === 0x66) {
    return { type: 'rtf', label: 'Rich Text Format (RTF)', isBinary: false, isCompressed: false };
  }
  if ((b0 === 0x46 || b0 === 0x43) && b1 === 0x57 && b2 === 0x53) {
    return { type: 'swf', label: b0 === 0x43 ? 'Adobe Flash SWF (CWS Compressed)' : 'Adobe Flash SWF (FWS)', isBinary: true, isCompressed: b0 === 0x43 };
  }
  if (b0 === 0x23 && b1 === 0x21) {
    return { type: 'shebang', label: 'Executable Script (#!)', isBinary: false, isScript: true, isCompressed: false };
  }

  const checkLen = Math.min(headerBuf.length, 512);
  let nonPrintable = 0;
  for (let i = 0; i < checkLen; i++) {
    const c = headerBuf[i];
    if (c === 0 || (c < 9) || (c > 13 && c < 32)) nonPrintable++;
  }
  if (nonPrintable / checkLen < 0.05) {
    return { type: 'text', label: 'Texto / Script', isBinary: false, isCompressed: false };
  }

  return { type: 'binary', label: 'Arquivo Binário Genérico', isBinary: true, isCompressed: false };
}

/**
 * Inspect PDFs for malicious active content (/JavaScript, /OpenAction, /Launch, /EmbeddedFile)
 * and PNG/JPEG images for polyglot/steganography appended executables or archives after EOF!
 */
function inspectPolyglotAndPDF(magic, headerSample, tailSample, fileSize) {
  const findings = [];

  // 1. Malicious PDF Active Content Analysis
  if (magic.type === 'pdf' && headerSample && headerSample.length > 0) {
    const pdfText = headerSample.toString('latin1');
    const hasJS = /\/JavaScript\b|\/JS\b/.test(pdfText);
    const hasAuto = /\/OpenAction\b|\/AA\b/.test(pdfText);
    const hasLaunch = /\/Launch\b/.test(pdfText);
    const hasEmbed = /\/EmbeddedFile\b/.test(pdfText);

    if (hasLaunch) {
      findings.push({
        id: 'HEUR-PDF-LAUNCH',
        name: 'Exploit.PDF.LaunchAction',
        category: 'Malicious-Document',
        severity: 'critical',
        score: 75,
        offset: 0,
        description: 'Documento PDF contém ação /Launch capaz de executar programas externos no sistema.',
      });
    } else if (hasJS && hasAuto) {
      findings.push({
        id: 'HEUR-PDF-AUTOJS',
        name: 'Exploit.PDF.AutoExecJavaScript',
        category: 'Malicious-Document',
        severity: 'high',
        score: 65,
        offset: 0,
        description: 'PDF combina JavaScript embutido (/JavaScript) com execução automática ao abrir (/OpenAction ou /AA).',
      });
    } else if (hasJS && hasEmbed) {
      findings.push({
        id: 'HEUR-PDF-EMBEDJS',
        name: 'Heuristic.PDF.EmbeddedPayload',
        category: 'Malicious-Document',
        severity: 'medium',
        score: 45,
        offset: 0,
        description: 'PDF contém JavaScript combinado com arquivo embutido (/EmbeddedFile).',
      });
    }
  }

  // 2. Polyglot / Steganography Tail Detection on PNG / JPEG images
  if ((magic.type === 'png' || magic.type === 'jpeg') && tailSample && tailSample.length > 64) {
    let eofIdx = -1;
    let eofLen = 0;
    if (magic.type === 'png') {
      // PNG IEND chunk: 00 00 00 00 49 45 4E 44 AE 42 60 82
      eofIdx = tailSample.indexOf(Buffer.from([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]));
      eofLen = 8;
    } else if (magic.type === 'jpeg') {
      eofIdx = tailSample.lastIndexOf(Buffer.from([0xff, 0xd9]));
      eofLen = 2;
    }

    if (eofIdx !== -1) {
      const trailing = tailSample.subarray(eofIdx + eofLen);
      if (trailing.length >= 64) {
        const hasMZ = trailing.indexOf(Buffer.from([0x4d, 0x5a])) !== -1 && trailing.indexOf(Buffer.from([0x50, 0x45, 0x00, 0x00])) !== -1;
        const hasZip = trailing.indexOf(Buffer.from([0x50, 0x4b, 0x03, 0x04])) !== -1;
        const hasScript = /powershell|cmd\.exe|wscript|eval\(|<script/i.test(trailing.toString('latin1'));

        if (hasMZ) {
          findings.push({
            id: 'HEUR-POLYGLOT-IMG-PE',
            name: 'Exploit.Polyglot.ImageWithHiddenPE',
            category: 'Steganography/Polyglot',
            severity: 'critical',
            score: 80,
            offset: Math.max(0, fileSize - trailing.length),
            description: `Imagem ${magic.type.toUpperCase()} contém um executável Windows (MZ/PE) oculto anexado após o marcador de fim de imagem (${trailing.length} bytes extras).`,
          });
        } else if (hasScript) {
          findings.push({
            id: 'HEUR-POLYGLOT-IMG-SCRIPT',
            name: 'Heuristic.Polyglot.ImageWithScript',
            category: 'Steganography/Polyglot',
            severity: 'high',
            score: 60,
            offset: Math.max(0, fileSize - trailing.length),
            description: `Imagem ${magic.type.toUpperCase()} contém script executável anexado após o fim da imagem.`,
          });
        } else if (hasZip && trailing.length > 256) {
          findings.push({
            id: 'HEUR-POLYGLOT-IMG-ZIP',
            name: 'Heuristic.Polyglot.ImageWithHiddenZip',
            category: 'Steganography/Polyglot',
            severity: 'medium',
            score: 35,
            offset: Math.max(0, fileSize - trailing.length),
            description: `Imagem ${magic.type.toUpperCase()} contém arquivo ZIP oculto anexado após o marcador EOF (técnica poliglota).`,
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Evaluate filename, magic mismatch, RTLO, LNK payloads, PDF/Polyglot, and script heuristics.
 */
function runHeuristics({ fileName, fileSize, magic, headerSample, tailSample, entropy, peakEntropy }) {
  const findings = [];
  const ext = path.extname(fileName).toLowerCase();
  const isScriptFile = SCRIPT_EXTENSIONS.has(ext) || magic.type === 'shebang';

  // 1. Unicode Right-To-Left Override (RTLO) spoofing attack
  if (fileName.includes('\u202e') || fileName.includes('\u202d')) {
    findings.push({
      id: 'HEUR-NAME-RTLO',
      name: 'Heuristic.Spoof.UnicodeRTLO',
      category: 'Masquerading',
      severity: 'critical',
      score: 85,
      offset: 0,
      description: 'O nome do arquivo contém caractere invisível Unicode RTLO (U+202E) usado para inverter e falsificar extensões maliciosas.',
    });
  }

  // 2. Double Extension Spoofing (e.g., boleto.pdf.exe)
  if (DOUBLE_EXT_REGEX.test(fileName)) {
    findings.push({
      id: 'HEUR-NAME-DOUBLEEXT',
      name: 'Heuristic.Spoof.DoubleExtension',
      category: 'Masquerading',
      severity: 'high',
      score: 65,
      offset: 0,
      description: `Extensão dupla suspeita detectada ("${fileName}"), técnica comum para enganar usuários fazendo executáveis parecerem documentos.`,
    });
  }

  // 3. Magic Byte vs Extension Mismatch (Disguised Executable!)
  if (magic.isExecutable && DOCUMENT_OR_IMAGE_EXTS.has(ext)) {
    findings.push({
      id: 'HEUR-MAGIC-DISGUISED-EXEC',
      name: 'Heuristic.Masquerade.DisguisedExecutable',
      category: 'Masquerading',
      severity: 'critical',
      score: 80,
      offset: 0,
      description: `O arquivo possui extensão "${ext}", mas seu cabeçalho real é um executável (${magic.label}). Forte indício de disfarce malicioso.`,
    });
  }

  // 4. PDF & Image Polyglot/Steganography Inspection
  const polyFindings = inspectPolyglotAndPDF(magic, headerSample, tailSample, fileSize);
  for (const pf of polyFindings) findings.push(pf);

  // 5. Windows LNK Weaponized Shortcut Inspection
  if (magic.type === 'lnk' || ext === '.lnk') {
    const asciiText = headerSample.toString('latin1').toLowerCase();
    const utf16Text = headerSample.toString('utf16le').toLowerCase();
    const combined = asciiText + '\n' + utf16Text;

    const lnkIndicators = [];
    if (combined.includes('powershell') || combined.includes('pwsh')) lnkIndicators.push('PowerShell');
    if (combined.includes('mshta')) lnkIndicators.push('mshta');
    if (combined.includes('cmd.exe') && (combined.includes('/c') || combined.includes('curl') || combined.includes('certutil'))) {
      lnkIndicators.push('cmd /c');
    }
    if (combined.includes('-enc') || combined.includes('encodedcommand') || combined.includes('hidden')) {
      lnkIndicators.push('execução oculta/codificada');
    }
    if (combined.includes('http://') || combined.includes('https://')) {
      lnkIndicators.push('URL remota');
    }

    if (lnkIndicators.length >= 2) {
      findings.push({
        id: 'HEUR-LNK-WEAPONIZED',
        name: 'Trojan.LNK.SuspiciousLauncher',
        category: 'Weaponized-Shortcut',
        severity: 'high',
        score: 70,
        offset: 0,
        description: `Atalho do Windows (.lnk) contém parâmetros suspeitos de execução automática: ${lnkIndicators.join(', ')}.`,
      });
    }
  }

  // 6. Script Obfuscation, Base64 Payload Decoding & Behavioral Heuristics
  if (isScriptFile && headerSample && headerSample.length > 0) {
    const text = headerSample.toString('utf8');
    const lower = text.toLowerCase();

    // Long Base64 payload blobs (> 400 consecutive base64 chars inside script) + automatic decode check!
    const b64Matches = text.match(/[A-Za-z0-9+/]{300,}={0,2}/g);
    if (b64Matches && b64Matches.length > 0) {
      const biggest = b64Matches.sort((a, b) => b.length - a.length)[0];
      let decodedEvidence = '';
      try {
        const dec = Buffer.from(biggest.slice(0, 4096), 'base64');
        const decAscii = dec.toString('utf8');
        const decUtf16 = dec.toString('utf16le');
        if (dec[0] === 0x4d && dec[1] === 0x5a) {
          decodedEvidence = 'Contém executável Windows (MZ) codificado em Base64!';
        } else if (/(iex|invoke-expression|downloadstring|amsi|powershell|virtualalloc|cmd\.exe|http:\/\/|https:\/\/)/i.test(decAscii + decUtf16)) {
          decodedEvidence = 'Payload Base64 decodificado contém comandos suspeitos de execução/download!';
        }
      } catch {
        // ignore invalid base64
      }

      if (decodedEvidence) {
        findings.push({
          id: 'HEUR-SCRIPT-B64-MALICIOUS',
          name: 'Malware.Script.DecodedBase64Payload',
          category: 'Obfuscation',
          severity: 'critical',
          score: 75,
          offset: text.indexOf(biggest),
          description: `${decodedEvidence} (${biggest.length} caracteres Base64).`,
        });
      }
    }

    // Dynamic eval / IEX combined with obfuscation helpers
    const hasExec = /\b(iex|invoke-expression|eval|exec|new\s+function|wscript\.shell|shell\.application|ctypes\.windll)\b/i.test(text);
    const hasDeobf = /(frombase64string|atob\(|fromcharcode|\[char\]|bxor|zlib\.decompress|codecs\.decode|marshal\.loads|replace\([^)]+\)\s*-\s*replace|\^[^\s]{1,3}\^)/i.test(text);
    if (hasExec && hasDeobf) {
      findings.push({
        id: 'HEUR-SCRIPT-OBFEXEC',
        name: 'Heuristic.Script.ObfuscatedExecution',
        category: 'Script-Malware',
        severity: 'high',
        score: 55,
        offset: 0,
        description: 'Script combina desofuscação dinâmica com execução imediata em memória (eval/IEX/ctypes/WScript).',
      });
    }

    // PowerShell download + execute combo
    if ((lower.includes('invoke-webrequest') || lower.includes('downloadfile') || lower.includes('downloadstring') || lower.includes('start-bitstransfer')) &&
        (lower.includes('iex') || lower.includes('invoke-expression') || lower.includes('start-process') || lower.includes('bypass'))) {
      findings.push({
        id: 'HEUR-SCRIPT-CRADLE',
        name: 'Heuristic.PowerShell.DownloadCradle',
        category: 'Downloader',
        severity: 'high',
        score: 65,
        offset: 0,
        description: 'Combinação de download remoto e execução imediata detectada em script PowerShell.',
      });
    }

    // Python / JS shellcode runner (ctypes VirtualAlloc + RtlMoveMemory / CreateThread)
    if (lower.includes('virtualalloc') && (lower.includes('createthread') || lower.includes('rtlmovememory') || lower.includes('ctypes'))) {
      findings.push({
        id: 'HEUR-SCRIPT-SHELLCODE-RUNNER',
        name: 'Malware.Script.InMemoryShellcodeRunner',
        category: 'Shellcode-Loader',
        severity: 'critical',
        score: 80,
        offset: 0,
        description: 'Script aloca memória executável (VirtualAlloc) e invoca execução direta de shellcode em memória.',
      });
    }

    // Batch caret/env obfuscation (e.g. s^e^t, p^o^w^e^r^s^h^e^l^l)
    if (ext === '.bat' || ext === '.cmd') {
      const caretCount = (text.match(/\^[a-zA-Z]/g) || []).length;
      if (caretCount >= 12) {
        findings.push({
          id: 'HEUR-BAT-OBFUSCATED',
          name: 'Heuristic.Batch.CaretObfuscation',
          category: 'Obfuscation',
          severity: 'high',
          score: 55,
          offset: 0,
          description: `Ofuscação excessiva por circunflexo (^ = ${caretCount} ocorrências) típica de scripts batch maliciosos.`,
        });
      }
    }
  }

  // 7. Global / Window Entropy Anomaly (strictly excluding naturally compressed/media formats!)
  const naturallyHighEntropy = magic.isCompressed || COMPRESSED_OR_MEDIA_EXTS.has(ext);
  if (!naturallyHighEntropy && fileSize >= 16384) {
    if (isScriptFile && entropy >= 6.4) {
      findings.push({
        id: 'HEUR-ENT-SCRIPT',
        name: 'Heuristic.Entropy.EncryptedScript',
        category: 'Obfuscation',
        severity: 'medium',
        score: 35,
        offset: 0,
        description: `Script com entropia anormalmente elevada (${entropy.toFixed(2)}/8.0), indicando código cifrado ou fortemente ofuscado.`,
      });
    }
  }

  return {
    isScriptFile,
    findings,
  };
}

module.exports = {
  detectMagicType,
  runHeuristics,
  SCRIPT_EXTENSIONS,
  COMPRESSED_OR_MEDIA_EXTS,
};
