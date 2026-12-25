# AegisGuard Antivirus

Antivírus em Node.js (sem dependências externas) com motor estático em streaming, emulação x86/x86-64, proteção on-access e interface web local.

## Recursos

- **Scanner streaming O(1) RAM** — arquivos de qualquer tamanho, modo Turbo para >128 MB, hash SHA-256/MD5.
- **Aho-Corasick + SIMD** — assinaturas texto/hex/hexmask (curingas `??`, nibble `5?`, saltos `[2-4]`, alternativas `(aa|bb)`), regex e regras correlacionadas YARA `all/any of them` / `any/all of ($a*)`.
- **YARA-lite packs** — `data/threat_intel/*.yar|json|txt`; feed updater (Feodo C2, SSLBL, MalwareBazaar com `ABUSECH_AUTH_KEY`, feeds customizados em `data/feeds.json`).
- **Criptoanálise** — XOR 255 chaves, XOR diferencial, XOR rolante, chunk-XOR, delta, transposição de bits, carving de overlay/DOS cavity.
- **PE / ELF / Mach-O / multi-formato** — Office/OLE2, PDF, ZIP/APK/JAR/XPI, ISO9660, LNK, RTF, WSF/SCT, REG/URL/MSC, EML, PYC, scripts PS1/VBS/JS/BAT/PHP/Lua/AutoIt e heurísticas LotL/persistência.
- **Emulação x86-32 e x86-64** — unpackers UPX-like até OEP, dump do PE reconstruído e re-análise estática; SSE/SSSE3/SSE4 básico, syscalls diretas (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, etc.), API stubs e n-gramas comportamentais.
- **Proteção on-access** — watcher recursivo (Downloads/Desktop/Documentos configuráveis) com debounce, dedupe e quarentena automática.
- **Verificação agendada** — quick scan por intervalo + na inicialização, com auto-quarentena.
- **Quarentena reversível** — XOR no cofre, restauração byte-exact.
- **Integração Windows sem admin** — menu de contexto do Explorer e auto-start no logon (`HKCU`), CLI `scan_cli.js`.
- **Interface web** — dashboard, scanner ao vivo (SSE), quarentena, histórico, regras/lab.

## Requisitos

- Node.js >= 18 (Windows 10/11 para os recursos de integração/emulação de PE).

## Uso

```bat
npm start
:: ou
Iniciar_AegisAV.bat
```

Interface em `http://127.0.0.1:47890`.

```bash
# Testes
npm test

# CLI
node scan_cli.js <arquivo|pasta> [--json] [--quarantine] [--pause]

# Atualizar feeds de ameaças (Feodo/SSLBL; MalwareBazaar com ABUSECH_AUTH_KEY)
node engine/feedUpdater.js
```

## Estrutura

```
server.js                 API HTTP/SSE + orquestração
scan_cli.js               scanner de linha de comando
engine/
  ahoCorasick.js          DFA + SIMD + hexmask + regex + grupos YARA
  scanner.js              pipeline streaming e ScanJob
  peAnalyzer.js           análise PE32/PE32+ e orquestração do emulador
  x86Emulator.js          emulador x86-32 e unpack até OEP
  x64Emulator.js          emulador x64 (REX, SSE, syscalls, OEP dump)
  behaviorEngine.js       anti-análise, shellcode, n-gramas de API
  formatAnalyzers.js      containers e formatos de documento/script
  containerParsers.js     OLE2, ISO, ZIP, PNG, etc.
  signatures.js           base de assinaturas/hashes
  threatIntel.js          loader de packs YARA-lite/JSON/listas
  feedUpdater.js          updater de feeds
  realtime.js             watcher on-access
  scheduler.js            verificações agendadas
  quarantine.js           cofre/quarentena e whitelist
  windowsIntegration.js   menu de contexto e autostart (HKCU)
  opcodeAnalyzer.js       opcodes, PEB walk, API hashing, decoders
  multiPlatformAnalyzer.js
  heuristics.js
public/                   interface web
data/threat_intel/        packs de inteligência (starter incluso)
tests/                    verify_engine.js + verify_realtime.js
```

## Limitações conhecidas

- AVX/AVX2 (VEX) e ofuscação pesada (VMProtect/Themida) não são emuladas.
- Emulador x64 cobre subset inteiro/SSE; syscalls diretas usam tabela de números comum.
- Proteção em tempo real é userland (`fs.watch`); bloqueio pré-execução e self-protection de kernel exigem driver assinado.
- Feeds MalwareBazaar/ThreatFox precisam de `ABUSECH_AUTH_KEY` (gratuita).
- YARA: condições limitadas a `any/all of them` e `any/all of ($subset)`; sem `fullword`/`wide` em regex.

## Licença

Sem licença definida — todos os direitos reservados ao autor até que uma licença seja adicionada.
