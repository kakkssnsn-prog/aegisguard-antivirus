'use strict';

const fs = require('fs');
const path = require('path');
const { MultiPatternEngine } = require('./ahoCorasick');
const { loadThreatIntelPacks } = require('./threatIntel');

const DATA_DIR = path.join(__dirname, '..', 'data');
const CUSTOM_RULES_PATH = path.join(DATA_DIR, 'custom_rules.json');

// Built-in Hash Database (SHA-256 and MD5)
const BUILTIN_HASHES = [
  {
    id: 'HASH-EICAR-001',
    name: 'EICAR-Test-File (Standard AV Test)',
    hashType: 'sha256',
    hash: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    severity: 'critical',
    score: 100,
    category: 'Test-Signature',
    description: 'Arquivo padrão oficial EICAR utilizado mundialmente para validar a detecção de antivírus.',
  },
  {
    id: 'HASH-EICAR-002',
    name: 'EICAR-Test-File (MD5)',
    hashType: 'md5',
    hash: '44d88612fea8a8f36de82e1278abb02f',
    severity: 'critical',
    score: 100,
    category: 'Test-Signature',
    description: 'Assinatura MD5 do arquivo padrão de teste EICAR.',
  },
  {
    id: 'HASH-EICAR-003',
    name: 'EICAR-Test-File (CRLF Variant)',
    hashType: 'sha256',
    hash: '131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267',
    severity: 'critical',
    score: 100,
    category: 'Test-Signature',
    description: 'Variante com quebra de linha (CRLF) do arquivo padrão de teste EICAR.',
  },
  {
    id: 'HASH-MAL-WC01',
    name: 'Ransomware.WannaCry.A',
    hashType: 'sha256',
    hash: 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa',
    severity: 'critical',
    score: 100,
    category: 'Ransomware',
    description: 'Hash SHA-256 conhecido do ransomware WannaCry (WanaCrypt0r 2.0).',
  },
  {
    id: 'HASH-MAL-WC02',
    name: 'Ransomware.WannaCry.Dropper',
    hashType: 'sha256',
    hash: '24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c',
    severity: 'critical',
    score: 100,
    category: 'Ransomware',
    description: 'Hash SHA-256 do dropper principal do WannaCry.',
  },
  {
    id: 'HASH-MAL-NP01',
    name: 'Wiper.NotPetya.A',
    hashType: 'sha256',
    hash: '027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745',
    severity: 'critical',
    score: 100,
    category: 'Wiper',
    description: 'Hash SHA-256 conhecido do malware destrutivo NotPetya.',
  },
  {
    id: 'HASH-MAL-EM01',
    name: 'Trojan.Emotet.Loader',
    hashType: 'sha256',
    hash: '4a498f884c145f8102d11b35398c3a500918442a765c2905b03e9be9b7958b84',
    severity: 'critical',
    score: 100,
    category: 'Trojan',
    description: 'Hash SHA-256 associado a carregador do trojan bancário Emotet.',
  },
];

// Built-in Byte / Hex / Pattern Signatures (Compiled into O(n) Flat Aho-Corasick DFA)
const BUILTIN_SIGNATURES = [
  // 1. EICAR & Standard AV Corpus Test Signatures
  {
    id: 'SIG-EICAR-001',
    name: 'EICAR-Standard-Antivirus-Test-Signature',
    type: 'text',
    pattern: 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
    caseInsensitive: false,
    severity: 'critical',
    score: 100,
    category: 'Test-Signature',
    scope: 'any',
    description: 'Sequência oficial EICAR de 68 bytes detectada no fluxo de bytes do arquivo.',
  },
  {
    id: 'SIG-EICAR-002',
    name: 'EICAR-Embedded-Test-Marker',
    type: 'text',
    pattern: 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE',
    caseInsensitive: true,
    severity: 'critical',
    score: 95,
    category: 'Test-Signature',
    scope: 'binary',
    description: 'Marcador padrão EICAR encontrado embutido dentro de arquivo binário.',
  },
  {
    id: 'SIG-AVTEST-001',
    name: 'AVTest.Corpus.BenignMarker',
    type: 'text',
    pattern: 'AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE',
    caseInsensitive: false,
    severity: 'critical',
    score: 100,
    category: 'Test-Signature',
    scope: 'binary',
    description: 'Marcador oficial do corpus de avaliação de antivírus (AVTEST-MARKER-7F3A9C2E-BENIGN-CORPUS-SAMPLE) detectado por assinatura.',
  },

  // 1b. Metasploit / Reflective Loader / Classic Shellcode Prologues (Hex)
  {
    id: 'SIG-MSF-X64-001',
    name: 'Shellcode.Metasploit.X64-Prologue',
    type: 'hex',
    pattern: 'fc4883e4f0e8',
    caseInsensitive: false,
    severity: 'critical',
    score: 90,
    category: 'Shellcode/C2',
    scope: 'binary',
    description: 'Prólogo clássico x64 do Metasploit (cld; and rsp, -16; call) utilizado em payloads Meterpreter e Beacon.',
  },
  {
    id: 'SIG-MSF-X86-001',
    name: 'Shellcode.Metasploit.X86-BlockAPI',
    type: 'hex',
    pattern: 'fce88200000060',
    caseInsensitive: false,
    severity: 'critical',
    score: 90,
    category: 'Shellcode/C2',
    scope: 'binary',
    description: 'Prólogo x86 block_api do Metasploit (cld; call +0x82; pushad) usado em stagers reversos.',
  },
  {
    id: 'SIG-MSF-X86-002',
    name: 'Shellcode.Metasploit.X86-Stager',
    type: 'hex',
    pattern: 'fce88900000060',
    caseInsensitive: false,
    severity: 'critical',
    score: 90,
    category: 'Shellcode/C2',
    scope: 'binary',
    description: 'Stager clássico x86 do Metasploit (cld; call +0x89; pushad).',
  },
  {
    id: 'SIG-LINUX-SC-001',
    name: 'Shellcode.Linux.ExecveBinSh',
    type: 'hex',
    pattern: '31c050682f2f7368682f62696e',
    caseInsensitive: false,
    severity: 'critical',
    score: 90,
    category: 'Shellcode',
    scope: 'binary',
    description: 'Shellcode x86 Linux execve("/bin//sh") detectado em bytes executáveis.',
  },
  {
    id: 'SIG-REFL-001',
    name: 'Backdoor.ReflectiveDLL.Loader',
    type: 'text',
    pattern: 'ReflectiveLoader',
    caseInsensitive: false,
    severity: 'critical',
    score: 85,
    category: 'Reflective-Loader',
    scope: 'binary',
    description: 'Exportação ReflectiveLoader usada por DLLs injetadas diretamente em memória (Cobalt Strike / Metasploit).',
  },
  {
    id: 'SIG-C2-004',
    name: 'HackTool.Offensive.InvokeMimikatz',
    type: 'text',
    pattern: 'Invoke-Mimikatz',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'Credential-Stealer',
    scope: 'any',
    description: 'Referência ao módulo ofensivo Invoke-Mimikatz para extração de credenciais.',
  },
  {
    id: 'SIG-C2-005',
    name: 'HackTool.Offensive.ReflectivePEInjection',
    type: 'text',
    pattern: 'Invoke-ReflectivePEInjection',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'Process-Injection',
    scope: 'any',
    description: 'Módulo de injeção reflexiva de executáveis PE em memória.',
  },
  {
    id: 'SIG-C2-006',
    name: 'HackTool.Offensive.PowerShellTcp',
    type: 'text',
    pattern: 'Invoke-PowerShellTcp',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Reverse-Shell',
    scope: 'any',
    description: 'Payload de reverse shell interativo Nishang Invoke-PowerShellTcp.',
  },
  {
    id: 'SIG-UAC-001',
    name: 'Exploit.UAC.FodhelperBypass',
    type: 'text',
    pattern: 'Software\\Classes\\ms-settings\\Shell\\Open\\command',
    caseInsensitive: true,
    severity: 'critical',
    score: 80,
    category: 'Privilege-Escalation',
    scope: 'any',
    description: 'Manipulação da chave de registro ms-settings usada no ataque de UAC Bypass via fodhelper.exe.',
  },
  {
    id: 'SIG-CRED-004',
    name: 'Stealer.Registry.SAMDump',
    type: 'text',
    pattern: 'reg save hklm\\sam',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Credential-Stealer',
    scope: 'any',
    description: 'Tentativa de exportar a colmeia SAM do Registro do Windows para quebra de hashes de senha.',
  },
  {
    id: 'SIG-EVADE-001',
    name: 'DefenseEvasion.LogClear.Wevtutil',
    type: 'text',
    pattern: 'wevtutil cl Security',
    caseInsensitive: true,
    severity: 'high',
    score: 70,
    category: 'Defense-Evasion',
    scope: 'any',
    description: 'Comando para apagar o log de eventos de Segurança do Windows e ocultar rastros de invasão.',
  },
  {
    id: 'SIG-RANSOM-005',
    name: 'Ransomware.Backup.WbadminDelete',
    type: 'text',
    pattern: 'wbadmin delete catalog -quiet',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Ransomware',
    scope: 'any',
    description: 'Destruição silenciosa do catálogo de backups do Windows típica de ransomwares.',
  },
  {
    id: 'SIG-STEAL-003',
    name: 'InfoStealer.Crypto.MetaMaskVault',
    type: 'text',
    pattern: 'nkbihfbeogaeaoehlefnkodbefgpgknn',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'InfoStealer',
    scope: 'any',
    description: 'Alvo específico do diretório da carteira MetaMask — padrão típico de info-stealers de criptomoedas.',
  },
  {
    id: 'SIG-STEAL-004',
    name: 'InfoStealer.Telegram.SessionTheft',
    type: 'text',
    pattern: 'D877F783D5D3EF8C',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'InfoStealer',
    scope: 'any',
    description: 'Identificador de arquivo de sessão do Telegram Desktop frequentemente visado por stealers.',
  },

  // 9. Wipers, Bootkits & MBR Destroyers
  {
    id: 'SIG-WIPER-001',
    name: 'Wiper.Disk.PhysicalDrive0',
    type: 'text',
    pattern: '\\\\.\\PhysicalDrive0',
    caseInsensitive: true,
    severity: 'critical',
    score: 80,
    category: 'Wiper/Bootkit',
    scope: 'any',
    description: 'Acesso direto ao disco físico primário (\\\\.\\PhysicalDrive0) — padrão típico de wipers de MBR e bootkits.',
  },
  {
    id: 'SIG-WIPER-002',
    name: 'Wiper.Disk.ShadowAndCatalogNuke',
    type: 'text',
    pattern: 'vssadmin.exe delete shadows',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Ransomware/Wiper',
    scope: 'any',
    description: 'Destruição forçada de cópias de sombra VSS do Windows.',
  },

  // 10. RATs (Remote Access Trojans) & C2 Families
  {
    id: 'SIG-RAT-001',
    name: 'Trojan.RAT.AsyncRAT',
    type: 'text',
    pattern: 'AsyncClient',
    caseInsensitive: false,
    severity: 'high',
    score: 75,
    category: 'RAT',
    scope: 'binary',
    description: 'Identificador interno característico do trojan de acesso remoto AsyncRAT.',
  },
  {
    id: 'SIG-RAT-002',
    name: 'Trojan.RAT.njRAT',
    type: 'text',
    pattern: 'njq8',
    caseInsensitive: false,
    severity: 'high',
    score: 70,
    category: 'RAT',
    scope: 'binary',
    description: 'Marcador clássico do trojan de acesso remoto njRAT (Bladabindi).',
  },
  {
    id: 'SIG-RAT-003',
    name: 'Trojan.RAT.Remcos',
    type: 'text',
    pattern: 'Remcos_Mutex_Inj',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'RAT',
    scope: 'any',
    description: 'Mutex de injeção característico do trojan de controle remoto Remcos RAT.',
  },
  {
    id: 'SIG-RAT-004',
    name: 'Backdoor.C2.HavocDemon',
    type: 'text',
    pattern: 'HavocFramework',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'Backdoor/C2',
    scope: 'any',
    description: 'Referência ao framework C2 ofensivo Havoc (Demon agent).',
  },
  {
    id: 'SIG-RAT-005',
    name: 'Backdoor.C2.SliverImplant',
    type: 'text',
    pattern: 'bishopfox/sliver',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'Backdoor/C2',
    scope: 'any',
    description: 'Referência interna ao implante C2 Sliver.',
  },

  // 11. Ransomware Families & Extortion Indicators
  {
    id: 'SIG-RANSOM-006',
    name: 'Ransomware.Family.LockBit',
    type: 'text',
    pattern: 'Restore-My-Files.txt',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Ransomware',
    scope: 'any',
    description: 'Nome clássico da nota de resgate gerada pelo ransomware LockBit.',
  },
  {
    id: 'SIG-RANSOM-007',
    name: 'Ransomware.Generic.DecryptInstructions',
    type: 'text',
    pattern: 'your personal files have been encrypted',
    caseInsensitive: true,
    severity: 'critical',
    score: 80,
    category: 'Ransomware',
    scope: 'any',
    description: 'Mensagem típica de extorsão de ransomware.',
  },

  // 12. InfoStealers, Exfiltration & Credential Harvesters
  {
    id: 'SIG-STEAL-005',
    name: 'InfoStealer.Exfil.TelegramBotAPI',
    type: 'text',
    pattern: 'api.telegram.org/bot',
    caseInsensitive: true,
    severity: 'high',
    score: 60,
    category: 'InfoStealer',
    scope: 'any',
    description: 'Endpoint de Bot API do Telegram amplamente usado por info-stealers (RedLine, Lumma, Vidar) para exfiltrar dados.',
  },
  {
    id: 'SIG-STEAL-006',
    name: 'InfoStealer.Family.RedLine',
    type: 'text',
    pattern: 'RedLine.Client',
    caseInsensitive: false,
    severity: 'critical',
    score: 90,
    category: 'InfoStealer',
    scope: 'any',
    description: 'Assinatura do info-stealer RedLine.',
  },
  {
    id: 'SIG-STEAL-007',
    name: 'InfoStealer.Crypto.WalletDat',
    type: 'text',
    pattern: '\\Electrum\\wallets',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'InfoStealer',
    scope: 'any',
    description: 'Alvo específico de carteiras de criptomoedas Electrum.',
  },

  // 13. Macro Viruses (WMI CommandLineEventConsumer is evaluated contextually in behaviorEngine.js!)
  {
    id: 'SIG-MACRO-002',
    name: 'MacroVirus.Office.DocumentOpen',
    type: 'text',
    pattern: 'Sub Document_Open()',
    caseInsensitive: true,
    severity: 'medium',
    score: 45,
    category: 'Macro-Malware',
    scope: 'any',
    description: 'Macro VBA Document_Open() executada automaticamente ao abrir documentos do Word.',
  },
  {
    id: 'SIG-MACRO-003',
    name: 'MacroVirus.Office.WorkbookOpen',
    type: 'text',
    pattern: 'Sub Workbook_Open()',
    caseInsensitive: true,
    severity: 'medium',
    score: 45,
    category: 'Macro-Malware',
    scope: 'any',
    description: 'Macro VBA Workbook_Open() executada automaticamente ao abrir planilhas Excel.',
  },

  // 14. Cryptojackers & Worms
  {
    id: 'SIG-MINER-003',
    name: 'CoinMiner.StratumSSL.Pool',
    type: 'text',
    pattern: 'stratum+ssl://',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'Cryptominer',
    scope: 'any',
    description: 'Protocolo Stratum criptografado usado por mineradores clandestinos (cryptojackers).',
  },
  {
    id: 'SIG-WORM-001',
    name: 'Worm.SMB.AdminShareLateral',
    type: 'text',
    pattern: '\\ADMIN$\\System32',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'Worm/Lateral',
    scope: 'any',
    description: 'Acesso ao compartilhamento administrativo remoto \\ADMIN$\\System32 típico de worms SMB e movimento lateral.',
  },

  // 2. Credential Dumping & Post-Exploitation Frameworks
  {
    id: 'SIG-CRED-001',
    name: 'HackTool.Mimikatz.Sekurlsa',
    type: 'text',
    pattern: 'sekurlsa::logonpasswords',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Credential-Stealer',
    scope: 'any',
    description: 'Comando de extração de credenciais da memória LSASS associado ao Mimikatz.',
  },
  {
    id: 'SIG-CRED-002',
    name: 'HackTool.Mimikatz.Banner',
    type: 'text',
    pattern: 'gentilkiwi',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'Credential-Stealer',
    scope: 'binary',
    description: 'Identificador interno frequentemente presente em binários do Mimikatz.',
  },
  {
    id: 'SIG-CRED-003',
    name: 'Stealer.LSASS.Dump',
    type: 'text',
    pattern: 'comsvcs.dll, MiniDump',
    caseInsensitive: true,
    severity: 'critical',
    score: 80,
    category: 'Credential-Stealer',
    scope: 'any',
    description: 'Técnica de despejo de memória do processo LSASS via comsvcs.dll para roubo de senhas.',
  },
  {
    id: 'SIG-C2-001',
    name: 'Backdoor.CobaltStrike.Beacon',
    type: 'text',
    pattern: '%c%c%c%c%c%c%c%c%cMSSE-%d-server',
    caseInsensitive: false,
    severity: 'critical',
    score: 95,
    category: 'Backdoor/C2',
    scope: 'any',
    description: 'Padrão de named pipe característico do Cobalt Strike Beacon.',
  },
  {
    id: 'SIG-C2-002',
    name: 'Backdoor.Meterpreter.Payload',
    type: 'text',
    pattern: 'metsrv.x86.dll',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'Backdoor/C2',
    scope: 'any',
    description: 'Referência à DLL reflexiva do payload Meterpreter (Metasploit).',
  },
  {
    id: 'SIG-C2-003',
    name: 'Backdoor.Meterpreter.X64',
    type: 'text',
    pattern: 'metsrv.x64.dll',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'Backdoor/C2',
    scope: 'any',
    description: 'Referência à DLL reflexiva x64 do payload Meterpreter (Metasploit).',
  },

  // 3. Shellcode & Binary Exploitation Patterns (Hex)
  {
    id: 'SIG-SHELL-001',
    name: 'Exploit.Shellcode.NOP-Sled-Exec',
    type: 'hex',
    pattern: '90909090909090909090909090909090eb',
    caseInsensitive: false,
    severity: 'high',
    score: 65,
    category: 'Shellcode',
    scope: 'binary',
    description: 'NOP sled de 16 bytes seguido de salto curto (JMP short), padrão comum em shellcode x86/x64.',
  },
  {
    id: 'SIG-SHELL-002',
    name: 'Exploit.Shellcode.PEB-Walk-X86',
    type: 'hex',
    pattern: '64a1300000008b400c',
    caseInsensitive: false,
    severity: 'high',
    score: 70,
    category: 'Shellcode',
    scope: 'binary',
    description: 'Instruções x86 de leitura direta do PEB (fs:[0x30] -> Ldr) usadas por shellcodes para resolver APIs ocultas.',
  },
  {
    id: 'SIG-SHELL-003',
    name: 'Exploit.Shellcode.PEB-Walk-X64',
    type: 'hex',
    pattern: '65488b042560000000488b4018',
    caseInsensitive: false,
    severity: 'high',
    score: 70,
    category: 'Shellcode',
    scope: 'binary',
    description: 'Instruções x64 de leitura direta do PEB->Ldr (gs:[0x60] + 0x18) comuns em loaders e shellcodes maliciosos.',
  },

  // 4. Ransomware Behaviors & Shadow Copy Deletion
  {
    id: 'SIG-RANSOM-001',
    name: 'Ransomware.ShadowCopy.Delete',
    type: 'text',
    pattern: 'vssadmin delete shadows /all /quiet',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Ransomware',
    scope: 'any',
    description: 'Comando destrutivo para apagar cópias de sombra (VSS) e impedir recuperação de arquivos.',
  },
  {
    id: 'SIG-RANSOM-002',
    name: 'Ransomware.WMIC.ShadowDelete',
    type: 'text',
    pattern: 'wmic shadowcopy delete',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Ransomware',
    scope: 'any',
    description: 'Comando WMIC usado por ransomwares para destruir backups locais do Windows.',
  },
  {
    id: 'SIG-RANSOM-003',
    name: 'Ransomware.Recovery.Disable',
    type: 'text',
    pattern: 'bcdedit /set {default} recoveryenabled no',
    caseInsensitive: true,
    severity: 'critical',
    score: 80,
    category: 'Ransomware',
    scope: 'any',
    description: 'Tentativa de desabilitar a recuperação de inicialização do Windows.',
  },
  {
    id: 'SIG-RANSOM-004',
    name: 'Ransomware.Note.Pattern',
    type: 'text',
    pattern: 'all your files have been encrypted',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'Ransomware',
    scope: 'any',
    description: 'Texto característico de nota de resgate de ransomware.',
  },

  // 5. PowerShell & Windows Defense Evasion
  {
    id: 'SIG-PS-001',
    name: 'Trojan.PowerShell.AMSI-Bypass',
    type: 'text',
    pattern: 'amsiInitFailed',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Defense-Evasion',
    scope: 'any',
    description: 'Tentativa explícita de neutralizar o AMSI (Antimalware Scan Interface) do Windows.',
  },
  {
    id: 'SIG-PS-002',
    name: 'Trojan.PowerShell.DefenderDisable',
    type: 'text',
    pattern: 'Set-MpPreference -DisableRealtimeMonitoring $true',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Defense-Evasion',
    scope: 'any',
    description: 'Comando PowerShell que desativa a proteção em tempo real do Windows Defender.',
  },
  {
    id: 'SIG-PS-003',
    name: 'Trojan.PowerShell.DefenderExclusion',
    type: 'text',
    pattern: 'Add-MpPreference -ExclusionPath',
    caseInsensitive: true,
    severity: 'high',
    score: 60,
    category: 'Defense-Evasion',
    scope: 'script',
    description: 'Script tenta adicionar exclusão no Windows Defender para ocultar payloads.',
  },
  {
    id: 'SIG-PS-004',
    name: 'Downloader.PowerShell.DownloadString',
    type: 'text',
    pattern: 'Net.WebClient).DownloadString(',
    caseInsensitive: true,
    severity: 'high',
    score: 55,
    category: 'Downloader',
    scope: 'script',
    description: 'Padrão clássico de download e execução em memória (fileless cradle) via PowerShell.',
  },
  // (PowerShell -EncodedCommand & FromBase64String are decoded and validated contextually in formatAnalyzers.js!)
  {
    id: 'SIG-PS-007',
    name: 'Downloader.Certutil.Dropper',
    type: 'text',
    pattern: 'certutil -urlcache -split -f',
    caseInsensitive: true,
    severity: 'high',
    score: 70,
    category: 'LOLBin-Dropper',
    scope: 'any',
    description: 'Abuso do utilitário certutil (LOLBin) para baixar payloads remotos.',
  },
  {
    id: 'SIG-PS-008',
    name: 'Downloader.MSHTA.RemoteExec',
    type: 'text',
    pattern: 'mshta.exe http',
    caseInsensitive: true,
    severity: 'high',
    score: 75,
    category: 'LOLBin-Dropper',
    scope: 'any',
    description: 'Execução remota de script HTML Application via mshta.exe.',
  },

  // 6. Reverse Shells & Webshells
  {
    id: 'SIG-REV-001',
    name: 'Backdoor.Bash.ReverseShell',
    type: 'text',
    pattern: '/dev/tcp/',
    caseInsensitive: false,
    severity: 'high',
    score: 65,
    category: 'Reverse-Shell',
    scope: 'script',
    description: 'Redirecionamento de socket TCP em Bash típico de reverse shell.',
  },
  {
    id: 'SIG-REV-002',
    name: 'Backdoor.Netcat.Shell',
    type: 'text',
    pattern: 'nc -e /bin/sh',
    caseInsensitive: true,
    severity: 'critical',
    score: 85,
    category: 'Reverse-Shell',
    scope: 'any',
    description: 'Execução de shell interativo remoto utilizando Netcat.',
  },
  {
    id: 'SIG-REV-003',
    name: 'Backdoor.PowerShell.TCPClient',
    type: 'text',
    pattern: 'System.Net.Sockets.TCPClient',
    caseInsensitive: true,
    severity: 'high',
    score: 55,
    category: 'Reverse-Shell',
    scope: 'script',
    description: 'Abertura de conexão TCP bruta em PowerShell frequentemente usada em reverse shells.',
  },
  {
    id: 'SIG-WEB-001',
    name: 'WebShell.PHP.EvalPost',
    type: 'text',
    pattern: 'eval($_POST[',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'WebShell',
    scope: 'script',
    description: 'WebShell PHP que executa código arbitrário recebido via HTTP POST.',
  },
  {
    id: 'SIG-WEB-002',
    name: 'WebShell.PHP.EvalBase64',
    type: 'text',
    pattern: 'eval(base64_decode(',
    caseInsensitive: true,
    severity: 'high',
    score: 75,
    category: 'WebShell',
    scope: 'script',
    description: 'Execução ofuscada de código PHP codificado em Base64 (padrão de backdoor/webshell).',
  },
  {
    id: 'SIG-WEB-003',
    name: 'WebShell.PHP.SystemGet',
    type: 'text',
    pattern: 'system($_GET[',
    caseInsensitive: true,
    severity: 'critical',
    score: 90,
    category: 'WebShell',
    scope: 'script',
    description: 'WebShell PHP que executa comandos do sistema operacional via parâmetro GET.',
  },
  {
    id: 'SIG-WEB-004',
    name: 'WebShell.PHP.ChinaChopper',
    type: 'text',
    pattern: '@eval($_POST[',
    caseInsensitive: true,
    severity: 'critical',
    score: 95,
    category: 'WebShell',
    scope: 'any',
    description: 'Assinatura clássica do webshell China Chopper.',
  },

  // 7. VBS / JS / Macro Droppers & Persistence
  {
    id: 'SIG-DROP-001',
    name: 'Dropper.WScript.ShellRun',
    type: 'text',
    pattern: 'CreateObject("WScript.Shell")',
    caseInsensitive: true,
    severity: 'medium',
    score: 40,
    category: 'Script-Dropper',
    scope: 'script',
    description: 'Instanciação de WScript.Shell para disparar processos externos do sistema.',
  },
  {
    id: 'SIG-DROP-002',
    name: 'Dropper.ADODB.StreamSave',
    type: 'text',
    pattern: 'CreateObject("ADODB.Stream")',
    caseInsensitive: true,
    severity: 'medium',
    score: 40,
    category: 'Script-Dropper',
    scope: 'script',
    description: 'Uso de ADODB.Stream em script para gravar binários baixados em disco.',
  },
  {
    id: 'SIG-DROP-003',
    name: 'Macro.Office.AutoOpen',
    type: 'text',
    pattern: 'Sub AutoOpen()',
    caseInsensitive: true,
    severity: 'medium',
    score: 35,
    category: 'Macro-Malware',
    scope: 'any',
    description: 'Macro VBA configurada para executar automaticamente ao abrir o documento.',
  },
  // (Registry Run persistence is evaluated contextually with target-path validation in behaviorEngine.js & containerParsers.js!)

  // 8. CryptoMiners & InfoStealers
  {
    id: 'SIG-MINER-001',
    name: 'CoinMiner.Stratum.Pool',
    type: 'text',
    pattern: 'stratum+tcp://',
    caseInsensitive: true,
    severity: 'high',
    score: 65,
    category: 'Cryptominer',
    scope: 'any',
    description: 'Protocolo Stratum utilizado por mineradores de criptomoedas (cryptojacking).',
  },
  {
    id: 'SIG-MINER-002',
    name: 'CoinMiner.XMRig.Config',
    type: 'text',
    pattern: 'donate-level',
    caseInsensitive: true,
    severity: 'medium',
    score: 25,
    category: 'Cryptominer',
    scope: 'script',
    description: 'Parâmetro de configuração típico do minerador Monero XMRig.',
  },
  {
    id: 'SIG-STEAL-001',
    name: 'InfoStealer.Discord.WebhookExfil',
    type: 'text',
    pattern: 'discord.com/api/webhooks/',
    caseInsensitive: true,
    severity: 'medium',
    score: 35,
    category: 'InfoStealer',
    scope: 'script',
    description: 'Endpoint de Webhook do Discord frequentemente abusado por stealers para exfiltração.',
  },
  {
    id: 'SIG-STEAL-002',
    name: 'InfoStealer.Browser.LoginData',
    type: 'text',
    pattern: 'Google\\Chrome\\User Data\\Default\\Login Data',
    caseInsensitive: true,
    severity: 'high',
    score: 60,
    category: 'InfoStealer',
    scope: 'any',
    description: 'Acesso direto ao banco de senhas salvas do Google Chrome.',
  },
];

class SignatureDatabase {
  constructor() {
    this.customHashes = [];
    this.customSignatures = [];
    this.intelHashes = [];
    this.intelSignatures = [];
    this.intelPacks = [];
    this.sha256Map = new Map();
    this.md5Map = new Map();
    this.patternEngine = new MultiPatternEngine();
    this.version = '2026.12.10-v1';
    this.loadCustomRules();
    this.loadThreatIntel();
    this.rebuild();
  }

  loadThreatIntel() {
    try {
      const loaded = loadThreatIntelPacks();
      this.intelHashes = loaded.hashes;
      this.intelSignatures = loaded.signatures;
      this.intelPacks = loaded.packs;
    } catch {
      this.intelHashes = [];
      this.intelSignatures = [];
      this.intelPacks = [];
    }
  }

  reloadThreatIntel() {
    this.loadThreatIntel();
    this.rebuild();
    return this.getSummary();
  }

  ensureDataDir() {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
  }

  loadCustomRules() {
    try {
      if (fs.existsSync(CUSTOM_RULES_PATH)) {
        const raw = JSON.parse(fs.readFileSync(CUSTOM_RULES_PATH, 'utf8'));
        this.customHashes = Array.isArray(raw.hashes) ? raw.hashes : [];
        this.customSignatures = Array.isArray(raw.signatures) ? raw.signatures : [];
      }
    } catch {
      this.customHashes = [];
      this.customSignatures = [];
    }
  }

  saveCustomRules() {
    this.ensureDataDir();
    fs.writeFileSync(
      CUSTOM_RULES_PATH,
      JSON.stringify(
        {
          hashes: this.customHashes,
          signatures: this.customSignatures,
        },
        null,
        2
      ),
      'utf8'
    );
  }

  rebuild() {
    this.sha256Map.clear();
    this.md5Map.clear();

    const allHashes = [...BUILTIN_HASHES, ...this.intelHashes, ...this.customHashes];
    for (const h of allHashes) {
      const normalized = String(h.hash || '').trim().toLowerCase();
      if (!normalized) continue;
      if (h.hashType === 'md5') {
        this.md5Map.set(normalized, h);
      } else {
        this.sha256Map.set(normalized, h);
      }
    }

    const allSigs = [...BUILTIN_SIGNATURES, ...this.intelSignatures, ...this.customSignatures];
    this.patternEngine.compile(allSigs);
  }

  lookupHash(sha256, md5) {
    if (sha256) {
      const hit = this.sha256Map.get(sha256.toLowerCase());
      if (hit) return hit;
    }
    if (md5) {
      const hit = this.md5Map.get(md5.toLowerCase());
      if (hit) return hit;
    }
    return null;
  }

  addCustomRule(rule) {
    if (rule.kind === 'hash') {
      const cleanHash = String(rule.hash || '').trim().toLowerCase();
      const hashType = cleanHash.length === 32 ? 'md5' : 'sha256';
      if (!/^[0-9a-f]{32}$|^[0-9a-f]{64}$/.test(cleanHash)) {
        throw new Error('Hash inválido. Informe um SHA-256 (64 caracteres hex) ou MD5 (32 caracteres hex).');
      }
      const entry = {
        id: `CUSTOM-HASH-${Date.now().toString(36).toUpperCase()}`,
        name: rule.name || 'Custom.Hash.Threat',
        hashType,
        hash: cleanHash,
        severity: rule.severity || 'critical',
        score: Number(rule.score) || 100,
        category: rule.category || 'Custom-Rule',
        description: rule.description || 'Regra de hash personalizada adicionada pelo usuário.',
        custom: true,
      };
      this.customHashes.push(entry);
      this.saveCustomRules();
      this.rebuild();
      return entry;
    }

    const pattern = String(rule.pattern || '').trim();
    if (pattern.length < 4) {
      throw new Error('O padrão deve ter pelo menos 4 caracteres.');
    }
    const type = rule.type === 'hex' ? 'hex' : rule.type === 'hexmask' ? 'hexmask' : 'text';
    if (type === 'hex') {
      const cleanHex = pattern.replace(/[\s\-:]/g, '');
      if (cleanHex.length < 4 || cleanHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleanHex)) {
        throw new Error('Padrão hexadecimal inválido (use pares hexadecimais, ex: 4D 5A 90 00).');
      }
    } else if (type === 'hexmask') {
      const trimmed = pattern.replace(/\s+/g, ' ').trim();
      if (
        trimmed.length < 8 ||
        trimmed.length > 2048 ||
        !/^[0-9a-fA-F?\[\]\(\)\|\s-]+$/.test(trimmed) ||
        !/[?\[\(]/.test(trimmed)
      ) {
        throw new Error('Padrão hexmask inválido (use bytes/curingas/saltos, ex: 4D 5A ?? 90 5? 00 ou 4D 5A [2-4] 90).');
      }
    }

    const entry = {
      id: `CUSTOM-SIG-${Date.now().toString(36).toUpperCase()}`,
      name: rule.name || 'Custom.Pattern.Rule',
      type,
      pattern,
      caseInsensitive: rule.caseInsensitive !== false && type !== 'hex',
      severity: rule.severity || 'high',
      score: Math.min(100, Math.max(10, Number(rule.score) || 75)),
      category: rule.category || 'Custom-Rule',
      scope: rule.scope || 'any',
      description: rule.description || 'Assinatura personalizada criada pelo usuário.',
      custom: true,
    };
    this.customSignatures.push(entry);
    this.saveCustomRules();
    this.rebuild();
    return entry;
  }

  deleteCustomRule(id) {
    const beforeH = this.customHashes.length;
    const beforeS = this.customSignatures.length;
    this.customHashes = this.customHashes.filter((r) => r.id !== id);
    this.customSignatures = this.customSignatures.filter((r) => r.id !== id);
    if (this.customHashes.length !== beforeH || this.customSignatures.length !== beforeS) {
      this.saveCustomRules();
      this.rebuild();
      return true;
    }
    return false;
  }

  getSummary() {
    return {
      version: this.version,
      totalHashes: this.sha256Map.size + this.md5Map.size,
      totalSignatures: this.patternEngine.signatureCount,
      dfaStates: this.patternEngine.exactDFA.stateCount + this.patternEngine.ciDFA.stateCount,
      builtinHashes: BUILTIN_HASHES,
      intelHashes: this.intelHashes,
      intelSignatures: this.intelSignatures,
      intelPacks: this.intelPacks,
      customHashes: this.customHashes,
      builtinSignatures: BUILTIN_SIGNATURES,
      customSignatures: this.customSignatures,
    };
  }
}

module.exports = {
  SignatureDatabase,
  BUILTIN_HASHES,
  BUILTIN_SIGNATURES,
};
