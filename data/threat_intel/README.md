AegisGuard — Threat-Intel Packs (data/threat_intel)
====================================================

Drop files into this folder. On startup (and via POST /api/intel/reload) the engine
loads every *.json, *.txt and *.yar here and compiles the signatures into the same
Aho-Corasick DFA used by the streaming scanner. Hashes are merged into the SHA-256/MD5
lookup maps.

Auto-generated packs start with `_auto_` and are written by engine/feedUpdater.js
(CLI: `node engine/feedUpdater.js`, API: `POST /api/intel/update`). Do not hand-edit
those; edit feeds.json or drop your own pack files.

1. JSON pack
------------
{
  "hashes": [
    {
      "name": "Trojan.Example",
      "hashType": "sha256",            // or "md5"
      "hash": "<64 or 32 hex chars>",
      "severity": "critical",          // critical | high | medium | low
      "score": 100,
      "category": "Trojan",
      "description": "optional"
    }
  ],
  "signatures": [
    {
      "name": "Family.Marker",
      "type": "text",                  // "text" | "hex" | "hexmask"
      "pattern": "unique-family-string",
      "caseInsensitive": true,
      "severity": "high",
      "score": 85,
      "category": "Ransomware",
      "scope": "any",                  // "any" | "binary"
      "description": "optional"
    }
  ]
}

hexmask example:
  "type": "hexmask",
  "pattern": "4D 5A ?? 90 5? 00"
  "pattern": "4D 5A [2-4] 90 00"
  "pattern": "(DE AD | BE EF) 90 00"
Each byte token is 2 characters of hex/`?` wildcards: whole byte `??` or one nibble
`5?` / `?A`. Jumps `[n]` / `[n-m]` (up to 64) and alternatives `(aa|bb|...)` are
expanded into up to 16 variants. The engine compiles the longest literal run as the
anchor (at least 2 bytes required) and backtracks gaps/wildcards around it, including
across streaming chunk boundaries.

2. Hash list (*.txt)
--------------------
One hash per line, optional name after comma/semicolon/tab.
Lines starting with # are ignored.
  <sha256-or-md5>,Optional Name
  <sha256-or-md5>

3. YARA-lite rules (*.yar)
--------------------------
Supported subset:
  rule Name {
    meta:
      severity = "high"
      score = 85
      category = "Ransomware"
      description = "text"
    strings:
      $a = "exact text" ascii nocase
      $b = "wide text" wide
      $c = { 6D 69 6D 69 6B 61 74 7A }      // exact hex bytes
      $d = { 4D 5A ?? 90 5? 00 }            // masked hex (?? byte / nibble wildcard)
      $e = { 4D 5A [2-4] 90 00 }            // jump [n] / [n-m]
      $f = { (DE AD | BE EF) 90 00 }        // alternatives
      $g = /AKIA[0-9A-Z]{16}/ nocase         // regex (JS RegExp engine)
    condition:
      any of them                 // independent strings
      all of them                 // correlated: every string must match
      all of ($a1, $a2*)          // correlated subset by id/prefix
      any of ($a1, $b*)           // independent subset
  }

"all of them" / "all of ($...)" are correlated rules: every selected string is compiled
as a member of the same group and the rule fires only once all members were seen in the
same scan session (including across streaming chunks). Other conditions (e.g.
"$a and filesize < 100", counts like "#a > 2") are reported as skipped.

Regex strings are matched per chunk as latin1 text with a 256-byte overlap carry; very
long regex matches (longer than 256 bytes) spanning a chunk boundary are not guaranteed.

Still not supported (reported as "skipped" in the pack report, never approximated):
  - hex masks whose longest literal run is shorter than 2 bytes
  - invalid jumps (e.g. [9-2]) or more than 16 alternative variants
  - condition expressions beyond any/all of them and any/all of ($subset)
  - fullword modifier, regex wide modifier, offsets ("at", "in")

4. Feeds (data/feeds.json)
--------------------------
Optional custom feeds pulled by the updater:
{
  "feeds": [
    { "name": "my-hashes", "url": "https://example.com/hashes.txt", "format": "hashlist" },
    { "name": "my-pack",   "url": "https://example.com/pack.json",  "format": "json" },
    { "name": "my-rules",  "url": "https://example.com/rules.yar",  "format": "yar",
      "headers": { "X-Api-Key": "..." } }
  ]
}
Formats: hashlist (raw txt), json (hashes/signatures pack), yar (YARA-lite).

Built-in providers in engine/feedUpdater.js:
  - feodo-c2      : abuse.ch Feodo Tracker C2 IP blocklist (no auth) -> signatures
  - sslbl-c2      : abuse.ch SSLBL C2 IP list (no auth; currently empty/deprecated)
  - malwarebazaar : abuse.ch MalwareBazaar recent hashes (set env ABUSECH_AUTH_KEY)
  - custom feeds  : everything in data/feeds.json

5. Starter pack
---------------
starter_family_strings.json ships family-specific public artifacts (Mimikatz, Cobalt Strike,
WannaCry, LockBit, webshells, stealers, RAT class names). Bare family/product words are
deliberately avoided because signed binaries can contain security strings; examples with
only a vendor name caused false positives on node.exe during calibration.
