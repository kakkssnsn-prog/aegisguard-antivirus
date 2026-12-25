'use strict';

/**
 * Bounded User-Mode x86-32 CPU Emulator, Shellcode Unpacker & API Tracer.
 *
 * Designed for safe, deterministic static-dynamic hybrid unpacking:
 *  - Hard limits: 64 MB max virtual workspace, 500 ms wall timeout, 250,000 max instructions
 *  - Sparse 4 KB paged virtual memory with dirty-page tracking for self-modifying code / OEP dumps
 *  - Synthetic PEB/TEB + hooked Windows API stubs (VirtualAlloc, VirtualAllocEx, WriteProcessMemory,
 *    CreateRemoteThread, LoadLibraryA, GetProcAddress, IsDebuggerPresent -> 0, etc.)
 *  - Anti-analysis counter-measures: CPUID(0x40000000) returns bare-metal clean, RDTSC monotonic
 *  - Detects UPX/ASPack/MPRESS OEP transitions (`POPAD; JMP/RET OEP`) and self-decrypting shellcode
 *    loops (XOR/ADD/ROL/FNSTENV/call-pop), dumps unpacked memory, and returns structured API trace!
 */

const PAGE_SIZE = 4096;
const MAX_PAGES = 16384; // 64 MB hard workspace cap
const API_STUB_BASE = 0x7f000000;
const HEAP_BASE = 0x20000000;
const STACK_BASE = 0x00180000;
const STACK_INIT_ESP = 0x0019f000;

class SparseMemory {
  constructor() {
    this.pages = new Map(); // pageIndex -> Uint8Array(4096)
    this.dirtyPages = new Set();
    this.writeCount = 0;
  }

  _getPage(addr, create = false) {
    const pIdx = (addr >>> 12) >>> 0;
    let page = this.pages.get(pIdx);
    if (!page && create) {
      if (this.pages.size >= MAX_PAGES) return null;
      page = new Uint8Array(PAGE_SIZE);
      this.pages.set(pIdx, page);
    }
    return page;
  }

  loadBuffer(va, buf, markDirty = false) {
    let cur = va >>> 0;
    let off = 0;
    while (off < buf.length) {
      const pIdx = (cur >>> 12) >>> 0;
      const pOff = cur & 0xfff;
      const page = this._getPage(cur, true);
      if (!page) break;
      const take = Math.min(PAGE_SIZE - pOff, buf.length - off);
      page.set(buf.subarray(off, off + take), pOff);
      if (markDirty) this.dirtyPages.add(pIdx);
      cur = (cur + take) >>> 0;
      off += take;
    }
  }

  readU8(addr) {
    const page = this._getPage(addr >>> 0, false);
    return page ? page[addr & 0xfff] : 0;
  }

  writeU8(addr, val) {
    const u = addr >>> 0;
    const page = this._getPage(u, true);
    if (!page) return;
    page[u & 0xfff] = val & 0xff;
    this.dirtyPages.add(u >>> 12);
    this.writeCount++;
  }

  readU16(addr) {
    const u = addr >>> 0;
    return this.readU8(u) | (this.readU8((u + 1) >>> 0) << 8);
  }

  readU32(addr) {
    const u = addr >>> 0;
    return (
      this.readU8(u) |
      (this.readU8((u + 1) >>> 0) << 8) |
      (this.readU8((u + 2) >>> 0) << 16) |
      (this.readU8((u + 3) >>> 0) << 24)
    ) >>> 0;
  }

  writeU32(addr, val) {
    const u = addr >>> 0;
    this.writeU8(u, val & 0xff);
    this.writeU8((u + 1) >>> 0, (val >>> 8) & 0xff);
    this.writeU8((u + 2) >>> 0, (val >>> 16) & 0xff);
    this.writeU8((u + 3) >>> 0, (val >>> 24) & 0xff);
  }

  readCString(addr, maxLen = 128) {
    let out = '';
    const u = addr >>> 0;
    for (let i = 0; i < maxLen; i++) {
      const b = this.readU8((u + i) >>> 0);
      if (b === 0) break;
      if (b >= 0x20 && b <= 0x7e) out += String.fromCharCode(b);
      else break;
    }
    return out;
  }

  /**
   * Copy a virtual range into a flat Buffer. Unmapped pages read as zero,
   * mirroring how the emulated image would see them.
   */
  dumpRange(va, len) {
    const out = Buffer.alloc(len);
    let cur = va >>> 0;
    let off = 0;
    while (off < len) {
      const pOff = cur & 0xfff;
      const take = Math.min(PAGE_SIZE - pOff, len - off);
      const page = this._getPage(cur, false);
      if (page) out.set(page.subarray(pOff, pOff + take), off);
      cur = (cur + take) >>> 0;
      off += take;
    }
    return out;
  }

  /**
   * Dump all non-stack dirty (written) memory pages as contiguous Buffers (capped at 2 MB total).
   */
  dumpDirtyRegions(maxTotalBytes = 2 * 1024 * 1024) {
    const sorted = Array.from(this.dirtyPages)
      .filter((p) => {
        const va = (p << 12) >>> 0;
        return va < STACK_BASE || va >= STACK_BASE + 0x30000;
      })
      .sort((a, b) => a - b);

    const regions = [];
    let total = 0;
    let i = 0;
    while (i < sorted.length && total < maxTotalBytes) {
      const startPage = sorted[i];
      let endPage = startPage;
      while (i + 1 < sorted.length && sorted[i + 1] === endPage + 1) {
        endPage = sorted[++i];
      }
      const numPages = endPage - startPage + 1;
      const byteLen = Math.min(numPages * PAGE_SIZE, maxTotalBytes - total);
      const out = Buffer.allocUnsafe(byteLen);
      let written = 0;
      for (let p = startPage; p <= endPage && written < byteLen; p++) {
        const pg = this.pages.get(p);
        const take = Math.min(PAGE_SIZE, byteLen - written);
        if (pg) out.set(pg.subarray(0, take), written);
        written += take;
      }
      regions.push({ va: (startPage << 12) >>> 0, buffer: out });
      total += written;
      i++;
    }
    return regions;
  }
}

class X86Emulator {
  constructor(options = {}) {
    this.maxInstructions = options.maxInstructions || 200000;
    this.timeoutMs = options.timeoutMs || 450;
    this.mem = new SparseMemory();
    this.regs = new Uint32Array(8); // EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI
    this.eip = 0;
    this.zf = 0;
    this.cf = 0;
    this.sf = 0;
    this.df = 0;
    this.fpuIp = 0;
    this.rdtscCounter = 0x100000;

    this.regs[4] = STACK_INIT_ESP; // ESP
    this.regs[5] = STACK_INIT_ESP; // EBP
    this.mem._getPage(STACK_INIT_ESP, true);
    this.mem._getPage(STACK_INIT_ESP - PAGE_SIZE, true);

    this.nextHeapVa = HEAP_BASE;
    this.apiByStubAddr = new Map();
    this.apiTrace = [];
    this.antiAnalysisHits = [];
    this.popadSeen = false;
    this.oepReached = false;
    this.oepAddress = 0;
    this.halted = false;
    this.haltReason = '';
    this.instructionsExecuted = 0;
  }

  registerApiStub(apiName) {
    const idx = this.apiByStubAddr.size;
    const stubAddr = (API_STUB_BASE + idx * 16) >>> 0;
    this.apiByStubAddr.set(stubAddr, apiName);
    return stubAddr;
  }

  _handleApiCall(apiName) {
    const esp = this.regs[4];
    const retAddr = this.mem.readU32(esp);
    const arg0 = this.mem.readU32((esp + 4) >>> 0);
    const arg1 = this.mem.readU32((esp + 8) >>> 0);
    const arg2 = this.mem.readU32((esp + 12) >>> 0);
    const arg3 = this.mem.readU32((esp + 16) >>> 0);

    const lower = apiName.toLowerCase();
    const record = { api: apiName, args: [arg0, arg1, arg2, arg3], step: this.instructionsExecuted };
    let stdcallArgs = 0;
    let retVal = 1;

    if (lower === 'virtualalloc') {
      const allocSize = Math.min(Math.max(arg1 || 4096, 4096), 4 * 1024 * 1024);
      retVal = this.nextHeapVa;
      this.nextHeapVa = (this.nextHeapVa + ((allocSize + 0xfff) & ~0xfff)) >>> 0;
      stdcallArgs = 4;
    } else if (lower === 'virtualallocex') {
      const allocSize = Math.min(Math.max(arg2 || 4096, 4096), 4 * 1024 * 1024);
      retVal = this.nextHeapVa;
      this.nextHeapVa = (this.nextHeapVa + ((allocSize + 0xfff) & ~0xfff)) >>> 0;
      stdcallArgs = 5;
    } else if (lower === 'virtualprotect') {
      stdcallArgs = 4;
      retVal = 1;
    } else if (lower === 'writeprocessmemory') {
      stdcallArgs = 5;
      retVal = 1;
    } else if (lower === 'createremotethread') {
      stdcallArgs = 7;
      retVal = 0x1004;
    } else if (lower === 'loadlibrarya' || lower === 'loadlibraryw') {
      record.strArg = this.mem.readCString(arg0, 64);
      stdcallArgs = 1;
      retVal = 0x76000000;
    } else if (lower === 'getprocaddress') {
      const fnName = this.mem.readCString(arg1, 64);
      record.strArg = fnName;
      retVal = fnName ? this.registerApiStub(fnName) : 0;
      stdcallArgs = 2;
    } else if (lower === 'isdebuggerpresent') {
      // Countermeasure: always report clean (not debugged!)
      this.antiAnalysisHits.push('IsDebuggerPresent');
      retVal = 0;
      stdcallArgs = 0;
    } else if (lower === 'checkremotedebuggerpresent') {
      this.antiAnalysisHits.push('CheckRemoteDebuggerPresent');
      if (arg1) this.mem.writeU32(arg1, 0);
      retVal = 1;
      stdcallArgs = 2;
    } else if (lower === 'exitprocess' || lower === 'terminateprocess') {
      this.apiTrace.push(record);
      this.halted = true;
      this.haltReason = 'ExitProcess';
      return;
    } else if (lower === 'createfilea' || lower === 'createfilew') {
      record.strArg = this.mem.readCString(arg0, 96);
      retVal = 0x200;
      stdcallArgs = 7;
    } else if (lower === 'writefile') {
      retVal = 1;
      stdcallArgs = 5;
    } else if (lower === 'winexec') {
      record.strArg = this.mem.readCString(arg0, 96);
      retVal = 33;
      stdcallArgs = 2;
    } else if (lower === 'urldownloadtofilea' || lower === 'urldownloadtofilew') {
      record.strArg = this.mem.readCString(arg1, 128);
      retVal = 0;
      stdcallArgs = 5;
    }

    if (this.apiTrace.length < 256) this.apiTrace.push(record);
    this.regs[0] = retVal >>> 0;
    this.regs[4] = (esp + 4 + stdcallArgs * 4) >>> 0;
    this.eip = retAddr;
  }

  _push32(val) {
    this.regs[4] = (this.regs[4] - 4) >>> 0;
    this.mem.writeU32(this.regs[4], val >>> 0);
  }

  _pop32() {
    const val = this.mem.readU32(this.regs[4]);
    this.regs[4] = (this.regs[4] + 4) >>> 0;
    return val;
  }

  _getReg8(idx) {
    if (idx < 4) return this.regs[idx] & 0xff;
    return (this.regs[idx - 4] >>> 8) & 0xff;
  }

  _setReg8(idx, val) {
    const b = val & 0xff;
    if (idx < 4) this.regs[idx] = ((this.regs[idx] & 0xffffff00) | b) >>> 0;
    else this.regs[idx - 4] = ((this.regs[idx - 4] & 0xffff00ff) | (b << 8)) >>> 0;
  }

  _setFlags32(res, cf = 0) {
    const u = res >>> 0;
    this.zf = u === 0 ? 1 : 0;
    this.sf = (u & 0x80000000) !== 0 ? 1 : 0;
    this.cf = cf ? 1 : 0;
  }

  _setFlags8(res, cf = 0) {
    const u = res & 0xff;
    this.zf = u === 0 ? 1 : 0;
    this.sf = (u & 0x80) !== 0 ? 1 : 0;
    this.cf = cf ? 1 : 0;
  }

  _fetch8() {
    const v = this.mem.readU8(this.eip);
    this.eip = (this.eip + 1) >>> 0;
    return v;
  }

  _fetchI8() {
    const v = this._fetch8();
    return v >= 128 ? v - 256 : v;
  }

  _fetch32() {
    const v = this.mem.readU32(this.eip);
    this.eip = (this.eip + 4) >>> 0;
    return v;
  }

  _decodeModRM() {
    const modrm = this._fetch8();
    const mod = (modrm >>> 6) & 3;
    const reg = (modrm >>> 3) & 7;
    const rm = modrm & 7;

    if (mod === 3) {
      return { isReg: true, reg, rm, addr: 0 };
    }

    let addr = 0;
    if (rm === 4) {
      // SIB byte
      const sib = this._fetch8();
      const scale = 1 << ((sib >>> 6) & 3);
      const index = (sib >>> 3) & 7;
      const base = sib & 7;
      if (base === 5 && mod === 0) addr = this._fetch32();
      else addr = this.regs[base];
      if (index !== 4) addr = (addr + this.regs[index] * scale) >>> 0;
    } else if (mod === 0 && rm === 5) {
      addr = this._fetch32();
    } else {
      addr = this.regs[rm];
    }

    if (mod === 1) addr = (addr + this._fetchI8()) >>> 0;
    else if (mod === 2) addr = (addr + (this._fetch32() | 0)) >>> 0;

    return { isReg: false, reg, rm, addr };
  }

  _readRM32(m) {
    return m.isReg ? this.regs[m.rm] : this.mem.readU32(m.addr);
  }

  _writeRM32(m, val) {
    if (m.isReg) this.regs[m.rm] = val >>> 0;
    else this.mem.writeU32(m.addr, val >>> 0);
  }

  _readRM8(m) {
    return m.isReg ? this._getReg8(m.rm) : this.mem.readU8(m.addr);
  }

  _writeRM8(m, val) {
    if (m.isReg) this._setReg8(m.rm, val & 0xff);
    else this.mem.writeU8(m.addr, val & 0xff);
  }

  _alu32(op, a, b) {
    let res = 0;
    let cf = 0;
    switch (op) {
      case 0: res = a + b; cf = res > 0xffffffff ? 1 : 0; break; // ADD
      case 1: res = a | b; break; // OR
      case 4: res = a & b; break; // AND
      case 5: res = (a - b) >>> 0; cf = a < b ? 1 : 0; break; // SUB
      case 6: res = a ^ b; break; // XOR
      case 7: res = (a - b) >>> 0; cf = a < b ? 1 : 0; break; // CMP
      default: res = a;
    }
    this._setFlags32(res, cf);
    return res >>> 0;
  }

  _alu8(op, a, b) {
    let res = 0;
    let cf = 0;
    switch (op) {
      case 0: res = a + b; cf = res > 0xff ? 1 : 0; break;
      case 1: res = a | b; break;
      case 4: res = a & b; break;
      case 5: res = (a - b) & 0xff; cf = a < b ? 1 : 0; break;
      case 6: res = a ^ b; break;
      case 7: res = (a - b) & 0xff; cf = a < b ? 1 : 0; break;
      default: res = a;
    }
    this._setFlags8(res, cf);
    return res & 0xff;
  }

  _cond(cc) {
    switch (cc) {
      case 0x2: return this.cf === 1; // JB
      case 0x3: return this.cf === 0; // JAE
      case 0x4: return this.zf === 1; // JE
      case 0x5: return this.zf === 0; // JNE
      case 0x6: return this.cf === 1 || this.zf === 1; // JBE
      case 0x7: return this.cf === 0 && this.zf === 0; // JA
      case 0x8: return this.sf === 1; // JS
      case 0x9: return this.sf === 0; // JNS
      case 0xc: return this.sf === 1; // JL (approx)
      case 0xd: return this.sf === 0; // JGE
      case 0xe: return this.zf === 1 || this.sf === 1; // JLE
      case 0xf: return this.zf === 0 && this.sf === 0; // JG
      default: return false;
    }
  }

  run(startEip) {
    this.eip = startEip >>> 0;
    const deadline = Date.now() + this.timeoutMs;
    let consecutiveNops = 0;

    while (!this.halted && this.instructionsExecuted < this.maxInstructions) {
      if ((this.instructionsExecuted & 4095) === 0 && Date.now() >= deadline) {
        this.haltReason = 'timeout';
        break;
      }

      // Check API stub hook
      if (this.apiByStubAddr.has(this.eip)) {
        this._handleApiCall(this.apiByStubAddr.get(this.eip));
        this.instructionsExecuted++;
        continue;
      }

      // Check OEP transition: jumped to a written/unpacked page after POPAD!
      if (this.popadSeen && this.mem.dirtyPages.has(this.eip >>> 12) && this.mem.writeCount >= 32) {
        this.oepReached = true;
        this.oepAddress = this.eip;
        this.haltReason = 'oep_reached';
        break;
      }

      const startPc = this.eip;
      let repPrefix = false;
      let op = this._fetch8();

      // Handle prefixes (REP/FS/GS/REX-lite)
      while (op === 0xf3 || op === 0xf2 || op === 0x64 || op === 0x65 || op === 0x66) {
        if (op === 0xf3) repPrefix = true;
        op = this._fetch8();
      }

      this.instructionsExecuted++;

      if (op === 0x90) {
        consecutiveNops++;
        if (consecutiveNops > 2048) { this.haltReason = 'nop_run'; break; }
        continue;
      }
      consecutiveNops = 0;

      // 1-byte opcodes
      if (op >= 0x40 && op <= 0x47) { // INC r32
        const r = op - 0x40;
        this.regs[r] = (this.regs[r] + 1) >>> 0;
        this._setFlags32(this.regs[r], this.cf);
      } else if (op >= 0x48 && op <= 0x4f) { // DEC r32
        const r = op - 0x48;
        this.regs[r] = (this.regs[r] - 1) >>> 0;
        this._setFlags32(this.regs[r], this.cf);
      } else if (op >= 0x50 && op <= 0x57) { // PUSH r32
        this._push32(this.regs[op - 0x50]);
      } else if (op >= 0x58 && op <= 0x5f) { // POP r32
        this.regs[op - 0x58] = this._pop32();
      } else if (op === 0x60) { // PUSHAD
        const oldEsp = this.regs[4];
        for (let r = 0; r < 8; r++) this._push32(r === 4 ? oldEsp : this.regs[r]);
      } else if (op === 0x61) { // POPAD
        for (let r = 7; r >= 0; r--) {
          const v = this._pop32();
          if (r !== 4) this.regs[r] = v;
        }
        this.popadSeen = true;
      } else if (op === 0x68) { // PUSH imm32
        this._push32(this._fetch32());
      } else if (op === 0x6a) { // PUSH imm8
        this._push32(this._fetchI8() >>> 0);
      } else if (op >= 0x70 && op <= 0x7f) { // Jcc rel8
        const rel = this._fetchI8();
        if (this._cond(op & 0x0f)) this.eip = (this.eip + rel) >>> 0;
      } else if (op >= 0xb0 && op <= 0xb7) { // MOV r8, imm8
        this._setReg8(op - 0xb0, this._fetch8());
      } else if (op >= 0xb8 && op <= 0xbf) { // MOV r32, imm32
        this.regs[op - 0xb8] = this._fetch32();
      } else if (op === 0x88) { // MOV r/m8, r8
        const m = this._decodeModRM();
        this._writeRM8(m, this._getReg8(m.reg));
      } else if (op === 0x89) { // MOV r/m32, r32
        const m = this._decodeModRM();
        this._writeRM32(m, this.regs[m.reg]);
      } else if (op === 0x8a) { // MOV r8, r/m8
        const m = this._decodeModRM();
        this._setReg8(m.reg, this._readRM8(m));
      } else if (op === 0x8b) { // MOV r32, r/m32
        const m = this._decodeModRM();
        this.regs[m.reg] = this._readRM32(m);
      } else if (op === 0x8d) { // LEA r32, m
        const m = this._decodeModRM();
        this.regs[m.reg] = m.addr >>> 0;
      } else if (op === 0xc6) { // MOV r/m8, imm8
        const m = this._decodeModRM();
        this._writeRM8(m, this._fetch8());
      } else if (op === 0xc7) { // MOV r/m32, imm32
        const m = this._decodeModRM();
        this._writeRM32(m, this._fetch32());
      } else if (op === 0x80) { // ALU r/m8, imm8
        const m = this._decodeModRM();
        const imm = this._fetch8();
        const res = this._alu8(m.reg, this._readRM8(m), imm);
        if (m.reg !== 7) this._writeRM8(m, res);
      } else if (op === 0x81 || op === 0x83) { // ALU r/m32, imm32/imm8
        const m = this._decodeModRM();
        const imm = op === 0x83 ? (this._fetchI8() >>> 0) : this._fetch32();
        const res = this._alu32(m.reg, this._readRM32(m), imm);
        if (m.reg !== 7) this._writeRM32(m, res);
      } else if (op === 0x00 || op === 0x08 || op === 0x20 || op === 0x28 || op === 0x30 || op === 0x38) { // ALU r/m8, r8
        const m = this._decodeModRM();
        const res = this._alu8(op >>> 3, this._readRM8(m), this._getReg8(m.reg));
        if ((op >>> 3) !== 7) this._writeRM8(m, res);
      } else if (op === 0x02 || op === 0x0a || op === 0x22 || op === 0x2a || op === 0x32 || op === 0x3a) { // ALU r8, r/m8
        const m = this._decodeModRM();
        const res = this._alu8(op >>> 3, this._getReg8(m.reg), this._readRM8(m));
        if ((op >>> 3) !== 7) this._setReg8(m.reg, res);
      } else if (op === 0x01 || op === 0x09 || op === 0x21 || op === 0x29 || op === 0x31 || op === 0x39) { // ALU r/m32, r32
        const m = this._decodeModRM();
        const res = this._alu32(op >>> 3, this._readRM32(m), this.regs[m.reg]);
        if ((op >>> 3) !== 7) this._writeRM32(m, res);
      } else if (op === 0x03 || op === 0x0b || op === 0x23 || op === 0x2b || op === 0x33 || op === 0x3b) { // ALU r32, r/m32
        const m = this._decodeModRM();
        const res = this._alu32(op >>> 3, this.regs[m.reg], this._readRM32(m));
        if ((op >>> 3) !== 7) this.regs[m.reg] = res;
      } else if (op === 0x84) { // TEST r/m8, r8
        const m = this._decodeModRM();
        this._setFlags8(this._readRM8(m) & this._getReg8(m.reg), 0);
      } else if (op === 0x85) { // TEST r/m32, r32
        const m = this._decodeModRM();
        this._setFlags32(this._readRM32(m) & this.regs[m.reg], 0);
      } else if (op === 0xc0 || op === 0xc1) { // SHIFT/ROT r/m, imm8
        const m = this._decodeModRM();
        const cnt = this._fetch8() & 31;
        if (op === 0xc0) {
          let v = this._readRM8(m);
          const c = cnt & 7;
          if (m.reg === 0) v = ((v << c) | (v >>> (8 - c))) & 0xff; // ROL
          else if (m.reg === 1) v = ((v >>> c) | (v << (8 - c))) & 0xff; // ROR
          else if (m.reg === 4) v = (v << cnt) & 0xff;
          else if (m.reg === 5) v = (v >>> cnt) & 0xff;
          this._writeRM8(m, v);
          this._setFlags8(v, 0);
        } else {
          let v = this._readRM32(m);
          if (m.reg === 0) v = ((v << cnt) | (v >>> (32 - cnt))) >>> 0; // ROL
          else if (m.reg === 1) v = ((v >>> cnt) | (v << (32 - cnt))) >>> 0; // ROR
          else if (m.reg === 4) v = (v << cnt) >>> 0;
          else if (m.reg === 5) v = (v >>> cnt) >>> 0;
          this._writeRM32(m, v);
          this._setFlags32(v, 0);
        }
      } else if (op === 0xe8) { // CALL rel32
        const rel = this._fetch32() | 0;
        this._push32(this.eip);
        this.eip = (this.eip + rel) >>> 0;
      } else if (op === 0xe9) { // JMP rel32
        const rel = this._fetch32() | 0;
        this.eip = (this.eip + rel) >>> 0;
      } else if (op === 0xeb) { // JMP rel8
        const rel = this._fetchI8();
        this.eip = (this.eip + rel) >>> 0;
      } else if (op === 0xe2) { // LOOP rel8
        const rel = this._fetchI8();
        this.regs[1] = (this.regs[1] - 1) >>> 0;
        if (this.regs[1] !== 0) this.eip = (this.eip + rel) >>> 0;
      } else if (op === 0xc3 || op === 0xc2) { // RET / RET imm16
        const popBytes = op === 0xc2 ? (this._fetch8() | (this._fetch8() << 8)) : 0;
        const retAddr = this._pop32();
        this.regs[4] = (this.regs[4] + popBytes) >>> 0;
        if (retAddr === 0) { this.haltReason = 'ret_zero'; break; }
        this.eip = retAddr;
      } else if (op === 0xff) { // CALL/JMP/PUSH/INC/DEC r/m32
        const m = this._decodeModRM();
        if (m.reg === 2) { // CALL r/m32
          const target = this._readRM32(m);
          this._push32(this.eip);
          this.eip = target;
        } else if (m.reg === 4) { // JMP r/m32
          this.eip = this._readRM32(m);
        } else if (m.reg === 6) { // PUSH r/m32
          this._push32(this._readRM32(m));
        } else if (m.reg === 0) {
          this._writeRM32(m, (this._readRM32(m) + 1) >>> 0);
        } else if (m.reg === 1) {
          this._writeRM32(m, (this._readRM32(m) - 1) >>> 0);
        }
      } else if (op === 0xa4 || op === 0xaa || op === 0xac) { // MOVSB / STOSB / LODSB
        const step = this.df ? -1 : 1;
        const count = repPrefix ? Math.min(this.regs[1], 65536) : 1;
        for (let k = 0; k < count; k++) {
          if (op === 0xa4) {
            this.mem.writeU8(this.regs[7], this.mem.readU8(this.regs[6]));
            this.regs[6] = (this.regs[6] + step) >>> 0;
            this.regs[7] = (this.regs[7] + step) >>> 0;
          } else if (op === 0xaa) {
            this.mem.writeU8(this.regs[7], this.regs[0] & 0xff);
            this.regs[7] = (this.regs[7] + step) >>> 0;
          } else if (op === 0xac) {
            this._setReg8(0, this.mem.readU8(this.regs[6]));
            this.regs[6] = (this.regs[6] + step) >>> 0;
          }
        }
        if (repPrefix) this.regs[1] = (this.regs[1] - count) >>> 0;
      } else if (op === 0xfc) {
        this.df = 0;
      } else if (op === 0xfd) {
        this.df = 1;
      } else if (op === 0xd9) { // FPU / FNSTENV (shikata_ga_nai GetPC!)
        const m = this._decodeModRM();
        if (m.reg === 6) {
          // FNSTENV stores last FPU instruction pointer at [m.addr + 12]
          this.mem.writeU32((m.addr + 12) >>> 0, this.fpuIp || startPc);
        } else {
          this.fpuIp = startPc;
        }
      } else if (op === 0x0f) { // 2-byte opcodes
        const op2 = this._fetch8();
        if (op2 >= 0x80 && op2 <= 0x8f) {
          const rel = this._fetch32() | 0;
          if (this._cond(op2 & 0x0f)) this.eip = (this.eip + rel) >>> 0;
        } else if (op2 === 0xb6) { // MOVZX r32, r/m8
          const m = this._decodeModRM();
          this.regs[m.reg] = this._readRM8(m);
        } else if (op2 === 0xb7) { // MOVZX r32, r/m16
          const m = this._decodeModRM();
          this.regs[m.reg] = m.isReg ? (this.regs[m.rm] & 0xffff) : this.mem.readU16(m.addr);
        } else if (op2 === 0xa2) { // CPUID (Anti-VM Countermeasure!)
          if (this.regs[0] === 0x40000000) this.antiAnalysisHits.push('CPUID(0x40000000)');
          this.regs[0] = 0;
          this.regs[3] = 0x756e6547; // 'Genu'
          this.regs[2] = 0x49656e69; // 'ineI'
          this.regs[1] = 0x6c65746e; // 'ntel' (hypervisor bit 31 = 0!)
        } else if (op2 === 0x31) { // RDTSC (Anti-Timing Countermeasure!)
          this.antiAnalysisHits.push('RDTSC');
          this.rdtscCounter = (this.rdtscCounter + 64) >>> 0;
          this.regs[0] = this.rdtscCounter;
          this.regs[2] = 0;
        } else {
          this.haltReason = `unhandled_0f_${op2.toString(16)}`;
          break;
        }
      } else if (op === 0x00 || op === 0xf4 || op === 0xcc) {
        this.haltReason = 'hlt_or_int3';
        break;
      } else {
        this.haltReason = `unhandled_${op.toString(16)}`;
        break;
      }
    }

    return {
      instructionsExecuted: this.instructionsExecuted,
      haltReason: this.haltReason || 'max_instructions',
      oepReached: this.oepReached,
      oepAddress: this.oepAddress,
      popadSeen: this.popadSeen,
      writeCount: this.mem.writeCount,
      dirtyPageCount: this.mem.dirtyPages.size,
      apiTrace: this.apiTrace,
      antiAnalysisHits: Array.from(new Set(this.antiAnalysisHits)),
      unpackedRegions: this.mem.writeCount >= 32 ? this.mem.dumpDirtyRegions() : [],
    };
  }
}

/**
 * Emulate a PE32 or raw shellcode buffer safely with hard 450ms / 200k-instr / 64MB limits.
 * Returns unpacked memory dumps, OEP telemetry, and intercepted API trace.
 */
function emulateBuffer(buf, options = {}) {
  const emu = new X86Emulator({
    maxInstructions: options.maxInstructions || 200000,
    timeoutMs: options.timeoutMs || 450,
  });

  const baseVa = options.baseVa || 0x00400000;
  const entryVa = options.entryVa || baseVa;

  if (Array.isArray(options.sections) && options.sections.length > 0) {
    // Map PE headers + each section at its exact virtual address
    emu.mem.loadBuffer(baseVa, buf.subarray(0, Math.min(buf.length, 4096)), false);
    for (const sec of options.sections) {
      if (sec.rawSize > 0 && sec.rawPointer < buf.length) {
        const slice = buf.subarray(sec.rawPointer, Math.min(buf.length, sec.rawPointer + sec.rawSize));
        emu.mem.loadBuffer((baseVa + sec.virtualAddress) >>> 0, slice, false);
      }
    }
    // Patch IAT thunks with synthetic API stub addresses if provided
    if (Array.isArray(options.iatBindings)) {
      for (const b of options.iatBindings) {
        const stubAddr = emu.registerApiStub(b.name);
        emu.mem.writeU32((baseVa + b.thunkRva) >>> 0, stubAddr);
      }
      // Clear dirty pages created solely by IAT setup
      emu.mem.dirtyPages.clear();
      emu.mem.writeCount = 0;
    }
  } else {
    // Raw shellcode buffer
    emu.mem.loadBuffer(baseVa, buf, false);
  }

  const result = emu.run(entryVa);

  // When an unpacker reaches OEP, rebuild a flat on-disk PE image from emulated
  // memory (headers + raw-sized sections) so the static pipeline can re-analyze it.
  if (
    result.oepReached &&
    result.writeCount >= 32 &&
    Array.isArray(options.sections) &&
    options.sections.length > 0 &&
    buf.length >= 64
  ) {
    const image = dumpMappedImage(emu, baseVa, buf, options.sections);
    if (image) {
      result.unpackedImage = image;
      result.unpackedImageSize = image.length;
    }
  }
  return result;
}

function dumpMappedImage(emu, baseVa, originalBuf, sections) {
  try {
    const rawPointers = sections.map((s) => s.rawPointer).filter((n) => n > 0);
    let headerLen = rawPointers.length > 0 ? Math.min(...rawPointers) : 0x400;
    headerLen = Math.min(Math.max(headerLen, 0x40), 0x1000, originalBuf.length);
    let totalLen = headerLen;
    for (const s of sections) {
      if (s.rawSize > 0) totalLen = Math.max(totalLen, s.rawPointer + s.rawSize);
    }
    if (totalLen <= headerLen || totalLen > 8 * 1024 * 1024) return null;
    const out = Buffer.alloc(totalLen);
    originalBuf.copy(out, 0, 0, headerLen);
    for (const s of sections) {
      if (s.rawSize <= 0) continue;
      const mapped = emu.mem.dumpRange((baseVa + s.virtualAddress) >>> 0, s.rawSize);
      mapped.copy(out, s.rawPointer);
    }
    if (out[0] !== 0x4d || out[1] !== 0x5a) return null;
    const peOff = out.readUInt32LE(0x3c);
    if (peOff + 4 > out.length || out.readUInt32LE(peOff) !== 0x00004550) return null;
    return out;
  } catch {
    return null;
  }
}

module.exports = {
  X86Emulator,
  emulateBuffer,
};
