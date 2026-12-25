'use strict';

/**
 * Bounded x86-64 user-mode emulator for PE32+ unpackers (UPX-style stubs).
 *
 * Scope: integer x64/32/16/8 instruction subset with REX prefixes, RIP-relative
 * addressing, SIB, REP string ops, common ALU/shift/LEA/MOV, Jcc/CALL/JMP/RET,
 * and synthetic API stubs for the Windows x64 ABI (args in RCX/RDX/R8/R9).
 * Registers are JS Numbers (exact for values/addresses below 2^53); bitwise 64-bit
 * ops use BigInt where needed. Hard caps: 300k instructions / 650 ms / 64 MB memory.
 *
 * Detects unpack completion when execution jumps into a page written during
 * emulation and rebuilds a flat PE image for static re-analysis (same contract as
 * the x86-32 emulator).
 */

const PAGE_SIZE = 4096;
const MAX_PAGES = 16384;
const API_STUB_BASE = 0x7f000000;
const HEAP_BASE = 0x20000000;
const STACK_INIT_RSP = 0x0019f000;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;

class SparseMemory64 {
  constructor() {
    this.pages = new Map();
    this.dirtyPages = new Set();
    this.writeCount = 0;
  }

  _pageNum(addr) {
    return Math.floor(Number(addr) / PAGE_SIZE);
  }

  _getPage(addr, create = false) {
    const pNum = this._pageNum(addr);
    let page = this.pages.get(pNum);
    if (!page && create) {
      if (this.pages.size >= MAX_PAGES) return null;
      page = new Uint8Array(PAGE_SIZE);
      this.pages.set(pNum, page);
    }
    return page;
  }

  loadBuffer(va, buf, markDirty = false) {
    let cur = Number(va);
    let off = 0;
    while (off < buf.length) {
      const page = this._getPage(cur, true);
      if (!page) break;
      const pOff = ((cur % PAGE_SIZE) + PAGE_SIZE) % PAGE_SIZE;
      const take = Math.min(PAGE_SIZE - pOff, buf.length - off);
      page.set(buf.subarray(off, off + take), pOff);
      if (markDirty) this.dirtyPages.add(this._pageNum(cur));
      cur += take;
      off += take;
    }
  }

  readU8(addr) {
    const page = this._getPage(addr, false);
    if (!page) return 0;
    const pOff = ((addr % PAGE_SIZE) + PAGE_SIZE) % PAGE_SIZE;
    return page[pOff];
  }

  writeU8(addr, val) {
    const page = this._getPage(addr, true);
    if (!page) return;
    const pOff = ((addr % PAGE_SIZE) + PAGE_SIZE) % PAGE_SIZE;
    page[pOff] = val & 0xff;
    this.dirtyPages.add(this._pageNum(addr));
    this.writeCount++;
  }

  readU16(addr) {
    return this.readU8(addr) | (this.readU8(addr + 1) << 8);
  }

  readU32(addr) {
    return (
      this.readU8(addr) |
      (this.readU8(addr + 1) << 8) |
      (this.readU8(addr + 2) << 16) |
      (this.readU8(addr + 3) << 24)
    ) >>> 0;
  }

  writeU32(addr, val) {
    this.writeU8(addr, val & 0xff);
    this.writeU8(addr + 1, (val >>> 8) & 0xff);
    this.writeU8(addr + 2, (val >>> 16) & 0xff);
    this.writeU8(addr + 3, (val >>> 24) & 0xff);
  }

  readU64(addr) {
    const lo = this.readU32(addr);
    const hi = this.readU32(addr + 4);
    return lo + hi * 4294967296;
  }

  read128(addr) {
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) out[i] = this.readU8(addr + i);
    return out;
  }

  write128(addr, bytes) {
    for (let i = 0; i < 16; i++) this.writeU8(addr + i, bytes[i] || 0);
  }

  writeU64(addr, val) {
    const v = Math.max(0, Math.floor(Number(val)));
    const lo = v % 4294967296;
    const hi = Math.floor(v / 4294967296);
    this.writeU32(addr, lo);
    this.writeU32(addr + 4, hi);
  }

  readCString(addr, maxLen = 128) {
    let out = '';
    for (let i = 0; i < maxLen; i++) {
      const b = this.readU8(addr + i);
      if (b === 0) break;
      if (b >= 0x20 && b <= 0x7e) out += String.fromCharCode(b);
      else break;
    }
    return out;
  }

  dumpRange(va, len) {
    const out = Buffer.alloc(len);
    let cur = Number(va);
    let off = 0;
    while (off < len) {
      const pOff = ((cur % PAGE_SIZE) + PAGE_SIZE) % PAGE_SIZE;
      const take = Math.min(PAGE_SIZE - pOff, len - off);
      const page = this._getPage(cur, false);
      if (page) out.set(page.subarray(pOff, pOff + take), off);
      cur += take;
      off += take;
    }
    return out;
  }

  dumpDirtyRegions(maxTotalBytes = 2 * 1024 * 1024) {
    const stackLo = Math.floor((STACK_INIT_RSP - 0x20000) / PAGE_SIZE);
    const stackHi = Math.floor((STACK_INIT_RSP + 0x20000) / PAGE_SIZE);
    const sorted = Array.from(this.dirtyPages)
      .filter((p) => p < stackLo || p > stackHi)
      .sort((a, b) => a - b);
    const regions = [];
    let total = 0;
    let i = 0;
    while (i < sorted.length && total < maxTotalBytes) {
      const startPage = sorted[i];
      let endPage = startPage;
      while (i + 1 < sorted.length && sorted[i + 1] === endPage + 1) endPage = sorted[++i];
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
      regions.push({ va: startPage * PAGE_SIZE, buffer: out });
      total += written;
      i++;
    }
    return regions;
  }
}

class X64Emulator {
  constructor(options = {}) {
    this.maxInstructions = options.maxInstructions || 300000;
    this.timeoutMs = options.timeoutMs || 650;
    this.mem = new SparseMemory64();
    // 0 RAX, 1 RCX, 2 RDX, 3 RBX, 4 RSP, 5 RBP, 6 RSI, 7 RDI, 8-15 R8-R15
    this.regs = new Array(16).fill(0);
    this.xmm = Array.from({ length: 16 }, () => new Uint8Array(16));
    this.regs[4] = STACK_INIT_RSP;
    this.mem._getPage(STACK_INIT_RSP, true);
    this.mem._getPage(STACK_INIT_RSP - PAGE_SIZE, true);
    this.eip = 0;
    this.rex = 0;
    this.rexPresent = false;
    this.zf = 0;
    this.cf = 0;
    this.sf = 0;
    this.df = 0;
    this.rdtscCounter = 0x100000;
    this.nextHeapVa = HEAP_BASE;
    this.apiByStubAddr = new Map();
    this.apiTrace = [];
    this.antiAnalysisHits = [];
    this.oepReached = false;
    this.oepAddress = 0;
    this.halted = false;
    this.haltReason = '';
    this.instructionsExecuted = 0;
    this._lastApi = null;
  }

  registerApiStub(apiName) {
    const idx = this.apiByStubAddr.size;
    const stubAddr = API_STUB_BASE + idx * 16;
    this.apiByStubAddr.set(stubAddr, apiName);
    return stubAddr;
  }

  _handleApi(apiName) {
    const rcx = this.regs[1];
    const rdx = this.regs[2];
    const r8 = this.regs[8];
    const r9 = this.regs[9];
    const lower = apiName.toLowerCase();
    const record = { api: apiName, args: [rcx, rdx, r8, r9], step: this.instructionsExecuted };
    let retVal = 1;

    if (lower === 'virtualalloc') {
      const size = Math.min(Math.max(Number(rdx) || 4096, 4096), 4 * 1024 * 1024);
      retVal = this.nextHeapVa;
      this.nextHeapVa += (size + 0xfff) & ~0xfff;
    } else if (lower === 'virtualallocex') {
      const size = Math.min(Math.max(Number(r8) || 4096, 4096), 4 * 1024 * 1024);
      retVal = this.nextHeapVa;
      this.nextHeapVa += (size + 0xfff) & ~0xfff;
    } else if (lower === 'virtualprotect' || lower === 'virtualprotectex') {
      if (rdx && lower === 'virtualprotect') this.mem.writeU32(rdx, 0x40);
      retVal = 1;
    } else if (lower === 'writeprocessmemory' || lower === 'createremotethread' || lower === 'createremotethreadex') {
      retVal = 1;
    } else if (lower === 'loadlibrarya' || lower === 'loadlibraryw' || lower === 'loadlibraryexa' || lower === 'loadlibraryexw' || lower === 'getmodulehandlea' || lower === 'getmodulehandlew') {
      record.strArg = this.mem.readCString(rcx, 80);
      retVal = 0x76000000;
    } else if (lower === 'getprocaddress') {
      const fnName = this.mem.readCString(rdx, 80);
      record.strArg = fnName;
      retVal = fnName ? this.registerApiStub(fnName) : 0;
    } else if (lower === 'isdebuggerpresent') {
      this.antiAnalysisHits.push('IsDebuggerPresent');
      retVal = 0;
    } else if (lower === 'checkremotedebuggerpresent') {
      this.antiAnalysisHits.push('CheckRemoteDebuggerPresent');
      if (rdx) this.mem.writeU32(rdx, 0);
      retVal = 1;
    } else if (lower === 'exitprocess' || lower === 'terminateprocess' || lower === 'rtlexituserthread') {
      if (this.apiTrace.length < 256) this.apiTrace.push(record);
      this.halted = true;
      this.haltReason = 'ExitProcess';
      return;
    } else if (lower === 'getcommandlinea' || lower === 'getcommandlinew') {
      retVal = 0x76001000;
    } else if (lower === 'getstdhandle' || lower === 'getcurrentprocessid' || lower === 'getcurrentthreadid') {
      retVal = 0x100;
    } else if (lower === 'rtladdfunctiontable' || lower === 'rtllookupfunctionentry') {
      retVal = 1;
    } else if (lower === 'virtualquery') {
      if (rdx) this.mem.writeU32(rdx, 0x1000);
      retVal = 1;
    }

    if (this.apiTrace.length < 256) this.apiTrace.push(record);
    const retAddr = this.mem.readU64(this.regs[4]);
    this.regs[4] += 8;
    this.regs[0] = retVal;
    this.eip = retAddr;
  }

  _fetch8() {
    const v = this.mem.readU8(this.eip);
    this.eip += 1;
    return v;
  }

  _fetchI8() {
    const v = this._fetch8();
    return v >= 128 ? v - 256 : v;
  }

  _fetch16() {
    const v = this.mem.readU16(this.eip);
    this.eip += 2;
    return v;
  }

  _fetch32() {
    const v = this.mem.readU32(this.eip);
    this.eip += 4;
    return v;
  }

  _fetchI32() {
    const v = this._fetch32();
    return v >= 0x80000000 ? v - 4294967296 : v;
  }

  _fetch64() {
    const v = this.mem.readU64(this.eip);
    this.eip += 8;
    return v;
  }

  _push64(val) {
    this.regs[4] -= 8;
    this.mem.writeU64(this.regs[4], val);
  }

  _pop64() {
    const v = this.mem.readU64(this.regs[4]);
    this.regs[4] += 8;
    return v;
  }

  _getReg8(idx) {
    if (!this.rexPresent) {
      if (idx < 4) return this.regs[idx] & 0xff;
      return (this.regs[idx - 4] >>> 8) & 0xff;
    }
    return this.regs[idx & 15] & 0xff;
  }

  _setReg8(idx, val) {
    const b = val & 0xff;
    if (!this.rexPresent) {
      if (idx < 4) {
        this.regs[idx] = (this.regs[idx] - (this.regs[idx] & 0xff)) + b;
      } else {
        const r = idx - 4;
        const low = this.regs[r] & 0xff;
        this.regs[r] = this.regs[r] - (this.regs[r] & 0xffff) + low + b * 256;
      }
    } else {
      const r = idx & 15;
      this.regs[r] = (this.regs[r] - (this.regs[r] & 0xff)) + b;
    }
  }

  _readReg(idx, size) {
    const v = this.regs[idx & 15];
    if (size === 8) return this._getReg8(idx);
    if (size === 16) return v & 0xffff;
    if (size === 32) return v >>> 0;
    return v;
  }

  _writeReg(idx, val, size) {
    const r = idx & 15;
    if (size === 8) {
      this._setReg8(idx, val);
    } else if (size === 16) {
      this.regs[r] = (this.regs[r] - (this.regs[r] & 0xffff)) + (val & 0xffff);
    } else if (size === 32) {
      this.regs[r] = val >>> 0;
    } else {
      this.regs[r] = Math.max(0, Math.min(MAX_SAFE, Math.floor(Number(val))));
    }
  }

  _readMem(addr, size) {
    const a = Math.floor(Number(addr));
    if (size === 8) return this.mem.readU8(a);
    if (size === 16) return this.mem.readU16(a);
    if (size === 32) return this.mem.readU32(a);
    return this.mem.readU64(a);
  }

  _writeMem(addr, val, size) {
    const a = Math.floor(Number(addr));
    if (size === 8) this.mem.writeU8(a, val);
    else if (size === 16) {
      this.mem.writeU8(a, val & 0xff);
      this.mem.writeU8(a + 1, (val >>> 8) & 0xff);
    } else if (size === 32) this.mem.writeU32(a, val);
    else this.mem.writeU64(a, val);
  }

  _decodeModRM() {
    const modrm = this._fetch8();
    const mod = (modrm >>> 6) & 3;
    const regField = ((modrm >>> 3) & 7) + (this.rex & 4 ? 8 : 0);
    const opExt = (modrm >>> 3) & 7;
    const rmLow = modrm & 7;

    if (mod === 3) {
      const rmReg = rmLow + (this.rex & 1 ? 8 : 0);
      return { isReg: true, reg: regField, opExt, rm: rmReg, addr: 0 };
    }

    let addr = 0;
    if (rmLow === 4) {
      // SIB
      const sib = this._fetch8();
      const scale = 1 << ((sib >>> 6) & 3);
      const indexLow = (sib >>> 3) & 7;
      const index = indexLow + (this.rex & 2 ? 8 : 0);
      const baseLow = sib & 7;
      const base = baseLow + (this.rex & 1 ? 8 : 0);
      if (baseLow === 5 && mod === 0) {
        addr = this._fetchI32();
      } else {
        addr = this.regs[base];
      }
      if (indexLow !== 4) addr += this.regs[index] * scale;
    } else if (mod === 0 && rmLow === 5) {
      // RIP-relative
      const disp = this._fetchI32();
      addr = this.eip + disp;
    } else {
      addr = this.regs[rmLow + (this.rex & 1 ? 8 : 0)];
    }

    if (mod === 1) addr += this._fetchI8();
    else if (mod === 2) addr += this._fetchI32();

    return { isReg: false, reg: regField, opExt, rm: rmLow, addr: Math.floor(addr) };
  }

  _readRM(m, size) {
    return m.isReg ? this._readReg(m.rm, size) : this._readMem(m.addr, size);
  }

  _writeRM(m, val, size) {
    if (m.isReg) this._writeReg(m.rm, val, size);
    else this._writeMem(m.addr, val, size);
  }

  _readRM8(m) {
    return m.isReg ? this._getReg8(m.rm) : this.mem.readU8(m.addr);
  }

  _writeRM8(m, val) {
    if (m.isReg) this._setReg8(m.rm, val);
    else this.mem.writeU8(m.addr, val);
  }

  _setFlags(res, size, cf) {
    if (size === 64) {
      this.zf = res === 0 ? 1 : 0;
      this.sf = res < 0 ? 1 : 0;
    } else {
      const u = size === 8 ? res & 0xff : size === 16 ? res & 0xffff : res >>> 0;
      this.zf = u === 0 ? 1 : 0;
      const signBit = size === 8 ? 0x80 : size === 16 ? 0x8000 : 0x80000000;
      this.sf = (u & signBit) !== 0 ? 1 : 0;
    }
    if (cf !== undefined) this.cf = cf ? 1 : 0;
  }

  _alu(op, a, b, size) {
    a = Number(a);
    b = Number(b);
    let res = 0;
    let cf = 0;
    if (size === 64) {
      switch (op) {
        case 0: res = a + b; cf = res > 0xffffffffffffffff ? 1 : 0; break; // ADD
        case 1: res = Number(BigInt(Math.trunc(a)) | BigInt(Math.trunc(b))); break; // OR
        case 2: res = a + b + this.cf; break; // ADC
        case 3: res = a - b - this.cf; cf = res < 0 ? 1 : 0; break; // SBB
        case 4: res = Number(BigInt(Math.trunc(a)) & BigInt(Math.trunc(b))); break; // AND
        case 5: res = a - b; cf = a < b ? 1 : 0; break; // SUB
        case 6: res = Number(BigInt(Math.trunc(a)) ^ BigInt(Math.trunc(b))); break; // XOR
        case 7: res = a - b; cf = a < b ? 1 : 0; break; // CMP
        default: res = a;
      }
      this._setFlags(res, 64, cf);
      return res;
    }
    const bits = size === 8 ? 8 : size === 16 ? 16 : 32;
    const mask = bits === 8 ? 0xff : bits === 16 ? 0xffff : 0xffffffff;
    const ua = a & mask;
    const ub = b & mask;
    switch (op) {
      case 0: res = ua + ub; cf = res > mask ? 1 : 0; break;
      case 1: res = ua | ub; break;
      case 2: res = ua + ub + this.cf; cf = res > mask ? 1 : 0; break;
      case 3: res = ua - ub - this.cf; cf = res < 0 ? 1 : 0; break;
      case 4: res = ua & ub; break;
      case 5: res = ua - ub; cf = ua < ub ? 1 : 0; break;
      case 6: res = ua ^ ub; break;
      case 7: res = ua - ub; cf = ua < ub ? 1 : 0; break;
      default: res = ua;
    }
    res = res & mask;
    this._setFlags(res, size, cf);
    return res >>> 0;
  }

  _cond(cc) {
    switch (cc & 0xf) {
      case 0x2: return this.cf === 1;
      case 0x3: return this.cf === 0;
      case 0x4: return this.zf === 1;
      case 0x5: return this.zf === 0;
      case 0x6: return this.cf === 1 || this.zf === 1;
      case 0x7: return this.cf === 0 && this.zf === 0;
      case 0x8: return this.sf === 1;
      case 0x9: return this.sf === 0;
      case 0xc: return this.sf === 1;
      case 0xd: return this.sf === 0;
      case 0xe: return this.zf === 1 || this.sf === 1;
      case 0xf: return this.zf === 0 && this.sf === 0;
      default: return false;
    }
  }

  _handleSyscall() {
    const num = Math.floor(this.regs[0]) & 0xffff;
    const a1 = this.regs[10]; // r10 = first arg for direct syscalls
    const a2 = this.regs[2];
    const a3 = this.regs[8];
    const a4 = this.regs[9];
    const stackArg = (off) => this.mem.readU64(this.regs[4] + off);
    let name = `Syscall_0x${num.toString(16)}`;
    let ret = 0;
    const record = { api: name, args: [a1, a2, a3, a4], step: this.instructionsExecuted };

    if (num === 0x18) { // NtAllocateVirtualMemory(Process, *Base, ZeroBits, *Size, AllocType, Protect)
      name = 'NtAllocateVirtualMemory';
      const basePtr = a2;
      const sizePtr = a4;
      const requestedBase = basePtr ? Number(this.mem.readU64(basePtr)) : 0;
      let base = requestedBase >= 0x10000 ? requestedBase : this.nextHeapVa;
      let size = sizePtr ? Number(this.mem.readU64(sizePtr)) : 0;
      if (!size || !Number.isFinite(size)) size = 0x1000;
      size = Math.min(Math.max(size, 4096), 4 * 1024 * 1024);
      const aligned = (size + 0xfff) & ~0xfff;
      if (requestedBase < 0x10000) this.nextHeapVa += aligned;
      if (basePtr) this.mem.writeU64(basePtr, base);
      if (sizePtr) this.mem.writeU64(sizePtr, size);
      ret = 0;
    } else if (num === 0x50) { // NtProtectVirtualMemory(Process, *Base, *Size, NewProtect, *OldProtect)
      name = 'NtProtectVirtualMemory';
      const oldPtr = stackArg(0x28);
      if (oldPtr) this.mem.writeU32(oldPtr, 0x40);
      ret = 0;
    } else if (num === 0x3a) { // NtWriteVirtualMemory(Process, Base, Buffer, Size, *Written)
      name = 'NtWriteVirtualMemory';
      const dst = a2;
      const src = a3;
      const len = Math.min(Number(a4) || 0, 1024 * 1024);
      for (let i = 0; i < len; i++) this.mem.writeU8(dst + i, this.mem.readU8(src + i));
      const outPtr = stackArg(0x28);
      if (outPtr) this.mem.writeU64(outPtr, len);
      ret = 0;
    } else if (num === 0x3f) { // NtReadVirtualMemory(Process, Base, Buffer, Size, *Read)
      name = 'NtReadVirtualMemory';
      const src = a2;
      const dst = a3;
      const len = Math.min(Number(a4) || 0, 1024 * 1024);
      for (let i = 0; i < len; i++) this.mem.writeU8(dst + i, this.mem.readU8(src + i));
      const outPtr = stackArg(0x28);
      if (outPtr) this.mem.writeU64(outPtr, len);
      ret = 0;
    } else if (num === 0xc1 || num === 0xc2) { // NtCreateThreadEx(PHANDLE*, ...)
      name = 'NtCreateThreadEx';
      if (a1) this.mem.writeU64(a1, 0x1008);
      ret = 0;
    } else if (num === 0x26) { // NtOpenProcess(PHANDLE*, Access, ObjAttr, ClientId)
      name = 'NtOpenProcess';
      if (a1) this.mem.writeU64(a1, 0x100c);
      ret = 0;
    } else if (num === 0x19) { // NtQueryInformationProcess(Handle, Class, Buffer, Len, RetLen)
      name = 'NtQueryInformationProcess';
      this.antiAnalysisHits.push('NtQueryInformationProcess');
      const infoClass = Number(a2) & 0xff;
      const buf = a3;
      const len = Math.min(Number(a4) || 0, 4096);
      if (buf && len > 0) {
        for (let i = 0; i < len; i++) this.mem.writeU8(buf + i, 0);
        if (infoClass === 0x1f && len >= 4) this.mem.writeU32(buf, 1); // ProcessDebugFlags = no debug
      }
      const retLenPtr = stackArg(0x28);
      if (retLenPtr) this.mem.writeU32(retLenPtr, len);
      ret = 0;
    } else if (num === 0x0f) {
      name = 'NtClose';
      ret = 0;
    } else if (num === 0x1e) {
      name = 'NtFreeVirtualMemory';
      ret = 0;
    }

    record.api = name;
    if (this.apiTrace.length < 256) this.apiTrace.push(record);
    this.regs[0] = ret;
    this.regs[1] = this.eip; // syscall clobbers RCX with return RIP
  }

  _xmmFromRM(m) {
    if (m.isReg) return this.xmm[m.rm & 15];
    return this.mem.read128(m.addr);
  }

  _writeXmmRM(m, bytes) {
    if (m.isReg) {
      this.xmm[m.rm & 15].set(bytes);
      return;
    }
    this.mem.write128(m.addr, bytes);
  }

  _xmmBinary(m, fn) {
    const a = this.xmm[m.reg & 15];
    const b = this._xmmFromRM(m);
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) out[i] = fn(a[i], b[i], i) & 0xff;
    this.xmm[m.reg & 15].set(out);
  }

  _shift(mat, ext, count, size) {
    const v = this._readRM(mat, size);
    const bits = size === 8 ? 8 : size === 16 ? 16 : size === 32 ? 32 : 64;
    const cnt = count & (bits === 64 ? 63 : 31);
    if (cnt === 0) return v;
    if (bits <= 32) {
      const mask = bits === 8 ? 0xff : bits === 16 ? 0xffff : 0xffffffff;
      const u = v & mask;
      let res;
      if (ext === 0) res = ((u << cnt) | (u >>> (bits - cnt))) & mask; // ROL
      else if (ext === 1) res = ((u >>> cnt) | (u << (bits - cnt))) & mask; // ROR
      else if (ext === 4) res = (u << cnt) & mask; // SHL
      else if (ext === 5) res = (u >>> cnt) & mask; // SHR
      else if (ext === 7) res = (u >> cnt) & mask; // SAR
      else res = u;
      this._setFlags(res, size, this.cf);
      this._writeRM(mat, res >>> 0, size);
      return res;
    }
    const bi = BigInt(Math.trunc(v));
    const mask64 = (1n << 64n) - 1n;
    const b = bi & mask64;
    const c = BigInt(cnt);
    let res;
    if (ext === 0) res = ((b << c) | (b >> (64n - c))) & mask64;
    else if (ext === 1) res = ((b >> c) | (b << (64n - c))) & mask64;
    else if (ext === 4) res = (b << c) & mask64;
    else if (ext === 5) res = b >> c;
    else if (ext === 7) res = bi >> c;
    else res = b;
    const num = Number(res & mask64);
    this._setFlags(num, 64, this.cf);
    this._writeRM(mat, num, 64);
    return num;
  }

  _stringOp(op, rep, size) {
    const unit = size / 8;
    const step = this.df ? -unit : unit;
    const total = rep ? Math.min(Math.max(Number(this.regs[1]) || 0, 0), 65536) : 1;
    let done = 0;
    for (let k = 0; k < total; k++) {
      if (op === 'movs') {
        const val = this._readMem(this.regs[6], size);
        this._writeMem(this.regs[7], val, size);
        this.regs[6] += step;
        this.regs[7] += step;
      } else if (op === 'stos') {
        this._writeMem(this.regs[7], this.regs[0], size);
        this.regs[7] += step;
      } else if (op === 'lods') {
        const val = this._readMem(this.regs[6], size);
        if (size === 8) this._setReg8(0, val);
        else this._writeReg(0, val, size);
        this.regs[6] += step;
      }
      done++;
    }
    if (rep) this.regs[1] = Math.max(0, this.regs[1] - done);
  }

  run(startEip) {
    this.eip = Number(startEip);
    const deadline = Date.now() + this.timeoutMs;
    let consecutiveNops = 0;

    while (!this.halted && this.instructionsExecuted < this.maxInstructions) {
      if ((this.instructionsExecuted & 4095) === 0 && Date.now() >= deadline) {
        this.haltReason = 'timeout';
        break;
      }
      if (this.apiByStubAddr.has(this.eip)) {
        this._handleApi(this.apiByStubAddr.get(this.eip));
        this.instructionsExecuted++;
        continue;
      }
      // OEP transition: jumped into a page that was written during unpacking.
      if (
        this.instructionsExecuted > 16 &&
        this.mem.writeCount >= 32 &&
        this.mem.dirtyPages.has(Math.floor(this.eip / PAGE_SIZE))
      ) {
        this.oepReached = true;
        this.oepAddress = this.eip;
        this.haltReason = 'oep_reached';
        break;
      }

      let rex = 0;
      let rexPresent = false;
      let rep = false;
      let repne = false;
      let op66 = false;
      let op = this._fetch8();
      while (true) {
        if (op === 0xf3 || op === 0xf2) {
          if (op === 0xf3) rep = true;
          else repne = true;
          op = this._fetch8();
          continue;
        }
        if (op === 0x66) {
          op66 = true;
          op = this._fetch8();
          continue;
        }
        if (op === 0x64 || op === 0x65 || op === 0x67 || op === 0x2e || op === 0x36 || op === 0x3e || op === 0x26) {
          op = this._fetch8();
          continue;
        }
        if (op >= 0x40 && op <= 0x4f) {
          rex = op & 0x0f;
          rexPresent = true;
          op = this._fetch8();
          continue;
        }
        break;
      }
      this.rex = rex;
      this.rexPresent = rexPresent;
      const rexW = (rex & 8) !== 0;
      const rexB = (rex & 1) !== 0;
      const opSize = rexW ? 64 : op66 ? 16 : 32;

      this.instructionsExecuted++;

      if (op === 0x90) {
        consecutiveNops++;
        if (consecutiveNops > 2048) { this.haltReason = 'nop_run'; break; }
        continue;
      }
      consecutiveNops = 0;

      if (op >= 0x50 && op <= 0x57) { // PUSH r64
        this._push64(this.regs[(op - 0x50) + (rexB ? 8 : 0)]);
      } else if (op >= 0x58 && op <= 0x5f) { // POP r64
        this._writeReg((op - 0x58) + (rexB ? 8 : 0), this._pop64(), 64);
      } else if (op === 0x68) { // PUSH imm32 (sign-extended)
        this._push64(this._fetchI32());
      } else if (op === 0x6a) { // PUSH imm8 (sign-extended)
        this._push64(this._fetchI8());
      } else if (op >= 0xb8 && op <= 0xbf) { // MOV r, imm
        const idx = (op - 0xb8) + (rexB ? 8 : 0);
        const imm = opSize === 64 ? this._fetch64() : opSize === 16 ? this._fetch16() : this._fetch32();
        this._writeReg(idx, imm, opSize);
      } else if (op >= 0xb0 && op <= 0xb7) { // MOV r8, imm8
        this._setReg8((op - 0xb0) + (rexB ? 8 : 0), this._fetch8());
      } else if (op === 0x88) { // MOV r/m8, r8
        const m = this._decodeModRM();
        this._writeRM8(m, this._getReg8(m.reg));
      } else if (op === 0x89) { // MOV r/m, r
        const m = this._decodeModRM();
        this._writeRM(m, this._readReg(m.reg, opSize), opSize);
      } else if (op === 0x8a) { // MOV r8, r/m8
        const m = this._decodeModRM();
        this._setReg8(m.reg, this._readRM8(m));
      } else if (op === 0x8b) { // MOV r, r/m
        const m = this._decodeModRM();
        this._writeReg(m.reg, this._readRM(m, opSize), opSize);
      } else if (op === 0x8d) { // LEA r, m
        const m = this._decodeModRM();
        this._writeReg(m.reg, m.addr, opSize);
      } else if (op === 0xc6) { // MOV r/m8, imm8
        const m = this._decodeModRM();
        this._writeRM8(m, this._fetch8());
      } else if (op === 0xc7) { // MOV r/m, imm32
        const m = this._decodeModRM();
        let imm = this._fetch32();
        if (opSize === 64 && imm >= 0x80000000) imm -= 4294967296;
        else if (opSize === 16) imm &= 0xffff;
        this._writeRM(m, imm, opSize);
      } else if (op === 0x8f) { // POP r/m64
        const m = this._decodeModRM();
        this._writeRM(m, this._pop64(), 64);
      } else if (op === 0x63) { // MOVSXD r64, r/m32
        const m = this._decodeModRM();
        let v = this._readRM(m, 32);
        if (v >= 0x80000000) v -= 4294967296;
        this._writeReg(m.reg, v, 64);
      } else if (op === 0x69 || op === 0x6b) { // IMUL r, r/m, imm
        const m = this._decodeModRM();
        let imm;
        if (op === 0x6b) imm = this._fetchI8();
        else if (opSize === 16) imm = this._fetch16();
        else imm = this._fetchI32();
        const res = this._readRM(m, opSize) * imm;
        this._writeReg(m.reg, res, opSize);
      } else if (op === 0x98) { // CBW / CWDE / CDQE
        if (opSize === 64) {
          let v = this.regs[0] & 0xffffffff;
          if (v >= 0x80000000) v -= 4294967296;
          this._writeReg(0, v, 64);
        } else if (opSize === 32) {
          let v = this.regs[0] & 0xffff;
          if (v >= 0x8000) v -= 0x10000;
          this._writeReg(0, v, 32);
        } else {
          let v = this.regs[0] & 0xff;
          if (v >= 0x80) v -= 0x100;
          this._writeReg(0, v, 16);
        }
      } else if (op === 0x99) { // CWD / CDQ / CQO
        if (opSize === 64) this.regs[2] = 0;
        else if (opSize === 32) this.regs[2] = (this.regs[0] & 0x80000000) ? 0xffffffff : 0;
        else this.regs[2] = (this.regs[0] & 0x8000) ? 0xffff : 0;
      } else if (op === 0x80) { // ALU r/m8, imm8
        const m = this._decodeModRM();
        const imm = this._fetch8();
        const res = this._alu(m.opExt, this._readRM8(m), imm, 8);
        if (m.opExt !== 7) this._writeRM8(m, res);
      } else if (op === 0x81 || op === 0x83) { // ALU r/m, imm32/imm8
        const m = this._decodeModRM();
        let imm;
        if (op === 0x83) {
          imm = this._fetchI8();
          if (opSize === 32) imm >>>= 0;
        } else if (opSize === 16) {
          imm = this._fetch16();
        } else {
          imm = this._fetchI32();
          if (opSize === 32) imm >>>= 0;
        }
        const res = this._alu(m.opExt, this._readRM(m, opSize), imm, opSize);
        if (m.opExt !== 7) this._writeRM(m, res, opSize);
      } else if (op === 0x84) { // TEST r/m8, r8
        const m = this._decodeModRM();
        this._setFlags(this._readRM8(m) & this._getReg8(m.reg), 8, 0);
      } else if (op === 0x85) { // TEST r/m, r
        const m = this._decodeModRM();
        const v = this._readRM(m, opSize) & this._readReg(m.reg, opSize);
        this._setFlags(v, opSize, 0);
      } else if (op <= 0x3d && (op & 7) <= 5 && ((op & 7) >= 0) && ![0x0f].includes(op)) {
        const aluOp = op >>> 3;
        const form = op & 7;
        if (form === 0) {
          const m = this._decodeModRM();
          const res = this._alu(aluOp, this._readRM8(m), this._getReg8(m.reg), 8);
          if (aluOp !== 7) this._writeRM8(m, res);
        } else if (form === 1) {
          const m = this._decodeModRM();
          const res = this._alu(aluOp, this._readRM(m, opSize), this._readReg(m.reg, opSize), opSize);
          if (aluOp !== 7) this._writeRM(m, res, opSize);
        } else if (form === 2) {
          const m = this._decodeModRM();
          const res = this._alu(aluOp, this._getReg8(m.reg), this._readRM8(m), 8);
          if (aluOp !== 7) this._setReg8(m.reg, res);
        } else if (form === 3) {
          const m = this._decodeModRM();
          const res = this._alu(aluOp, this._readReg(m.reg, opSize), this._readRM(m, opSize), opSize);
          if (aluOp !== 7) this._writeReg(m.reg, res, opSize);
        } else if (form === 4) {
          const imm = this._fetch8();
          const res = this._alu(aluOp, this._getReg8(0), imm, 8);
          if (aluOp !== 7) this._setReg8(0, res);
        } else if (form === 5) {
          let imm;
          if (opSize === 16) imm = this._fetch16();
          else {
            imm = this._fetchI32();
            if (opSize === 32) imm >>>= 0;
          }
          const res = this._alu(aluOp, this.regs[0], imm, opSize);
          if (aluOp !== 7) this._writeReg(0, res, opSize);
        }
      } else if (op === 0xc0 || op === 0xc1) { // shift r/m, imm8
        const m = this._decodeModRM();
        const cnt = this._fetch8();
        this._shift(m, m.opExt, cnt, op === 0xc0 ? 8 : opSize);
      } else if (op === 0xd0 || op === 0xd1) { // shift r/m, 1
        const m = this._decodeModRM();
        this._shift(m, m.opExt, 1, op === 0xd0 ? 8 : opSize);
      } else if (op === 0xd2 || op === 0xd3) { // shift r/m, CL
        const m = this._decodeModRM();
        this._shift(m, m.opExt, this.regs[1] & 0xff, op === 0xd2 ? 8 : opSize);
      } else if (op === 0xf6 || op === 0xf7) { // group 3: TEST/NOT/NEG
        const m = this._decodeModRM();
        const size = op === 0xf6 ? 8 : opSize;
        if (m.opExt === 0 || m.opExt === 1) {
          const imm = op === 0xf6 ? this._fetch8() : opSize === 16 ? this._fetch16() : this._fetch32();
          this._setFlags(this._readRM(m, size) & imm, size, 0);
        } else if (m.opExt === 2) {
          this._writeRM(m, ~this._readRM(m, size) & (size === 64 ? Number.MAX_SAFE_INTEGER : 0xffffffff), size);
        } else if (m.opExt === 3) {
          const v = this._readRM(m, size);
          this._writeRM(m, -v, size);
        } else {
          this.haltReason = `unhandled_f7_ext_${m.opExt}`;
          break;
        }
      } else if (op === 0xe8) { // CALL rel32
        const rel = this._fetchI32();
        this._push64(this.eip);
        this.eip = this.eip + rel;
      } else if (op === 0xe9) { // JMP rel32
        const rel = this._fetchI32();
        this.eip = this.eip + rel;
      } else if (op === 0xeb) { // JMP rel8
        const rel = this._fetchI8();
        this.eip = this.eip + rel;
      } else if (op >= 0x70 && op <= 0x7f) { // Jcc rel8
        const rel = this._fetchI8();
        if (this._cond(op)) this.eip = this.eip + rel;
      } else if (op === 0xe2) { // LOOP rel8
        const rel = this._fetchI8();
        this.regs[1] -= 1;
        if (this.regs[1] !== 0) this.eip = this.eip + rel;
      } else if (op === 0xe3) { // JRCXZ rel8
        const rel = this._fetchI8();
        if (this.regs[1] === 0) this.eip = this.eip + rel;
      } else if (op === 0xc3) { // RET
        const retAddr = this._pop64();
        if (!retAddr) { this.haltReason = 'ret_zero'; break; }
        this.eip = retAddr;
      } else if (op === 0xc2) { // RET imm16
        const imm = this._fetch16();
        const retAddr = this._pop64();
        this.regs[4] += imm;
        if (!retAddr) { this.haltReason = 'ret_zero'; break; }
        this.eip = retAddr;
      } else if (op === 0xc9) { // LEAVE
        this.regs[4] = this.regs[5];
        this._writeReg(5, this._pop64(), 64);
      } else if (op === 0xff) { // CALL/JMP/PUSH/INC/DEC r/m
        const m = this._decodeModRM();
        if (m.opExt === 2) {
          const target = this._readRM(m, 64);
          this._push64(this.eip);
          this.eip = target;
        } else if (m.opExt === 4) {
          this.eip = this._readRM(m, 64);
        } else if (m.opExt === 6) {
          this._push64(this._readRM(m, 64));
        } else if (m.opExt === 0) {
          this._writeRM(m, this._readRM(m, 64) + 1, 64);
        } else if (m.opExt === 1) {
          this._writeRM(m, this._readRM(m, 64) - 1, 64);
        } else {
          this.haltReason = `unhandled_ff_ext_${m.opExt}`;
          break;
        }
      } else if (op === 0xfe) { // INC/DEC r/m8
        const m = this._decodeModRM();
        const v = this._readRM8(m);
        this._writeRM8(m, m.opExt === 0 ? v + 1 : v - 1);
      } else if (op === 0xa4 || op === 0xa5) { // MOVS
        this._stringOp('movs', rep, op === 0xa4 ? 8 : opSize);
      } else if (op === 0xaa || op === 0xab) { // STOS
        this._stringOp('stos', rep, op === 0xaa ? 8 : opSize);
      } else if (op === 0xac || op === 0xad) { // LODS
        this._stringOp('lods', rep, op === 0xac ? 8 : opSize);
      } else if (op === 0xfc) {
        this.df = 0;
      } else if (op === 0xfd) {
        this.df = 1;
      } else if (op === 0x0f) {
        const op2 = this._fetch8();
        if (op2 >= 0x80 && op2 <= 0x8f) {
          const rel = this._fetchI32();
          if (this._cond(op2)) this.eip = this.eip + rel;
        } else if (op2 >= 0x40 && op2 <= 0x4f) { // CMOVcc r, r/m
          const m = this._decodeModRM();
          if (this._cond(op2)) this._writeReg(m.reg, this._readRM(m, opSize), opSize);
        } else if (op2 >= 0x90 && op2 <= 0x9f) { // SETcc r/m8
          const m = this._decodeModRM();
          this._writeRM8(m, this._cond(op2) ? 1 : 0);
        } else if (op2 >= 0xc8 && op2 <= 0xcf) { // BSWAP r32/r64
          const idx = (op2 - 0xc8) + (rexB ? 8 : 0);
          if (opSize === 64) {
            const v = BigInt(Math.trunc(this.regs[idx]));
            const swapped = ((v & 0xffn) << 56n) | ((v & 0xff00n) << 40n) | ((v & 0xff0000n) << 24n) |
              ((v & 0xff000000n) << 8n) | ((v >> 8n) & 0xff000000n) | ((v >> 24n) & 0xff0000n) |
              ((v >> 40n) & 0xff00n) | ((v >> 56n) & 0xffn);
            this._writeReg(idx, Number(swapped), 64);
          } else {
            const v = this.regs[idx] >>> 0;
            const swapped = ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >>> 8) & 0xff00) | ((v >>> 24) & 0xff);
            this._writeReg(idx, swapped >>> 0, 32);
          }
        } else if (op2 === 0x10 || op2 === 0x11) { // MOVUPS/MOVUPD/MOVSS/MOVSD
          const m = this._decodeModRM();
          const isStore = op2 === 0x11;
          if (rep) { // MOVSS (4 bytes)
            if (isStore) {
              const src = this.xmm[m.reg & 15];
              if (m.isReg) this.xmm[m.rm & 15].set(src.subarray(0, 4));
              else this.mem.writeU32(m.addr, src[0] | (src[1] << 8) | (src[2] << 16) | (src[3] << 24));
            } else {
              const dst = this.xmm[m.reg & 15];
              const src = m.isReg ? this.xmm[m.rm & 15] : (() => {
                const b = new Uint8Array(16);
                const v = this.mem.readU32(m.addr);
                b[0] = v & 0xff; b[1] = (v >>> 8) & 0xff; b[2] = (v >>> 16) & 0xff; b[3] = (v >>> 24) & 0xff;
                return b;
              })();
              dst.fill(0);
              dst.set(src.subarray(0, 4));
            }
          } else if (repne) { // MOVSD (8 bytes)
            if (isStore) {
              const src = this.xmm[m.reg & 15];
              if (m.isReg) this.xmm[m.rm & 15].set(src.subarray(0, 8));
              else for (let i = 0; i < 8; i++) this.mem.writeU8(m.addr + i, src[i]);
            } else {
              const dst = this.xmm[m.reg & 15];
              if (m.isReg) dst.set(this.xmm[m.rm & 15].subarray(0, 8));
              else {
                dst.fill(0);
                for (let i = 0; i < 8; i++) dst[i] = this.mem.readU8(m.addr + i);
              }
            }
          } else { // MOVUPS / MOVUPD (16 bytes)
            if (isStore) this._writeXmmRM(m, this.xmm[m.reg & 15]);
            else this.xmm[m.reg & 15].set(this._xmmFromRM(m));
          }
        } else if (op2 === 0x28 || op2 === 0x29) { // MOVAPS / MOVAPD
          const m = this._decodeModRM();
          if (op2 === 0x29) this._writeXmmRM(m, this.xmm[m.reg & 15]);
          else this.xmm[m.reg & 15].set(this._xmmFromRM(m));
        } else if (op2 === 0x6f || op2 === 0x7f) { // MOVDQA / MOVDQU
          const m = this._decodeModRM();
          if (op2 === 0x7f) this._writeXmmRM(m, this.xmm[m.reg & 15]);
          else this.xmm[m.reg & 15].set(this._xmmFromRM(m));
        } else if (op2 === 0x6e) { // MOVD xmm, r/m32
          const m = this._decodeModRM();
          const v = this._readRM(m, 32);
          const dst = this.xmm[m.reg & 15];
          dst.fill(0);
          dst[0] = v & 0xff; dst[1] = (v >>> 8) & 0xff; dst[2] = (v >>> 16) & 0xff; dst[3] = (v >>> 24) & 0xff;
        } else if (op2 === 0x7e) { // MOVQ xmm, xmm/m64 (F3) or MOVD r/m32, xmm (66)
          const m = this._decodeModRM();
          if (rep) {
            const dst = this.xmm[m.reg & 15];
            const src = this._xmmFromRM(m);
            dst.fill(0);
            dst.set(src.subarray(0, 8));
          } else {
            const src = this.xmm[m.reg & 15];
            const v = (src[0] | (src[1] << 8) | (src[2] << 16) | (src[3] << 24)) >>> 0;
            this._writeRM(m, v, 32);
          }
        } else if (op2 === 0xd6) { // MOVQ xmm/m64, xmm
          const m = this._decodeModRM();
          const src = this.xmm[m.reg & 15];
          if (m.isReg) {
            const dst = this.xmm[m.rm & 15];
            dst.fill(0);
            dst.set(src.subarray(0, 8));
          } else {
            for (let i = 0; i < 8; i++) this.mem.writeU8(m.addr + i, src[i]);
          }
        } else if (op2 === 0xef || op2 === 0x57) { // PXOR / XORPS
          const m = this._decodeModRM();
          this._xmmBinary(m, (a, b) => a ^ b);
        } else if (op2 === 0x54) { // ANDPS
          const m = this._decodeModRM();
          this._xmmBinary(m, (a, b) => a & b);
        } else if (op2 === 0x56) { // ORPS
          const m = this._decodeModRM();
          this._xmmBinary(m, (a, b) => a | b);
        } else if (op2 === 0x55) { // ANDNPS
          const m = this._decodeModRM();
          this._xmmBinary(m, (a, b) => (~a) & b);
        } else if (op2 === 0xdb) { // PAND
          const m = this._decodeModRM();
          this._xmmBinary(m, (a, b) => a & b);
        } else if (op2 === 0xeb) { // POR
          const m = this._decodeModRM();
          this._xmmBinary(m, (a, b) => a | b);
        } else if (op2 === 0xdf) { // PANDN
          const m = this._decodeModRM();
          this._xmmBinary(m, (a, b) => (~a) & b);
        } else if (op2 === 0x74 || op2 === 0x75 || op2 === 0x76) { // PCMPEQB/W/D
          const m = this._decodeModRM();
          const unit = op2 === 0x74 ? 1 : op2 === 0x75 ? 2 : 4;
          const a = this.xmm[m.reg & 15];
          const b = this._xmmFromRM(m);
          const out = new Uint8Array(16);
          for (let i = 0; i < 16; i += unit) {
            let eq = true;
            for (let k = 0; k < unit; k++) if (a[i + k] !== b[i + k]) { eq = false; break; }
            if (eq) for (let k = 0; k < unit; k++) out[i + k] = 0xff;
          }
          this.xmm[m.reg & 15].set(out);
        } else if (op2 === 0xd7) { // PMOVMSKB r32, xmm
          const m = this._decodeModRM();
          const src = this.xmm[m.rm & 15];
          let mask = 0;
          for (let i = 0; i < 16; i++) if (src[i] & 0x80) mask |= 1 << i;
          this._writeReg(m.reg, mask, 32);
        } else if (op2 === 0x70) { // PSHUFD xmm, xmm/m128, imm8
          const m = this._decodeModRM();
          const imm = this._fetch8();
          const src = this._xmmFromRM(m);
          const out = new Uint8Array(16);
          for (let i = 0; i < 4; i++) {
            const sel = (imm >>> (i * 2)) & 3;
            for (let k = 0; k < 4; k++) out[i * 4 + k] = src[sel * 4 + k];
          }
          this.xmm[m.reg & 15].set(out);
        } else if (op2 === 0x38) { // 3-byte opcodes: PSHUFB / PCMPEQQ / PTEST
          const op3 = this._fetch8();
          if (op3 === 0x00) { // PSHUFB
            const m = this._decodeModRM();
            const a = this.xmm[m.reg & 15];
            const ctrl = this._xmmFromRM(m);
            const out = new Uint8Array(16);
            for (let i = 0; i < 16; i++) {
              out[i] = (ctrl[i] & 0x80) ? 0 : a[ctrl[i] & 0x0f];
            }
            this.xmm[m.reg & 15].set(out);
          } else if (op3 === 0x29) { // PCMPEQQ
            const m = this._decodeModRM();
            const a = this.xmm[m.reg & 15];
            const b = this._xmmFromRM(m);
            const out = new Uint8Array(16);
            for (let i = 0; i < 16; i += 8) {
              let eq = true;
              for (let k = 0; k < 8; k++) if (a[i + k] !== b[i + k]) { eq = false; break; }
              if (eq) for (let k = 0; k < 8; k++) out[i + k] = 0xff;
            }
            this.xmm[m.reg & 15].set(out);
          } else if (op3 === 0x17) { // PTEST
            const m = this._decodeModRM();
            const a = this.xmm[m.reg & 15];
            const b = this._xmmFromRM(m);
            let zf = 1;
            let cf = 1;
            for (let i = 0; i < 16; i++) {
              if ((a[i] & b[i]) !== 0) zf = 0;
              if (((~a[i]) & b[i] & 0xff) !== 0) cf = 0;
            }
            this.zf = zf;
            this.cf = cf;
          } else {
            this.haltReason = `unhandled_0f38_${op3.toString(16)}`;
            break;
          }
        } else if (op2 === 0x3a) { // 3-byte opcodes: PALIGNR
          const op3 = this._fetch8();
          if (op3 === 0x0f) {
            const m = this._decodeModRM();
            const imm = this._fetch8();
            const a = this.xmm[m.reg & 15];
            const b = this._xmmFromRM(m);
            const combined = new Uint8Array(32);
            combined.set(b, 0);
            combined.set(a, 16);
            const out = new Uint8Array(16);
            for (let i = 0; i < 16; i++) {
              const srcIdx = i + imm;
              out[i] = srcIdx < 32 ? combined[srcIdx] : 0;
            }
            this.xmm[m.reg & 15].set(out);
          } else {
            this.haltReason = `unhandled_0f3a_${op3.toString(16)}`;
            break;
          }
        } else if (op2 === 0x2b) { // MOVNTPS
          const m = this._decodeModRM();
          this._writeXmmRM(m, this.xmm[m.reg & 15]);
        } else if (op2 === 0xe7) { // MOVNTDQ
          const m = this._decodeModRM();
          this._writeXmmRM(m, this.xmm[m.reg & 15]);
        } else if (op2 === 0xa2) {
          if (this.regs[0] === 0x40000000) this.antiAnalysisHits.push('CPUID(0x40000000)');
          this.regs[0] = 0;
          this.regs[3] = 0x756e6547;
          this.regs[2] = 0x49656e69;
          this.regs[1] = 0x6c65746e;
        } else if (op2 === 0x31) {
          this.antiAnalysisHits.push('RDTSC');
          this.rdtscCounter += 64;
          this.regs[0] = this.rdtscCounter;
          this.regs[2] = 0;
        } else if (op2 === 0xb6) { // MOVZX r, r/m8
          const m = this._decodeModRM();
          this._writeReg(m.reg, this._readRM8(m), opSize);
        } else if (op2 === 0xb7) { // MOVZX r, r/m16
          const m = this._decodeModRM();
          const v = m.isReg ? this.regs[m.rm] & 0xffff : this.mem.readU16(m.addr);
          this._writeReg(m.reg, v, opSize);
        } else if (op2 === 0xbe) { // MOVSX r, r/m8
          const m = this._decodeModRM();
          let v = this._readRM8(m);
          if (v >= 0x80) v -= 0x100;
          this._writeReg(m.reg, v, opSize);
        } else if (op2 === 0xbf) { // MOVSX r, r/m16
          const m = this._decodeModRM();
          let v = m.isReg ? this.regs[m.rm] & 0xffff : this.mem.readU16(m.addr);
          if (v >= 0x8000) v -= 0x10000;
          this._writeReg(m.reg, v, opSize);
        } else if (op2 === 0xaf) { // IMUL r, r/m
          const m = this._decodeModRM();
          const res = this._readReg(m.reg, opSize) * this._readRM(m, opSize);
          this._writeReg(m.reg, res, opSize);
        } else if (op2 === 0x1f) { // multi-byte NOP
          this._decodeModRM();
        } else if (op2 === 0x05) { // SYSCALL (direct Nt* invocation)
          this._handleSyscall();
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
      is64: true,
      instructionsExecuted: this.instructionsExecuted,
      haltReason: this.haltReason || 'max_instructions',
      oepReached: this.oepReached,
      oepAddress: this.oepAddress,
      popadSeen: false,
      writeCount: this.mem.writeCount,
      dirtyPageCount: this.mem.dirtyPages.size,
      apiTrace: this.apiTrace,
      antiAnalysisHits: Array.from(new Set(this.antiAnalysisHits)),
      unpackedRegions: this.mem.writeCount >= 32 ? this.mem.dumpDirtyRegions() : [],
    };
  }
}

function dumpMappedImage64(emu, baseVa, originalBuf, sections) {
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
      const mapped = emu.mem.dumpRange(baseVa + s.virtualAddress, s.rawSize);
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

function emulatePE64(buf, options = {}) {
  const emu = new X64Emulator({
    maxInstructions: options.maxInstructions || 300000,
    timeoutMs: options.timeoutMs || 650,
  });
  const baseVa = Number(options.baseVa !== undefined ? options.baseVa : 0x140000000);
  const entryVa = Number(options.entryVa !== undefined ? options.entryVa : baseVa);

  const headerLen = Math.min(buf.length, 4096);
  emu.mem.loadBuffer(baseVa, buf.subarray(0, headerLen), false);
  if (Array.isArray(options.sections)) {
    for (const sec of options.sections) {
      if (sec.rawSize > 0 && sec.rawPointer < buf.length) {
        const slice = buf.subarray(sec.rawPointer, Math.min(buf.length, sec.rawPointer + sec.rawSize));
        emu.mem.loadBuffer(baseVa + sec.virtualAddress, slice, false);
      }
    }
  }
  if (Array.isArray(options.iatBindings)) {
    for (const b of options.iatBindings) {
      const stubAddr = emu.registerApiStub(b.name);
      emu.mem.writeU64(baseVa + b.thunkRva, stubAddr);
    }
    emu.mem.dirtyPages.clear();
    emu.mem.writeCount = 0;
  }

  const result = emu.run(entryVa);
  if (
    result.oepReached &&
    result.writeCount >= 32 &&
    Array.isArray(options.sections) &&
    options.sections.length > 0 &&
    buf.length >= 64
  ) {
    const image = dumpMappedImage64(emu, baseVa, buf, options.sections);
    if (image) {
      result.unpackedImage = image;
      result.unpackedImageSize = image.length;
    }
  }
  return result;
}

module.exports = {
  X64Emulator,
  emulatePE64,
  SparseMemory64,
};
