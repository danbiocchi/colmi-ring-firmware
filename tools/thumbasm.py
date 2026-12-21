"""thumbasm.py -- small, dependency-free assembler for the ARMv6-M Thumb instruction set (Cortex-M0 class).

It only turns text into bytes. It never runs, emulates, flashes or uploads anything.

Usage
  API   import thumbasm
        code, syms = thumbasm.assemble(source_text, base_address)          # bytes, {name: value}
        code, syms, listing = thumbasm.assemble_listing(source_text, base_address)
        Any problem raises thumbasm.AsmError ("line N: message" plus the source line). Nothing is truncated or
        silently re-encoded: an immediate, offset or branch that does not fit is an error.
  CLI   python -I thumbasm.py SRC.s --base 0x847e0c [-o OUT.bin] [--list] [--syms]
        -o writes the raw bytes (refused inside the repo's data/ directory). --list prints address, bytes and
        source, plus capstone's disassembly of each instruction when capstone is installed (optional).
        The output is a raw blob for `fwbuild.py build FW -o OUT --append BLOB` (assemble it with --base equal to
        the current image end, 0x847e0c for the vendor image) or for `fwbuild.py mkpatch FW ADDR BLOB` (--base ADDR).

Syntax (GNU-like unified syntax)
  - `;` separates statements on one line (as in GNU as for ARM). `@` and `//` start a comment.
  - Labels: `name:` (letters, digits, `_`, `.`, `$`; `.Lfoo` style local names are fine). Constants: `NAME = expr`,
    `.equ NAME, expr` or `.set NAME, expr`. Register names (r0-r15, sp, lr, pc, ip, fp, sl, sb) are reserved.
  - Expressions: integers (decimal, 0x hex, 0b binary; a decimal with a leading 0 is refused because GNU reads it as
    octal), symbols, `.` (address of the current statement; in .word/.short/.byte, of the current element),
    + - * / % << >> & | ^ ~ ( ) with C precedence.
    `~` is a 32-bit NOT. `/` and `%` need non-negative operands.
  - Immediates need `#`. Targets of b/b<cond>/bl/adr and of `ldr rX, label` are absolute addresses or labels
    (`bl 0x82aae2`, `bl my_func`, `b .`). A `#` before a branch target is accepted, as capstone prints it, and still
    means an absolute address. `adr` refuses `#`: for a raw PC offset write `add rX, pc, #off`.
  - `ldr rX, =expr` always loads from a literal pool (it is never turned into movs, so flags are never touched).
    Pools are 4-aligned and deduplicated, and are placed at `.ltorg`/`.pool` and at the end of the source.
    A pool right after an instruction that can fall through into it is refused; end the code before it with
    b, bx, pop {..., pc}, mov pc, rX or udf.
  - Thumb function pointers: there is no .thumb_func; write `.word func+1` or `ldr r0, =func+1`.
  - Directives: .word/.long (4-aligned), .short/.hword/.2byte (2-aligned), .byte, .align N (2^N bytes, the GNU ARM
    meaning, N <= 12), .balign N (N bytes, power of two), .space/.skip N[, fill], .ltorg/.pool, .equ/.set,
    .thumb and .syntax unified (no-ops). Padding is 0x00 for an odd byte and nop (bf00) per halfword.
    Instructions must start on a halfword address.

Instructions (all of ARMv6-M except the 32-bit udf.w)
  movs rd,#imm8 | movs rd,rm      mov rd,rm (any registers)      adds/subs rd,rn,#imm3 | rd,#imm8 | rd,rn,rm | rd,rm
  add rd,rm / add rd,rd,rm / add rd,rm,rd (any registers, no flags)   add rd,sp,#imm | add sp,#imm | sub sp,#imm
  add rd,pc,#imm (= adr with a raw offset)   adr rd,label   cmp rn,#imm8 | rn,rm (low or high)   cmn, tst
  ands eors orrs bics adcs sbcs rors mvns muls negs (= rsbs rd,rn,#0)   lsls/lsrs/asrs rd,rm,#imm | rd,rs
  ldr/str/ldrb/strb/ldrh/strh rt,[rn{,#imm}] | rt,[rn,rm]   ldrsb/ldrsh rt,[rn,rm]   ldr/str rt,[sp{,#imm}]
  ldr rt,[pc,#imm] | rt,label | rt,=expr   ldm rn!,{..} | rn,{..,rn,..} (ldmia/ldmfd)   stm rn!,{..} (stmia/stmea)
  push {r0-r7,lr}  pop {r0-r7,pc}   b label   b<cond> label   bl label   bx rm   blx rm
  uxtb uxth sxtb sxth rev rev16 revsh   nop yield wfe wfi sev   svc/bkpt/udf #imm8   cpsie i / cpsid i
  mrs rd,sysreg / msr sysreg,rn (apsr iapsr eapsr xpsr ipsr epsr iepsr msp psp primask control)   dmb/dsb/isb [sy]
  A `.n` suffix is accepted. Ranges: imm3 0..7, imm8 0..255, ldr/str [rn,#] 0..124 step 4, ldrh/strh 0..62 step 2,
  ldrb/strb 0..31, [sp,#] / add rd,sp,# / ldr literal / adr 0..1020 step 4 (forward only), add/sub sp 0..508 step 4,
  lsls 0..31, lsrs/asrs 1..32, b -2048..+2046, b<cond> -256..+254, bl -16 MiB..+16 MiB-2 (offsets from PC = addr+4).

Refused with an explanation: Thumb-2-only instructions and forms (cbz/cbnz, it, movw/movt, .w encodings, b.w,
  conditional execution, non-S data processing such as `and`/`mov rd,#imm`, shifted or negative register offsets,
  pre/post-indexed writeback, ldrd/strd, ldmdb, sdiv, clz, ...), operands outside the ranges above, high registers
  where only r0-r7 are encodable, CMP/ADD/BX/BLX forms the architecture calls UNPREDICTABLE, and BL/B targets that are
  odd (give halfword addresses, without the Thumb bit).
"""
import os
import re
import struct
import sys

__all__ = ["assemble", "assemble_listing", "AsmError"]


class AsmError(Exception):
    """Assembly error. `.line` is the 1-based source line (0 if not tied to a line)."""

    def __init__(self, msg, line=0, text=""):
        self.msg, self.line, self.text = msg, line, text
        s = f"line {line}: {msg}" if line else msg
        if text.strip():
            s += f"\n    {text.strip()}"
        super().__init__(s)


class _Err(Exception):
    """Internal error without line information (turned into AsmError by the statement loop)."""


class _Unknown(Exception):
    """Internal: symbol not known yet (pass 1)."""


_REGS = {f"r{i}": i for i in range(16)}
_REGS.update(sp=13, lr=14, pc=15, ip=12, fp=11, sl=10, sb=9)
_RNAME = {13: "sp", 14: "lr", 15: "pc"}

_CONDS = dict(eq=0, ne=1, cs=2, hs=2, cc=3, lo=3, mi=4, pl=5, vs=6, vc=7, hi=8, ls=9, ge=10, lt=11, gt=12, le=13)

_SYS_MRS = dict(apsr=0, iapsr=1, eapsr=2, xpsr=3, ipsr=5, epsr=6, iepsr=7, msp=8, psp=9, primask=16, control=20)
_SYS_MSR = dict(_SYS_MRS, apsr_nzcvq=0, iapsr_nzcvq=1, eapsr_nzcvq=2, xpsr_nzcvq=3)

_WIDE = {"bl", "mrs", "msr", "dmb", "dsb", "isb"}          # 32-bit ARMv6-M instructions (udf.w is not supported)
_ALIASES = {"ldmia": "ldm", "ldmfd": "ldm", "stmia": "stm", "stmea": "stm", "bal": "b"}
_KNOWN = {
    "movs", "mov", "adds", "subs", "add", "sub", "adcs", "sbcs", "rsbs", "negs", "muls", "cmp", "cmn", "tst",
    "ands", "eors", "orrs", "bics", "mvns", "lsls", "lsrs", "asrs", "rors",
    "ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsb", "ldrsh", "ldm", "stm", "push", "pop", "adr",
    "b", "bl", "bx", "blx", "svc", "bkpt", "udf", "cpsie", "cpsid", "nop", "yield", "wfe", "wfi", "sev",
    "sxtb", "sxth", "uxtb", "uxth", "rev", "rev16", "revsh", "mrs", "msr", "dmb", "dsb", "isb",
}
# Plain spellings whose 16-bit ARMv6-M encoding only exists in the flag-setting form.
_NEED_S = {"and": "ands", "orr": "orrs", "eor": "eors", "bic": "bics", "mvn": "mvns", "lsl": "lsls", "lsr": "lsrs",
           "asr": "asrs", "ror": "rors", "adc": "adcs", "sbc": "sbcs", "neg": "negs", "rsb": "rsbs", "mul": "muls"}
_THUMB2 = {
    "cbz", "cbnz", "movw", "movt", "tbb", "tbh", "sdiv", "udiv", "ldrd", "strd", "ldrex", "strex", "ldrexb",
    "ldrexh", "strexb", "strexh", "clrex", "clz", "rbit", "bfi", "bfc", "ubfx", "sbfx", "mla", "mls", "umull",
    "smull", "umlal", "smlal", "orn", "orns", "ssat", "usat", "pld", "pli", "ldrt", "strt", "ldrbt", "strbt",
    "ldrht", "strht", "ldrsbt", "ldrsht", "teq", "rrx", "rrxs", "addw", "subw", "ldmdb", "ldmea", "stmdb", "stmfd",
    "uxtab", "uxtah", "sxtab", "sxtah", "uxtb16", "sxtb16", "sel", "qadd", "qsub", "csdb", "dbg", "tt", "sg",
}
_IDENT = re.compile(r"[A-Za-z_.$][\w.$]*$")
_DOT = re.compile(r"(?<![\w.$])\.(?![\w.$])")
_LABEL = re.compile(r"\s*([A-Za-z_.$][\w.$]*)\s*:(?!:)")
_ASSIGN = re.compile(r"\s*([A-Za-z_.$][\w.$]*)\s*=(?!=)\s*(.*)$")


def _hex(v):
    return f"{v:#x}" if v >= 0 else f"-{-v:#x}"


# ---------------------------------------------------------------------------------------------- expressions

_TOK = re.compile(r"(0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+)|([A-Za-z_.$][\w.$]*)|(<<|>>|[-+*/%&|^~()])")
_BINOPS = {"|": 1, "^": 2, "&": 3, "<<": 4, ">>": 4, "+": 5, "-": 5, "*": 6, "/": 6, "%": 6}


def _eval(text, lookup):
    """Evaluate an integer expression. lookup(name) returns the value of a symbol ('.' included)."""
    s = text.strip()
    if not s:
        raise _Err("missing expression")
    toks, pos = [], 0
    while pos < len(s):
        if s[pos].isspace():
            pos += 1
            continue
        m = _TOK.match(s, pos)
        if not m:
            raise _Err(f"cannot parse expression {s!r} at {s[pos:]!r}")
        num, name, op = m.groups()
        if num is not None:
            if len(num) > 1 and num[0] == "0" and num[1] not in "xXbB":
                raise _Err(f"number {num!r} has a leading zero (GNU would read it as octal); write it in hex or "
                           "without the zero")
            toks.append(("n", int(num, 0)))
        elif name is not None:
            toks.append(("s", name))
        else:
            toks.append(("o", op))
        pos = m.end()
    i = 0

    def peek():
        return toks[i] if i < len(toks) else (None, None)

    def take():
        nonlocal i
        if i >= len(toks):
            raise _Err(f"expression {s!r} ends early")
        i += 1
        return toks[i - 1]

    def unary():
        k, v = take()
        if k == "o" and v == "-":
            return -unary()
        if k == "o" and v == "+":
            return unary()
        if k == "o" and v == "~":
            return ~unary() & 0xFFFFFFFF
        if k == "o" and v == "(":
            r = binary(1)
            if take() != ("o", ")"):
                raise _Err(f"missing ')' in {s!r}")
            return r
        if k == "n":
            return v
        if k == "s":
            return lookup(v)
        raise _Err(f"unexpected {v!r} in expression {s!r}")

    def binary(minp):
        left = unary()
        while True:
            k, v = peek()
            if k != "o" or v not in _BINOPS or _BINOPS[v] < minp:
                return left
            take()
            right = binary(_BINOPS[v] + 1)
            if v == "+":
                left += right
            elif v == "-":
                left -= right
            elif v == "*":
                left *= right
            elif v in ("/", "%"):
                if right <= 0 or left < 0:
                    raise _Err(f"'{v}' needs a non-negative left side and a positive right side in {s!r}")
                left = left // right if v == "/" else left % right
            elif v in ("<<", ">>"):
                if not 0 <= right < 64:
                    raise _Err(f"shift count {right} out of range in {s!r}")
                left = left << right if v == "<<" else left >> right
            elif v == "&":
                left &= right
            elif v == "|":
                left |= right
            else:
                left ^= right

    r = binary(1)
    if i != len(toks):
        raise _Err(f"unexpected {toks[i][1]!r} in expression {s!r}")
    return r


# ---------------------------------------------------------------------------------------------- operands

class _Op:
    __slots__ = ("kind", "text", "n", "wb", "expr", "base", "offk", "off", "regs")

    def __init__(self, kind, text, **kw):
        self.kind, self.text = kind, text
        self.n = self.base = self.offk = self.off = self.regs = self.expr = None
        self.wb = False
        for k, v in kw.items():
            setattr(self, k, v)


def _split_top(s):
    """Split on commas that are not inside [], {} or ()."""
    parts, depth, cur = [], 0, []
    for ch in s:
        if ch in "[{(":
            depth += 1
        elif ch in "]})":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    if depth != 0:
        raise _Err(f"unbalanced brackets in {s.strip()!r}")
    if len(parts) == 1 and not parts[0]:
        return []
    if any(not p for p in parts):
        raise _Err(f"empty operand in {s.strip()!r}")
    return parts


def _regnum(t):
    n = _REGS.get(t.strip().lower())
    if n is None:
        raise _Err(f"{t.strip()!r} is not a register")
    return n


def _parse_reglist(t):
    if not t.endswith("}"):
        raise _Err(f"bad register list {t!r}")
    inner = t[1:-1].strip()
    if not inner:
        raise _Err("empty register list")
    regs = []
    for part in inner.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ra, rb = _regnum(a), _regnum(b)
            if ra > rb:
                raise _Err(f"register range {part!r} goes down")
            rng = range(ra, rb + 1)
        else:
            rng = [_regnum(part)]
        for r in rng:
            if r in regs:
                raise _Err(f"register r{r} listed twice in {t!r}")
            regs.append(r)
    return frozenset(regs)


def _parse_op(t):
    if t.startswith("["):
        if t.endswith("!"):
            raise _Err(f"{t}: pre-indexed writeback is Thumb-2 only (not in ARMv6-M)")
        if not t.endswith("]"):
            raise _Err(f"bad memory operand {t!r}")
        inner = _split_top(t[1:-1])
        if not inner:
            raise _Err(f"bad memory operand {t!r}")
        base = _regnum(inner[0])
        if len(inner) == 1:
            return _Op("mem", t, base=base)
        if len(inner) > 2:
            raise _Err(f"{t}: shifted register offsets are Thumb-2 only (not in ARMv6-M)")
        o = inner[1]
        if o.startswith("#"):
            return _Op("mem", t, base=base, offk="imm", off=o[1:])
        if o.lower() in _REGS:
            return _Op("mem", t, base=base, offk="reg", off=_REGS[o.lower()])
        if o.startswith("-") and o[1:].strip().lower() in _REGS:
            raise _Err(f"{t}: negative register offsets are not in ARMv6-M")
        raise _Err(f"{t}: the offset must be #imm or a register")
    if t.startswith("{"):
        return _Op("list", t, regs=_parse_reglist(t))
    if t.startswith("#"):
        return _Op("imm", t, expr=t[1:])
    if t.startswith("="):
        return _Op("lit", t, expr=t[1:])
    name = t.lower()
    wb = name.endswith("!")
    if wb:
        name = name[:-1].strip()
    if name in _REGS:
        return _Op("reg", t, n=_REGS[name], wb=wb)
    if wb:
        raise _Err(f"{t!r}: '!' only follows a register")
    return _Op("expr", t, expr=t)


def _classify(raw):
    """Return (canonical mnemonic, condition or None) or raise _Err with an explanation."""
    m = raw.lower()
    if m.endswith(".w"):
        raise _Err(f"'{raw}': wide (.w) encodings are Thumb-2; ARMv6-M has only 16-bit forms "
                   "(plus bl, mrs, msr, dmb, dsb, isb)")
    if m.endswith(".n"):
        m = m[:-2]
    m = _ALIASES.get(m, m)
    if m in _KNOWN:
        return m, None
    if m[:1] == "b" and m[1:] in _CONDS:
        return "bcc", _CONDS[m[1:]]
    if m in _THUMB2 or re.fullmatch(r"it[te]{0,3}", m):
        raise _Err(f"'{raw}' is Thumb-2 only (not in ARMv6-M)")
    if m in _NEED_S:
        raise _Err(f"'{raw}' without S is the Thumb-2 32-bit encoding; ARMv6-M only has '{_NEED_S[m]}' "
                   "(16-bit, updates the flags)")
    if m.startswith("v") or m in ("mcr", "mrc", "cdp", "ldc", "stc", "mcrr", "mrrc"):
        raise _Err(f"'{raw}': no FPU or coprocessor instructions in ARMv6-M")
    if len(m) > 2 and m[-2:] in _CONDS and (m[:-2] in _KNOWN or m[:-2] in _NEED_S):
        raise _Err(f"'{raw}': conditional execution needs an IT block (Thumb-2); branch around it instead")
    raise _Err(f"unknown instruction '{raw}'")


# ---------------------------------------------------------------------------------------------- items

class _Item:
    __slots__ = ("kind", "addr", "size", "line", "text", "m", "raw", "cond", "ops", "exprs", "width", "fill",
                 "pool", "key", "code")

    def __init__(self, kind, addr, size, line, text, **kw):
        self.kind, self.addr, self.size, self.line, self.text = kind, addr, size, line, text
        self.m = self.raw = self.cond = self.ops = self.exprs = self.width = self.fill = None
        self.pool = self.key = self.code = None
        for k, v in kw.items():
            setattr(self, k, v)


class _Pool:
    def __init__(self):
        self.keys, self.exprs, self.lines, self.addr = [], {}, {}, None


def _padding(addr, n):
    out = bytearray()
    if n and addr % 2:
        out.append(0)
        n -= 1
    while n >= 2:
        out += b"\x00\xbf"                                # nop
        n -= 2
    if n:
        out.append(0)
    return bytes(out)


def _strip_comment(line):
    cut = len(line)
    for c in ("@", "//"):
        k = line.find(c)
        if k >= 0:
            cut = min(cut, k)
    return line[:cut]


# ---------------------------------------------------------------------------------------------- assembler

class _Asm:
    def __init__(self, base):
        if not isinstance(base, int) or not 0 <= base <= 0xFFFFFFFF:
            raise AsmError(f"base address {base!r} is not a 32-bit integer")
        if base % 2:
            raise AsmError(f"base address {_hex(base)} is odd; Thumb code starts on a halfword address")
        self.base = base
        self.labels, self.equs, self.where = {}, {}, {}
        self.items, self.pool = [], _Pool()
        self.equ_cache, self.pass1 = {}, True
        self.cur = None

    # -- symbols
    def define(self, name, line):
        if not _IDENT.match(name) or name == ".":
            raise _Err(f"bad symbol name {name!r}")
        if name.lower() in _REGS:
            raise _Err(f"{name!r} is a register name and cannot be a symbol")
        if name in self.where:
            raise _Err(f"symbol {name!r} already defined on line {self.where[name]}")
        self.where[name] = line

    def _lookup(self, name, dot, stack):
        if name == ".":
            return dot
        if name in self.labels:
            return self.labels[name]
        if name in self.equs:
            if name in self.equ_cache:
                return self.equ_cache[name]
            if name in stack:
                raise _Err(f"symbol {name!r} is defined in terms of itself")
            expr, edot, _ = self.equs[name]
            v = _eval(expr, lambda n2: self._lookup(n2, edot, stack + (name,)))
            self.equ_cache[name] = v
            return v
        if self.pass1:
            raise _Unknown(name)
        raise _Err(f"undefined symbol {name!r}")

    def lookup_fn(self, dot):
        """Symbol lookup for an expression evaluated at address `dot` (the value of '.')."""
        return lambda name: self._lookup(name, dot, ())

    def try_val(self, expr, dot):
        try:
            return _eval(expr, self.lookup_fn(dot))
        except _Unknown:
            return None

    def const(self, expr, dot, what):
        try:
            return _eval(expr, self.lookup_fn(dot))
        except _Unknown as e:
            raise _Err(f"{what} must be known at this point ({str(e)!r} is defined later)")

    # -- pass 1
    def run(self, text):
        addr = self.base
        lines = text.splitlines()
        for ln, full in enumerate(lines, 1):
            for stmt in _strip_comment(full).split(";"):
                try:
                    addr = self.statement(stmt, ln, full, addr)
                except _Err as e:
                    raise AsmError(str(e), ln, full) from None
        try:
            addr = self.flush_pool(addr, len(lines), "end of source")
        except _Err as e:
            raise AsmError(str(e), len(lines), "(end of source)") from None
        if addr > 0x100000000:
            raise AsmError(f"code ends at {_hex(addr)}, past the 32-bit address space")
        self.end = addr
        self.pass1 = False
        out = bytearray()
        listing = []
        for it in self.items:
            try:
                code = self.encode(it)
            except _Err as e:
                raise AsmError(str(e), it.line, it.text) from None
            if len(code) != it.size:                          # internal consistency check
                raise AsmError(f"internal error: {len(code)} bytes encoded, {it.size} reserved", it.line, it.text)
            out += code
            if it.kind == "pool":
                pad = it.pool.addr - it.addr
                if pad:
                    listing.append((it.addr, code[:pad], it.line, "(pool alignment)", "pad"))
                for k, key in enumerate(it.pool.keys):
                    listing.append((it.pool.addr + 4 * k, code[pad + 4 * k: pad + 4 * k + 4],
                                    it.pool.lines[key], f"(literal ={it.pool.exprs[key][0].strip()})", "literal"))
            elif code:
                listing.append((it.addr, code, it.line, it.text.strip(), it.kind))
        syms = dict(self.labels)
        for name in self.equs:
            try:
                syms[name] = self.lookup_fn(0)(name)
            except _Err as e:
                raise AsmError(str(e), self.equs[name][2]) from None
        return bytes(out), syms, listing

    def statement(self, stmt, ln, full, addr):
        s = stmt
        while True:
            m = _LABEL.match(s)
            if not m:
                break
            name = m.group(1)
            self.define(name, ln)
            self.labels[name] = addr
            s = s[m.end():]
        s = s.strip()
        if not s:
            return addr
        m = _ASSIGN.match(s)
        if m:
            self.add_equ(m.group(1), m.group(2), addr, ln)
            return addr
        parts = s.split(None, 1)
        mnem, rest = parts[0], (parts[1] if len(parts) > 1 else "")
        if mnem.startswith("."):
            return self.directive(mnem.lower(), rest, ln, full, addr)
        m, cond = _classify(mnem)
        if addr % 2:
            raise _Err(f"instruction at odd address {_hex(addr)}; add .balign 2 after byte data")
        ops = [_parse_op(t) for t in _split_top(rest)]
        size = 4 if m in _WIDE else 2
        it = _Item("insn", addr, size, ln, full, m=m, raw=mnem, cond=cond, ops=ops)
        if m == "ldr" and len(ops) == 2 and ops[1].kind == "lit":
            it.pool = self.pool
            it.key = self.add_literal(ops[1].expr, addr, ln)
        self.items.append(it)
        return addr + size

    def add_equ(self, name, expr, addr, ln):
        self.define(name, ln)
        if not expr.strip():
            raise _Err(f"missing value for {name!r}")
        self.equs[name] = (expr, addr, ln)

    def add_literal(self, expr, addr, ln):
        """Register `=expr` (at instruction address addr) in the current pool; equal values share one slot."""
        v = self.try_val(expr, addr)
        if v is not None and -(1 << 31) <= v <= 0xFFFFFFFF:
            key = ("v", v & 0xFFFFFFFF)
        else:                                             # not known yet: share only identical text (and '.')
            key = ("e", " ".join(expr.split()), addr if _DOT.search(expr) else None)
        if key not in self.pool.exprs:
            self.pool.keys.append(key)
            self.pool.exprs[key] = (expr, addr)
            self.pool.lines[key] = ln
        return key

    def flush_pool(self, addr, ln, where):
        p = self.pool
        if not p.keys:
            return addr
        prev = self.items[-1] if self.items else None
        if prev is not None and prev.kind == "insn" and not self.is_terminator(prev):
            raise _Err(f"literal pool at {where} would be executed: the instruction before it (line {prev.line}: "
                       f"{prev.text.strip()!r}) can fall through; end the code with b, bx, pop {{..., pc}}, "
                       "mov pc, rX or udf before the pool")
        pad = (-addr) % 4
        p.addr = addr + pad
        size = pad + 4 * len(p.keys)
        self.items.append(_Item("pool", addr, size, ln, f"(literal pool, {where})", pool=p))
        self.pool = _Pool()
        return addr + size

    @staticmethod
    def is_terminator(it):
        m, ops = it.m, it.ops
        if m in ("b", "bx", "udf"):
            return True
        if m == "pop":
            return bool(ops) and ops[0].kind == "list" and 15 in ops[0].regs
        if m in ("mov", "add") and ops and ops[0].kind == "reg" and ops[0].n == 15:
            return True
        return False

    def directive(self, d, rest, ln, full, addr):
        if d in (".word", ".long", ".4byte", ".short", ".hword", ".2byte", ".byte"):
            width = 4 if d in (".word", ".long", ".4byte") else 2 if d in (".short", ".hword", ".2byte") else 1
            if addr % width:
                raise _Err(f"{d} at {_hex(addr)} is not {width}-aligned; add .balign {width} before it "
                           "(or use .byte)")
            exprs = _split_top(rest)
            if not exprs:
                raise _Err(f"{d} needs at least one value")
            self.items.append(_Item("data", addr, width * len(exprs), ln, full, exprs=exprs, width=width))
            return addr + width * len(exprs)
        if d in (".align", ".p2align", ".balign"):
            args = _split_top(rest)
            if len(args) != 1:
                raise _Err(f"{d} takes one argument (no fill value)")
            n = self.const(args[0], addr, d)
            if d == ".balign":
                if n < 1 or n > 4096 or n & (n - 1):
                    raise _Err(f".balign {n}: must be a power of two from 1 to 4096")
                align = n
            else:
                if not 0 <= n <= 12:
                    raise _Err(f"{d} {n}: the argument is a power of two exponent, 0..12 "
                               "(.align 2 = 4 bytes); use .balign for a byte count")
                align = 1 << n
            pad = (-addr) % align
            if pad:
                self.items.append(_Item("pad", addr, pad, ln, full))
            return addr + pad
        if d in (".space", ".skip"):
            args = _split_top(rest)
            if not 1 <= len(args) <= 2:
                raise _Err(f"{d} takes a size and an optional fill byte")
            n = self.const(args[0], addr, f"{d} size")
            fill = self.const(args[1], addr, f"{d} fill") if len(args) == 2 else 0
            if not 0 <= n <= 0x100000:
                raise _Err(f"{d} size {n} out of range (0..1 MiB)")
            if not -128 <= fill <= 255:
                raise _Err(f"{d} fill {fill} does not fit in a byte")
            if n:
                self.items.append(_Item("space", addr, n, ln, full, fill=fill & 0xFF))
            return addr + n
        if d in (".ltorg", ".pool"):
            if rest.strip():
                raise _Err(f"{d} takes no argument")
            return self.flush_pool(addr, ln, f"{_hex(addr)} (.ltorg on line {ln})")
        if d in (".equ", ".set"):
            args = rest.split(",", 1)
            if len(args) != 2:
                raise _Err(f"{d} NAME, value")
            self.add_equ(args[0].strip(), args[1], addr, ln)
            return addr
        if d == ".thumb" and not rest.strip():
            return addr
        if d == ".syntax":
            if rest.strip().lower() == "unified":
                return addr
            raise _Err(".syntax: only 'unified' is supported")
        if d in (".arm", ".code"):
            raise _Err(f"{d}: only Thumb code is supported (ARMv6-M has no ARM state)")
        if d == ".thumb_func":
            raise _Err(".thumb_func is not supported (it would silently set bit 0 of .word values); "
                       "write .word func+1 explicitly")
        raise _Err(f"unknown or unsupported directive {d!r}")

    # -- pass 2
    def val(self, expr):
        return _eval(expr, self.lookup_fn(self.cur.addr))

    def encode(self, it):
        self.cur = it
        if it.kind == "insn":
            hws = self.insn(it)
            if not all(0 <= h <= 0xFFFF for h in hws):                    # defence in depth: never truncate
                raise _Err(f"internal error: field overflow in {[hex(h) for h in hws]}")
            return b"".join(struct.pack("<H", h) for h in hws)
        if it.kind == "data":
            out = bytearray()
            lo, hi = -(1 << (8 * it.width - 1)), (1 << (8 * it.width)) - 1
            fmt = {1: "<B", 2: "<H", 4: "<I"}[it.width]
            for k, e in enumerate(it.exprs):
                v = _eval(e, self.lookup_fn(it.addr + k * it.width))      # '.' = address of this element
                if not lo <= v <= hi:
                    raise _Err(f"value {_hex(v)} ({e.strip()}) does not fit in {it.width} byte(s) "
                               f"({_hex(lo)}..{_hex(hi)})")
                out += struct.pack(fmt, v & hi)
            return bytes(out)
        if it.kind == "pad":
            return _padding(it.addr, it.size)
        if it.kind == "space":
            return bytes([it.fill]) * it.size
        if it.kind == "pool":
            p = it.pool
            out = bytearray(_padding(it.addr, p.addr - it.addr))
            for key in p.keys:
                expr, dot = p.exprs[key]
                v = _eval(expr, self.lookup_fn(dot))
                if not -(1 << 31) <= v <= 0xFFFFFFFF:
                    raise _Err(f"literal ={expr.strip()} = {_hex(v)} (line {p.lines[key]}) does not fit in 32 bits")
                out += struct.pack("<I", v & 0xFFFFFFFF)
            return bytes(out)
        raise _Err(f"internal error: item kind {it.kind}")

    # -- operand helpers (pass 2)
    def nops(self, ops, *counts):
        if len(ops) not in counts:
            want = " or ".join(str(c) for c in counts)
            raise _Err(f"{self.cur.raw} takes {want} operand(s), got {len(ops)}")

    def reg(self, op):
        if op.kind != "reg":
            raise _Err(f"{self.cur.raw}: expected a register, got {op.text!r}")
        if op.wb:
            raise _Err(f"{self.cur.raw}: '!' is not allowed on {op.text!r}")
        return op.n

    def lo(self, op):
        return self.lon(self.reg(op), op.text)

    def lon(self, n, text):
        if n > 7:
            raise _Err(f"{self.cur.raw}: {text} is not encodable here (ARMv6-M allows only r0-r7)")
        return n

    def imm(self, op, lo, hi, scale=1, what="immediate"):
        if op.kind != "imm":
            raise _Err(f"{self.cur.raw}: expected #immediate, got {op.text!r}")
        v = self.val(op.expr)
        if v % scale or not lo <= v <= hi:
            step = f", multiple of {scale}" if scale > 1 else ""
            raise _Err(f"{self.cur.raw}: {what} {v} ({_hex(v)}) out of range ({lo}..{hi}{step})")
        return v // scale

    def target(self, op):
        if op.kind not in ("expr", "imm"):
            raise _Err(f"{self.cur.raw}: the target must be a label or an address, got {op.text!r}")
        v = self.val(op.expr)
        if not 0 <= v <= 0xFFFFFFFF:
            raise _Err(f"{self.cur.raw}: target {_hex(v)} is not a 32-bit address")
        if v % 2:
            raise _Err(f"{self.cur.raw}: target {_hex(v)} is odd; give the halfword address without the Thumb bit")
        return v

    def pcrel(self, tgt, what, hint=""):
        pc = (self.cur.addr + 4) & ~3
        if tgt % 4:
            raise _Err(f"{what}: target {_hex(tgt)} is not word-aligned (it is reached as Align(PC,4) + 4*n); "
                       "put .align 2 before it")
        off = tgt - pc
        if off < 0:
            raise _Err(f"{what}: target {_hex(tgt)} is before Align(PC,4) = {_hex(pc)}; ARMv6-M only reaches "
                       f"forward{hint}")
        if off > 1020:
            raise _Err(f"{what}: target {_hex(tgt)} is {off} bytes after Align(PC,4) = {_hex(pc)} "
                       f"(max 1020){hint}")
        return off // 4

    # -- instructions
    def insn(self, it):
        m, ops = it.m, it.ops
        h = getattr(self, "i_" + m, None)
        if h is not None:
            return h(ops)
        if m in _DP:
            return self.dp(ops, *_DP[m])
        if m in _SHIFT:
            return self.shift(ops, *_SHIFT[m])
        if m in _LS:
            return self.ldst(ops, *_LS[m])
        if m in _TWO_LO:
            if len(ops) == 3:
                raise _Err(f"{it.raw}: a rotation or third operand is Thumb-2 only")
            self.nops(ops, 2)
            if ops[1].kind == "imm":
                raise _Err(f"{it.raw}: takes registers only in ARMv6-M (no immediate form)")
            return [_TWO_LO[m] | self.lo(ops[1]) << 3 | self.lo(ops[0])]
        if m in _HINT:
            self.nops(ops, 0)
            return [_HINT[m]]
        if m in _BARRIER:
            self.nops(ops, 0, 1)
            if ops and ops[0].text.lower() != "sy":
                raise _Err(f"{it.raw}: ARMv6-M only has the SY option")
            return [0xF3BF, _BARRIER[m]]
        if m in _IMM8:
            self.nops(ops, 1)
            return [_IMM8[m] | self.imm(ops[0], 0, 255)]
        raise _Err(f"internal error: no encoder for {m}")

    def i_movs(self, ops):
        self.nops(ops, 2)
        rd = self.lo(ops[0])
        if ops[1].kind == "imm":
            return [0x2000 | rd << 8 | self.imm(ops[1], 0, 255)]
        return [self.lo(ops[1]) << 3 | rd]                # lsls rd, rm, #0

    def i_mov(self, ops):
        self.nops(ops, 2)
        if ops[1].kind in ("imm", "lit"):
            raise _Err("mov rd, #imm without flags is Thumb-2 (MOV.W/MOVW); ARMv6-M has movs rd, #0..255 "
                       "(sets N and Z) or ldr rd, =value")
        rd, rm = self.reg(ops[0]), self.reg(ops[1])
        return [0x4600 | (rd & 8) << 4 | rm << 3 | (rd & 7)]

    def _adds_subs(self, ops, sub):
        self.nops(ops, 2, 3)
        name = "subs" if sub else "adds"
        if len(ops) == 2:
            rd = self.lo(ops[0])
            if ops[1].kind == "imm":
                v = self.val(ops[1].expr)
                if v < 0:
                    raise _Err(f"{name}: negative immediate {v}; use {'adds' if sub else 'subs'} with {-v}")
                return [(0x3800 if sub else 0x3000) | rd << 8 | self.imm(ops[1], 0, 255)]
            return [(0x1A00 if sub else 0x1800) | self.lo(ops[1]) << 6 | rd << 3 | rd]
        rd, rn = self.lo(ops[0]), self.lo(ops[1])
        if ops[2].kind == "imm":
            v = self.val(ops[2].expr)
            if v < 0:
                raise _Err(f"{name}: negative immediate {v}; use {'adds' if sub else 'subs'} with {-v}")
            if v <= 7:
                return [(0x1E00 if sub else 0x1C00) | v << 6 | rn << 3 | rd]
            if rd == rn:
                return [(0x3800 if sub else 0x3000) | rd << 8 | self.imm(ops[2], 0, 255)]
            raise _Err(f"{name} rd, rn, #imm with rd != rn takes 0..7, got {v}; {name} rd, #imm (rd == rn) "
                       "takes 0..255")
        return [(0x1A00 if sub else 0x1800) | self.lo(ops[2]) << 6 | rn << 3 | rd]

    def i_adds(self, ops):
        return self._adds_subs(ops, False)

    def i_subs(self, ops):
        return self._adds_subs(ops, True)

    @staticmethod
    def _add_hi(rd, rm):
        if rd == 15 and rm == 15:
            raise _Err("add pc, pc is UNPREDICTABLE")
        return [0x4400 | (rd & 8) << 4 | rm << 3 | (rd & 7)]

    def i_add(self, ops):
        self.nops(ops, 2, 3)
        if len(ops) == 2:
            rd = self.reg(ops[0])
            if ops[1].kind == "imm":
                if rd == 13:
                    return [0xB000 | self.imm(ops[1], 0, 508, 4)]
                raise _Err("add rd, #imm without flags is Thumb-2; use adds rd, #imm (r0-r7, sets the flags)")
            return self._add_hi(rd, self.reg(ops[1]))
        rd, rn = self.reg(ops[0]), self.reg(ops[1])
        if ops[2].kind == "imm":
            if rn == 13 and rd == 13:
                return [0xB000 | self.imm(ops[2], 0, 508, 4)]
            if rn == 13:
                return [0xA800 | self.lo(ops[0]) << 8 | self.imm(ops[2], 0, 1020, 4)]
            if rn == 15:
                return [0xA000 | self.lo(ops[0]) << 8 | self.imm(ops[2], 0, 1020, 4)]
            raise _Err("add rd, rn, #imm without flags is Thumb-2; use adds (r0-r7, sets the flags)")
        rm = self.reg(ops[2])
        if rd == rn:
            return self._add_hi(rd, rm)
        if rd == rm:
            return self._add_hi(rd, rn)
        raise _Err("add rd, rn, rm without flags needs rd == rn or rd == rm in ARMv6-M; "
                   "use adds rd, rn, rm (r0-r7, sets the flags)")

    def i_sub(self, ops):
        self.nops(ops, 2, 3)
        if (ops[0].kind == "reg" and ops[0].n == 13 and ops[-1].kind == "imm"
                and (len(ops) == 2 or (ops[1].kind == "reg" and ops[1].n == 13))):
            return [0xB080 | self.imm(ops[-1], 0, 508, 4)]
        raise _Err("sub without S only exists as sub sp, #imm in ARMv6-M; use subs (r0-r7, sets the flags)")

    def i_cmp(self, ops):
        self.nops(ops, 2)
        rn = self.reg(ops[0])
        if ops[1].kind == "imm":
            return [0x2800 | self.lo(ops[0]) << 8 | self.imm(ops[1], 0, 255)]
        rm = self.reg(ops[1])
        if rn < 8 and rm < 8:
            return [0x4280 | rm << 3 | rn]
        if rn == 15 or rm == 15:
            raise _Err("cmp with pc is UNPREDICTABLE")
        return [0x4500 | (rn & 8) << 4 | rm << 3 | (rn & 7)]

    def _lo2(self, ops, base, name):
        self.nops(ops, 2)
        if ops[1].kind == "imm":
            raise _Err(f"{name} #imm is Thumb-2 only; put the constant in a register first")
        return [base | self.lo(ops[1]) << 3 | self.lo(ops[0])]

    def i_cmn(self, ops):
        return self._lo2(ops, 0x42C0, "cmn")

    def i_tst(self, ops):
        return self._lo2(ops, 0x4200, "tst")

    def i_mvns(self, ops):
        return self._lo2(ops, 0x43C0, "mvns")

    def i_negs(self, ops):
        return self._lo2(ops, 0x4240, "negs")

    def i_rsbs(self, ops):
        self.nops(ops, 2, 3)
        if len(ops) == 2:
            ops = [ops[0], ops[0], ops[1]]
        rd, rn = self.lo(ops[0]), self.lo(ops[1])
        if ops[2].kind != "imm" or self.val(ops[2].expr) != 0:
            raise _Err("rsbs only exists as rsbs rd, rn, #0 (negs) in ARMv6-M")
        return [0x4240 | rn << 3 | rd]

    def i_muls(self, ops):
        self.nops(ops, 2, 3)
        if any(o.kind == "imm" for o in ops):
            raise _Err("muls takes registers only")
        if len(ops) == 2:
            return [0x4340 | self.lo(ops[1]) << 3 | self.lo(ops[0])]
        rd, rn, rm = self.lo(ops[0]), self.lo(ops[1]), self.lo(ops[2])
        if rd == rm:
            return [0x4340 | rn << 3 | rd]
        if rd == rn:
            return [0x4340 | rm << 3 | rd]
        raise _Err("muls rd, rn, rm needs rd equal to one of the sources in ARMv6-M (MULS Rdm, Rn, Rdm)")

    def dp(self, ops, op, comm, name):
        self.nops(ops, 2, 3)
        if any(o.kind == "imm" for o in ops):
            raise _Err(f"{name} #imm is Thumb-2 only; put the constant in a register first")
        if len(ops) == 2:
            rd, rm = self.lo(ops[0]), self.lo(ops[1])
        else:
            rd, rn, rm = self.lo(ops[0]), self.lo(ops[1]), self.lo(ops[2])
            if rd == rn:
                pass
            elif comm and rd == rm:
                rm = rn
            else:
                need = "one of the sources" if comm else "the first source"
                raise _Err(f"{name} is two-operand in ARMv6-M: the destination must equal {need}")
        return [0x4000 | op << 6 | rm << 3 | rd]

    def shift(self, ops, immbase, regop, lo, hi, name):
        self.nops(ops, 2, 3)
        if ops[-1].kind == "imm":
            rd = self.lo(ops[0])
            rm = rd if len(ops) == 2 else self.lo(ops[1])
            v = self.imm(ops[-1], lo, hi, what="shift")
            return [immbase | (v & 31) << 6 | rm << 3 | rd]
        return self.dp(ops, regop, False, name)

    def ldst(self, ops, immbase, scale, regop, name):
        if len(ops) == 3 and ops[1].kind == "mem":
            raise _Err(f"{name}: post-indexed addressing is Thumb-2 only")
        self.nops(ops, 2)
        a = ops[1]
        if a.kind in ("lit", "expr"):
            if name != "ldr":
                raise _Err(f"{name}: only ldr has a PC-relative (literal) form")
            rt = self.lo(ops[0])
            if a.kind == "lit":
                p, key = self.cur.pool, self.cur.key
                tgt = p.addr + 4 * p.keys.index(key)
                return [0x4800 | rt << 8 | self.pcrel(
                    tgt, f"ldr ={a.expr.strip()}",
                    "; put a .ltorg (after an unconditional branch) within 1 KB after this instruction")]
            return [0x4800 | rt << 8 | self.pcrel(self.val(a.expr), "ldr (literal)")]
        if a.kind != "mem":
            raise _Err(f"{name}: expected a memory operand [rn, ...], got {a.text!r}")
        rt = self.lo(ops[0])
        if a.offk == "reg":
            return [regop | self.lon(a.off, f"offset register in {a.text}") << 6
                    | self.lon(a.base, f"base register in {a.text}") << 3 | rt]
        offop = _Op("imm", a.text, expr=a.off if a.offk == "imm" else "0")
        if a.base == 13:
            if name not in ("ldr", "str"):
                raise _Err(f"{name}: only ldr/str have an sp-relative form")
            return [(0x9800 if name == "ldr" else 0x9000) | rt << 8 | self.imm(offop, 0, 1020, 4, "offset")]
        if a.base == 15:
            if name != "ldr":
                raise _Err(f"{name}: only ldr has a PC-relative (literal) form")
            return [0x4800 | rt << 8 | self.imm(offop, 0, 1020, 4, "offset")]
        if immbase is None:
            raise _Err(f"{name} has only the register-offset form [rn, rm] in ARMv6-M")
        base = self.lon(a.base, f"base register in {a.text}")
        return [immbase | self.imm(offop, 0, 31 * scale, scale, "offset") << 6 | base << 3 | rt]

    def i_adr(self, ops):
        self.nops(ops, 2)
        rd = self.lo(ops[0])
        if ops[1].kind != "expr":
            raise _Err("adr takes a label or an absolute address; for a raw PC offset (capstone's "
                       "'adr rX, #off') write add rX, pc, #off")
        return [0xA000 | rd << 8 | self.pcrel(self.val(ops[1].expr), "adr")]

    def _list(self, op, allowed, name):
        if op.kind != "list":
            raise _Err(f"{name}: expected a register list {{...}}, got {op.text!r}")
        bad = sorted(op.regs - allowed)
        if bad:
            ok = "r0-r7" + (", lr" if 14 in allowed else ", pc" if 15 in allowed else "")
            names = ", ".join(_RNAME.get(r, f"r{r}") for r in bad)
            raise _Err(f"{name}: {names} not allowed in the list (ARMv6-M {name} takes {ok})")
        return sum(1 << r for r in op.regs if r < 8)

    def i_push(self, ops):
        self.nops(ops, 1)
        low = self._list(ops[0], set(range(8)) | {14}, "push")
        return [0xB400 | (14 in ops[0].regs) << 8 | low]

    def i_pop(self, ops):
        self.nops(ops, 1)
        low = self._list(ops[0], set(range(8)) | {15}, "pop")
        return [0xBC00 | (15 in ops[0].regs) << 8 | low]

    def i_ldm(self, ops):
        self.nops(ops, 2)
        if ops[0].kind != "reg":
            raise _Err(f"ldm: expected a base register, got {ops[0].text!r}")
        rn = self.lon(ops[0].n, ops[0].text)
        low = self._list(ops[1], set(range(8)), "ldm")
        if rn in ops[1].regs and ops[0].wb:
            raise _Err("ldm rn!, {...} with rn in the list is not encodable in ARMv6-M (write it without '!')")
        if rn not in ops[1].regs and not ops[0].wb:
            raise _Err("ldm rn, {...} without rn in the list always writes back in ARMv6-M; write ldm rn!, {...}")
        return [0xC800 | rn << 8 | low]

    def i_stm(self, ops):
        self.nops(ops, 2)
        if ops[0].kind != "reg":
            raise _Err(f"stm: expected a base register, got {ops[0].text!r}")
        rn = self.lon(ops[0].n, ops[0].text)
        low = self._list(ops[1], set(range(8)), "stm")
        if not ops[0].wb:
            raise _Err("stm always writes back in ARMv6-M; write stm rn!, {...}")
        if rn in ops[1].regs and rn != min(ops[1].regs):
            raise _Err("stm rn!, {...} with rn in the list but not the lowest register stores an UNKNOWN value")
        return [0xC000 | rn << 8 | low]

    def i_b(self, ops):
        self.nops(ops, 1)
        tgt = self.target(ops[0])
        off = tgt - (self.cur.addr + 4)
        if not -2048 <= off <= 2046:
            raise _Err(f"b: target {_hex(tgt)} is {off} bytes from PC (16-bit B reaches -2048..+2046 and "
                       "ARMv6-M has no B.W); use bl (clobbers lr) or ldr rX, =target+1; bx rX")
        return [0xE000 | (off >> 1) & 0x7FF]

    def i_bcc(self, ops):
        self.nops(ops, 1)
        tgt = self.target(ops[0])
        off = tgt - (self.cur.addr + 4)
        if not -256 <= off <= 254:
            raise _Err(f"{self.cur.raw}: target {_hex(tgt)} is {off} bytes from PC (conditional B reaches "
                       "-256..+254); branch over an unconditional b instead")
        return [0xD000 | self.cur.cond << 8 | (off >> 1) & 0xFF]

    def i_bl(self, ops):
        self.nops(ops, 1)
        tgt = self.target(ops[0])
        off = tgt - (self.cur.addr + 4)
        if not -(1 << 24) <= off <= (1 << 24) - 2:
            raise _Err(f"bl: target {_hex(tgt)} is {off} bytes from PC (BL reaches -16 MiB..+16 MiB-2)")
        s = (off >> 24) & 1
        i1, i2 = (off >> 23) & 1, (off >> 22) & 1
        j1, j2 = (i1 ^ 1) ^ s, (i2 ^ 1) ^ s
        return [0xF000 | s << 10 | (off >> 12) & 0x3FF, 0xD000 | j1 << 13 | j2 << 11 | (off >> 1) & 0x7FF]

    def i_bx(self, ops):
        self.nops(ops, 1)
        rm = self.reg(ops[0])
        if rm == 15:
            raise _Err("bx pc would switch to ARM state (fault on ARMv6-M)")
        return [0x4700 | rm << 3]

    def i_blx(self, ops):
        self.nops(ops, 1)
        if ops[0].kind in ("expr", "imm"):
            raise _Err("blx label (immediate) switches to ARM state and does not exist in ARMv6-M; use bl")
        rm = self.reg(ops[0])
        if rm == 15:
            raise _Err("blx pc is UNPREDICTABLE")
        return [0x4780 | rm << 3]

    def _cps(self, ops, base, name):
        self.nops(ops, 1)
        if ops[0].text.lower() != "i":
            raise _Err(f"{name}: ARMv6-M only has {name} i (PRIMASK); there is no FAULTMASK or A flag")
        return [base]

    def i_cpsie(self, ops):
        return self._cps(ops, 0xB662, "cpsie")

    def i_cpsid(self, ops):
        return self._cps(ops, 0xB672, "cpsid")

    def _sysreg(self, op, table, name):
        key = op.text.strip().lower()
        if op.kind != "expr" or key not in table:
            raise _Err(f"{name}: {op.text!r} is not an ARMv6-M special register ({', '.join(sorted(table))})")
        return table[key]

    def i_mrs(self, ops):
        self.nops(ops, 2)
        rd = self.reg(ops[0])
        if rd in (13, 15):
            raise _Err("mrs: rd cannot be sp or pc")
        return [0xF3EF, 0x8000 | rd << 8 | self._sysreg(ops[1], _SYS_MRS, "mrs")]

    def i_msr(self, ops):
        self.nops(ops, 2)
        rn = self.reg(ops[1])
        if rn in (13, 15):
            raise _Err("msr: rn cannot be sp or pc")
        return [0xF380 | rn, 0x8800 | self._sysreg(ops[0], _SYS_MSR, "msr")]


# mnemonic -> (opcode, commutative, name) for the two-operand data-processing group 010000
_DP = {"ands": (0, True, "ands"), "eors": (1, True, "eors"), "adcs": (5, True, "adcs"), "sbcs": (6, False, "sbcs"),
       "rors": (7, False, "rors"), "orrs": (12, True, "orrs"), "bics": (14, False, "bics")}
# mnemonic -> (immediate-form base, register-form opcode, min, max, name)
_SHIFT = {"lsls": (0x0000, 2, 0, 31, "lsls"), "lsrs": (0x0800, 3, 1, 32, "lsrs"), "asrs": (0x1000, 4, 1, 32, "asrs")}
# mnemonic -> (immediate-offset base or None, scale, register-offset base, name)
_LS = {"ldr": (0x6800, 4, 0x5800, "ldr"), "str": (0x6000, 4, 0x5000, "str"), "ldrb": (0x7800, 1, 0x5C00, "ldrb"),
       "strb": (0x7000, 1, 0x5400, "strb"), "ldrh": (0x8800, 2, 0x5A00, "ldrh"), "strh": (0x8000, 2, 0x5200, "strh"),
       "ldrsb": (None, 1, 0x5600, "ldrsb"), "ldrsh": (None, 2, 0x5E00, "ldrsh")}
_TWO_LO = {"sxth": 0xB200, "sxtb": 0xB240, "uxth": 0xB280, "uxtb": 0xB2C0, "rev": 0xBA00, "rev16": 0xBA40,
           "revsh": 0xBAC0}
_HINT = {"nop": 0xBF00, "yield": 0xBF10, "wfe": 0xBF20, "wfi": 0xBF30, "sev": 0xBF40}
_BARRIER = {"dsb": 0x8F4F, "dmb": 0x8F5F, "isb": 0x8F6F}
_IMM8 = {"svc": 0xDF00, "bkpt": 0xBE00, "udf": 0xDE00}


def assemble_listing(source_text, base_address):
    """Assemble ARMv6-M Thumb source at base_address.

    Returns (code bytes, symbols {name: value}, listing [(addr, bytes, line, source text, kind)]) where kind is
    "insn", "data", "pad", "space" or "literal". Raises AsmError."""
    return _Asm(base_address).run(source_text)


def assemble(source_text, base_address):
    """Assemble ARMv6-M Thumb source at base_address. Returns (code bytes, symbols {name: value}).

    symbols holds label addresses and .equ / NAME = constants. Raises AsmError on any problem."""
    code, syms, _ = assemble_listing(source_text, base_address)
    return code, syms


# ---------------------------------------------------------------------------------------------- CLI

def _refuse_data_dir(path):
    here = os.path.dirname(os.path.abspath(__file__))
    data = os.path.normcase(os.path.abspath(os.path.join(here, "..", "data")))
    p = os.path.normcase(os.path.abspath(path))
    if p == data or p.startswith(data + os.sep) or "/data/firmware/" in p.replace("\\", "/"):
        sys.exit("refusing to write into data/ (vendor files stay read-only)")


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Assemble ARMv6-M Thumb source into a raw blob (static; runs nothing).")
    ap.add_argument("src", help="assembly source file")
    ap.add_argument("--base", required=True, type=lambda s: int(s, 0), help="load address of the first byte")
    ap.add_argument("-o", "--out", help="write the raw bytes here")
    ap.add_argument("--list", action="store_true", help="print a listing (with capstone disassembly if installed)")
    ap.add_argument("--syms", action="store_true", help="print the symbol table")
    a = ap.parse_args(argv)
    with open(a.src, encoding="utf-8") as f:
        text = f.read()
    try:
        code, syms, listing = assemble_listing(text, a.base)
    except AsmError as e:
        print(f"{a.src}: {e}", file=sys.stderr)
        return 1
    if a.list:
        md = None
        try:
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
        except ImportError:
            pass
        for addr, b, ln, src, kind in listing:
            dis = ""
            if md is not None and kind == "insn":
                d = list(md.disasm(b, addr))
                dis = "| " + ("; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in d) if d else "?")
            shown = b.hex() if len(b) <= 8 else b[:8].hex() + ".."
            print(f"{addr:08x}  {shown:<18s} {ln:5d}  {src:<48s} {dis}")
    if a.syms:
        for name, v in sorted(syms.items(), key=lambda kv: (kv[1], kv[0])):
            print(f"{v & 0xFFFFFFFF:08x}  {name}")
    print(f"{len(code)} bytes, {_hex(a.base)}..{_hex(a.base + len(code))}", file=sys.stderr)
    if a.out:
        _refuse_data_dir(a.out)
        with open(a.out, "wb") as f:
            f.write(code)
        print(f"wrote {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
