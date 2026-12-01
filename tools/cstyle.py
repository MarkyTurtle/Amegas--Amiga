"""Helpers for compiled-C Amiga programs (Lattice/Aztec/Green Hills style).

* stub_names(): name amiga.lib-style glue routines ("_OpenWindow") after
  the library call they wrap.
* c_comments(): mechanical pseudo-C comments for compiler idioms - stack
  frames, argument pushes, calls with their argument lists, results,
  loads/stores of arguments/locals/globals and simple arithmetic.
Manual annotations always take priority over these.
"""
import re

import amigahw

HEX = re.compile(r"^#?-?\$[0-9a-f]+$")
COND = {"beq": "==", "bne": "!=", "bgt": ">", "bge": ">=", "blt": "<", "ble": "<=",
        "bhi": "> (unsigned)", "bcc": ">= (unsigned)", "bhs": ">= (unsigned)",
        "bcs": "< (unsigned)", "blo": "< (unsigned)", "bls": "<= (unsigned)",
        "bmi": "< 0", "bpl": ">= 0"}


def _num(tok):
    m = re.match(r"^#(-)?\$([0-9a-f]+)$", tok)
    if not m:
        return None
    v = int(m.group(2), 16)
    return -v if m.group(1) else v


def _split_ops(ops):
    """Split operands on commas that are not inside parentheses."""
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


class Renderer:
    def __init__(self, d, fp, vars=None):
        self.d = d
        self.vars = vars or {}
        self.fp = fp  # frame pointer register, e.g. "a5", or None

    def string_at(self, a):
        s = self.d.read_cstr(a)
        if s and len(s) >= 2 and all(32 <= ord(c) < 127 for c in s):
            return '"' + (s if len(s) <= 40 else s[:37] + '...') + '"'
        return None

    def addr_of(self, tok):
        """'&label' or a quoted string for a pea/immediate address operand."""
        m = re.fullmatch(r"\(\$([0-9a-f]+)\)\.[wl]", tok.strip())
        if m and not self.d.im.in_image(int(m.group(1), 16)):
            return str(int(m.group(1), 16))   # pea ($N).w pushes the constant N
        m = re.fullmatch(r"#?\$([0-9a-f]+)(\.[wl])?|\$([0-9a-f]+)\(pc\)", tok.strip())
        if m:
            v = int(m.group(1) or m.group(3), 16)
            if m.group(2) and not self.d.im.in_image(v):
                return str(v) if v < 10000 else f"${v:X}"   # pea ($N).w pushes N
            if self.d.im.in_image(v):
                st = self.string_at(v)
                if st:
                    return st
                return "&" + (self.d.name(v) if v in self.d.labels else f"${v:X}")
        m = re.fullmatch(r"\(([ad][0-7])\)", tok.strip())
        if m:
            return m.group(1)              # pea (a2) pushes the value of a2
        return "&" + self.op(tok)

    def op(self, tok):
        tok = tok.strip()
        m = re.fullmatch(r"(#)?\$([0-9a-f]+)(\.[wl])?", tok)
        if m and self.d.im.in_image(int(m.group(2), 16)) and int(m.group(2), 16) in self.d.labels:
            nm = self.d.name(int(m.group(2), 16))
            return ("&" + nm) if m.group(1) else nm
        if m and self.d.im.in_image(int(m.group(2), 16)):
            v = int(m.group(2), 16)
            return ("&" if m.group(1) else "") + f"${v:X}"
        m = re.fullmatch(r"\$([0-9a-f]+)\(pc, *([ad][0-7])\.[wl]\)", tok)
        if m:
            v = int(m.group(1), 16)
            nm = self.d.name(v) if v in self.d.labels else f"${v:X}"
            return f"{nm}[{m.group(2)}]"
        m = re.fullmatch(r"\$([0-9a-f]+)\(pc\)", tok)
        if m and int(m.group(1), 16) in self.d.labels:
            return self.d.name(int(m.group(1), 16))
        if self.fp:
            m = re.fullmatch(r"(-)?\$([0-9a-f]+)\(" + self.fp + r"\)", tok)
            if m:
                off = int(m.group(2), 16)
                so = -off if m.group(1) else off
                if so in self.vars:
                    return self.vars[so]
                if not m.group(1) and (so - 2) in self.vars and so % 4 == 2:
                    return self.vars[so - 2] + " (low word)"
                if not m.group(1) and (so - 3) in self.vars and so % 4 == 3:
                    return self.vars[so - 3] + " (low byte)"
                if m.group(1):
                    return f"local_{off:X}"
                if off >= 8 and off % 4 == 0:
                    return f"arg{(off - 8) // 4 + 1}"
                if off >= 8:
                    return f"arg{(off - 8) // 4 + 1}+{(off - 8) % 4}"
            if tok == f"({self.fp})":
                return "saved frame"
        n = _num(tok)
        if n is not None:
            return str(n) if -10000 < n < 10000 else (f"${n:X}" if n >= 0 else f"-${-n:X}")
        m = re.fullmatch(r"\(([ad][0-7]|sp)\)", tok)
        if m:
            return f"*{m.group(1)}"
        m = re.fullmatch(r"(-)?\$([0-9a-f]+)\(([ad][0-7])\)", tok)
        if m:
            sign = "-" if m.group(1) else "+"
            return f"{m.group(3)}[{sign}${int(m.group(2), 16):X}]"
        m = re.fullmatch(r"\(([ad][0-7])\)\+", tok)
        if m:
            return f"*{m.group(1)}++"
        m = re.fullmatch(r"-\(([ad][0-7])\)", tok)
        if m:
            return f"*--{m.group(1)}"
        return tok


def frame_reg(d, start, end):
    for a in sorted(x for x in d.insns if start <= x < end):
        size, m, ops, raw = d.insns[a]
        if m.startswith("link"):
            return ops.split(",")[0].strip()
        if m.startswith("rts"):
            break
    return None


def functions(d):
    """(start, end) of every 'sub' label, in address order."""
    subs = sorted(a for a, k in d.labels.items() if k == "sub" and a in d.insns)
    out = []
    for i, s in enumerate(subs):
        e = subs[i + 1] if i + 1 < len(subs) else s + 0x100000
        seg = d.im.seg_at(s)
        e = min(e, seg.base + len(seg.data))
        out.append((s, e))
    return out


def stub_names(d):
    """Glue routines: <= 8 instructions ending in rts, one known LVO call."""
    names = {}
    for s, e in functions(d):
        calls = []
        n = 0
        a = s
        ended = False
        while a in d.insns and n < 9:
            size, m, ops, raw = d.insns[a]
            n += 1
            if m.startswith("jsr") or m.startswith("jmp"):
                for c in d.comments.get(a, []):
                    if "->" in c:
                        calls.append(c.split("->", 1)[1].split()[0])
            if m.startswith("rts") or m.startswith("jmp"):
                ended = True
                break
            if m.split(".")[0] in ("bra", "beq", "bne", "bsr") or m.startswith("b") and m[1:3] in ("eq", "ne", "pl", "mi"):
                break
            a += size
        if len(calls) == 1 and ended:
            names[s] = "_" + calls[0]
    return names


def c_comments(d):
    out = {}
    for s, e in functions(d):
        fp = frame_reg(d, s, e)
        allvars = {d._addr(k): v for k, v in (d.syms.get("vars") or {}).items()}
        R = Renderer(d, fp, allvars.get(s))
        pushes = []          # (addr, text) since the last call
        last_call = None     # (addr, name) of the previous instruction if it was a call
        addrs = sorted(x for x in d.insns if s <= x < e)
        first = True
        regs = {}
        for idx, a in enumerate(addrs):
            size, m, ops, raw = d.insns[a]
            mb = m.split(".")[0]
            ol = _split_ops(ops)
            c = None
            if a in d.labels and a != s:
                pushes = []
                regs = {}
            # track simple register values for argument display
            if ol and re.fullmatch(r"[ad][0-7]", ol[-1]) and not (mb == "move" and ol[-1] == "-(a7)"):
                dst = ol[-1]
                if mb == "moveq":
                    v = _num(ol[0]) or 0
                    regs[dst] = str(v - 0x100 if v >= 0x80 else v)
                elif mb in ("move", "movea") and len(ol) == 2 and not re.fullmatch(r"[ad][0-7]", ol[0]):
                    regs[dst] = R.op(ol[0])
                elif mb == "lea" and len(ol) == 2:
                    regs[dst] = R.addr_of(ol[0])
                else:
                    regs.pop(dst, None)
            if mb == "link":
                n = _num(ol[1]) or 0
                if n >= 0x8000:
                    n -= 0x10000
                n = -n
                c = f"function entry: {n} bytes of locals" if n else "function entry (no locals)"
            elif mb == "unlk":
                c = "function exit: drop the locals"
            elif mb == "movem" and len(ol) == 2 and ol[1] == "-(a7)":
                c = "save registers" if idx <= 2 else f"push {ol[0]}"
            elif mb == "movem" and len(ol) == 2 and ol[0] == "(a7)+":
                c = "restore registers"
            elif mb == "movem" and len(ol) == 2 and re.fullmatch(r"\$[0-9a-f]+\(a7\)", ol[0]):
                c = f"{ol[1]} = arguments from the stack"
            elif (mb == "move" and ol[-1] == "-(a7)") or mb == "pea":
                if mb == "pea":
                    src = R.addr_of(ol[0])
                else:
                    src = regs.get(ol[0], R.op(ol[0])) if re.fullmatch(r"[ad][0-7]", ol[0]) else R.op(ol[0])
                    if ol[0].startswith("#"):
                        st = R.addr_of(ol[0]) if R.d.im.in_image(abs(_num(ol[0]) or 0)) else None
                        if st:
                            src = st
                pushes.append((a, src))
                c = f"push {src}"
            elif mb == "clr" and ol[0] == "-(a7)":
                pushes.append((a, "0"))
                c = "push 0"
            elif mb in ("jsr", "bsr"):
                target = ol[0]
                lvo = [x for x in d.comments.get(a, []) if "->" in x]
                if lvo:
                    c = None   # the LVO note says it all
                else:
                    args = [t for _, t in reversed(pushes)]
                    if re.fullmatch(r"\([ad][0-7]\)", target):
                        c = f"call the routine at {target[1:-1]}" + (f"({', '.join(args)})" if args else "")
                    else:
                        c = f"{R.op(target)}({', '.join(args)})"
                    for k, (pa, _) in enumerate(reversed(pushes)):
                        out.setdefault(pa, f"argument {k + 1}")
                last_call = target
                pushes = []
                regs = {}
                if c:
                    out[a] = c
                first = False
                continue
            elif mb in ("addq", "lea", "adda") and ol[-1] == "a7" and last_call is not None:
                out[a] = "pop the arguments"
                continue
            elif mb in ("addq", "lea", "adda") and ol[-1] == "a7":
                t = ol[0].split("(")[0].lstrip("#")
                n = int(t[1:], 16) if t.startswith("$") else None
                out[a] = f"drop {n} bytes of arguments" if n else "adjust the stack"
                continue
            elif mb == "move" and len(ol) == 2 and re.fullmatch(r"\$[0-9a-f]+\(pc, *d[0-7]\.w\)", ol[0]) \
                    and ol[1] == ol[0].split(",")[1].strip()[:2]:
                c = f"{ol[1]} = offset of case {ol[1]} in the jump table"
            elif mb == "move" and len(ol) == 2 and ol[0] == "d0" and last_call is not None:
                c = f"{R.op(ol[1])} = result"
            elif mb in ("move", "movea") and len(ol) == 2:
                c = f"{R.op(ol[1])} = {R.op(ol[0])}"
            elif mb == "moveq":
                v = _num(ol[0]) or 0
                if v >= 0x80:
                    v -= 0x100
                c = f"{ol[1]} = {v}"
            elif mb == "clr":
                c = f"{R.op(ol[0])} = 0"
            elif mb == "tst":
                c = f"test {R.op(ol[0])}"
            elif mb in ("cmp", "cmpi", "cmpa"):
                c = f"compare {R.op(ol[1])} with {R.op(ol[0])}"
            elif mb in ("add", "addq", "addi", "adda"):
                c = f"{R.op(ol[1])} += {R.op(ol[0])}"
            elif mb in ("sub", "suba") and len(ol) == 2 and ol[0] == ol[1]:
                c = f"{ol[1]} = 0"
            elif mb in ("sub", "subq", "subi", "suba"):
                c = f"{R.op(ol[1])} -= {R.op(ol[0])}"
            elif mb in ("and", "andi"):
                c = f"{R.op(ol[1])} &= {R.op(ol[0])}"
            elif mb in ("or", "ori"):
                c = f"{R.op(ol[1])} |= {R.op(ol[0])}"
            elif mb in ("eor", "eori"):
                c = f"{R.op(ol[1])} ^= {R.op(ol[0])}"
            elif mb in ("lsl", "asl") and len(ol) == 2:
                c = f"{R.op(ol[1])} <<= {R.op(ol[0])}"
            elif mb in ("lsr", "asr") and len(ol) == 2:
                c = f"{R.op(ol[1])} >>= {R.op(ol[0])}"
            elif mb in ("lsl", "asl", "lsr", "asr") and len(ol) == 1:
                c = f"{R.op(ol[0])} {'<<' if mb[1] == 's' and mb[2] == 'l' else '>>'}= 1"
            elif mb in ("muls", "mulu"):
                c = f"{R.op(ol[1])} *= {R.op(ol[0])}" + (" (unsigned)" if mb == "mulu" else "")
            elif mb in ("divs", "divu"):
                c = f"{R.op(ol[1])} /= {R.op(ol[0])} (remainder in the high word)"
            elif mb == "neg":
                c = f"{R.op(ol[0])} = -{R.op(ol[0])}"
            elif mb == "not":
                c = f"{R.op(ol[0])} = ~{R.op(ol[0])}"
            elif mb == "ext":
                c = f"sign-extend {ol[0]}"
            elif mb == "swap":
                c = f"swap the halves of {ol[0]}"
            elif mb == "exg":
                c = f"swap {ol[0]} and {ol[1]}"
            elif mb in ("btst", "bset", "bclr", "bchg"):
                verb = {"btst": "test", "bset": "set", "bclr": "clear", "bchg": "flip"}[mb]
                c = f"{verb} bit {R.op(ol[0])} of {R.op(ol[1])}"
            elif mb == "lea":
                c = f"{ol[1]} = &{R.op(ol[0])}"
            elif mb in COND:
                c = f"if {COND[mb]} goto {R.op(ol[0])}"
            elif mb == "jmp" and "(pc," in ops.replace(" ", ""):
                c = "switch: jump to the code for this case"
            elif mb in ("bra", "jmp"):
                c = f"goto {R.op(ol[0])}"
            elif mb.startswith("db"):
                c = f"loop to {R.op(ol[1])} while {ol[0]} counts down"
            elif mb.startswith("s") and mb[1:] in [k[1:] for k in COND] + ["eq", "ne", "t", "f"]:
                c = f"{ol[0]} = condition ? $FF : 0"
            last_call = None
            first = False
            if c:
                out[a] = c
    return out
