#!/usr/bin/env python3
"""
dis68k - re-assemblable 68000 disassembler for Amiga binaries.

* Loads either AmigaDOS hunk executables (relocations give exact pointers)
  or raw absolute binaries loaded at a fixed address.
* Recursive-descent code discovery from entry points (+ optional hints).
* Emits vasm (Motorola syntax) source with labels, hardware register,
  CIA, exception vector and library LVO annotations.
* The caller verifies the output by reassembling it and comparing bytes;
  any instruction Capstone renders in a form vasm encodes differently is
  emitted as dc.w with the disassembly in a comment (see --force-dcw).

Symbol/hint file (JSON):
{
  "entries":  ["5D900", ...],          # extra code entry points (hex vaddr)
  "data":     ["5DC2A", ...],          # addresses to force as data
  "names":    {"5D900": "Start", ...}, # label names
  "comments": {"5D900": "text", ...},  # end-of-line comments
  "blocks":   {"5D900": "multi\\nline header", ...}
}
For hunk files addresses may be given as "seg:off" (hex), e.g. "0:1C".
"""
import argparse
import json
import re
import struct
import sys

from capstone import Cs, CS_ARCH_M68K, CS_MODE_BIG_ENDIAN, CS_MODE_M68K_000

sys.path.insert(0, __import__("os").path.dirname(__file__))
import amigahw  # noqa: E402

HEXTOK = re.compile(r"(#)?(-)?\$([0-9a-f]+)(\.[wl])?(\((?:pc|a[0-7]|sp)[^)]*\))?")


def copper_desc(w1, w2):
    if w1 & 1:
        vp, hp = w1 >> 8, w1 & 0xFE
        kind = "SKIP" if w2 & 1 else "WAIT"
        if w1 == 0xFFFF and w2 == 0xFFFE:
            return "end of copper list (wait for impossible position)"
        return f"{kind} line ${vp:02X} hpos ${hp:02X}" + ("" if (w2 & 0xFFFE) == 0xFFFE else f" mask ${w2:04X}")
    reg = amigahw.CUSTOM.get(w1 & 0x1FE)
    if reg is None:
        return f"MOVE to ${w1:03X} (no register: harmless no-op)"
    return f"{reg} := ${w2:04X}"


class Seg:
    def __init__(self, sid, kind, base, data, alloc, relocs=None):
        self.id, self.kind, self.base = sid, kind, base
        self.data = bytearray(data)
        self.alloc = max(alloc, len(data))
        self.relocs = relocs or {}  # offset -> target vaddr

    @property
    def end(self):
        return self.base + self.alloc


class Image:
    def __init__(self):
        self.segs = []
        self.mode = "raw"

    @classmethod
    def raw(cls, path, base):
        im = cls()
        d = open(path, "rb").read()
        im.segs.append(Seg(0, "CODE", base, d, len(d)))
        return im

    @classmethod
    def hunk(cls, path):
        from amitools.binfmt.BinFmt import BinFmt
        bi = BinFmt().load_image(path)
        im = cls()
        im.mode = "hunk"
        base = 0x100000
        segs = bi.get_segments()
        bases = {}
        for s in segs:
            bases[s.id] = base
            base = (base + s.size + 0x1000 + 0xFFF) & ~0xFFF
        for s in segs:
            data = bytes(s.data or b"")
            relocs = {}
            for t in s.get_reloc_to_segs():
                for r in s.get_reloc(t).get_relocs():
                    off = r.get_offset()
                    add = struct.unpack(">l", data[off:off + 4])[0]
                    relocs[off] = bases[t.id] + add
            buf = bytearray(data)
            for off, tgt in relocs.items():
                buf[off:off + 4] = struct.pack(">L", tgt & 0xFFFFFFFF)
            im.segs.append(Seg(s.id, s.get_type_name(), bases[s.id], buf, s.size, relocs))
        return im

    def seg_at(self, a):
        for s in self.segs:
            if s.base <= a < s.end or (a == s.end):
                return s
        return None

    def in_image(self, a):
        return any(s.base <= a <= s.end for s in self.segs)

    def data_seg_at(self, a):
        for s in self.segs:
            if s.base <= a < s.base + len(s.data):
                return s
        return None


FLOW_END = {"rts", "rte", "rtr", "jmp", "bra", "illegal", "bra.b", "bra.w", "bra.s"}


class Disasm:
    def __init__(self, image, syms):
        self.im = image
        self.md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_000)
        self.syms = syms
        self.insns = {}        # addr -> (size, mnem, ops, bytes)
        self.owner = {}        # every byte addr in code -> insn start
        self.labels = {}       # addr -> kind ('sub','lbl','dat','ptr')
        self.comments = {}     # addr -> list[str]
        self.conflicts = []
        self.force_dcw = set()
        self.libvars = {}      # vaddr -> library name
        self.data_force = set(self._addr(a) for a in syms.get("data", []))
        self.noref = set(self._addr(a) for a in syms.get("noref", []))
        self.formats = [(self._addr(a), self._addr(b), k) for a, b, k in syms.get("formats", [])]
        self.jtables = {}
        self.rawranges = [(self._addr(a), self._addr(b)) for a, b in syms.get("raw", [])]

    # ---------------------------------------------------------------
    def _addr(self, s):
        if isinstance(s, int):
            return s
        if ":" in s:
            sid, off = s.split(":")
            seg = [x for x in self.im.segs if x.id == int(sid)][0]
            return seg.base + int(off, 16)
        return int(s, 16)

    def label(self, a, kind):
        prio = {"sub": 3, "lbl": 2, "dat": 1, "ptr": 1}
        if a not in self.labels or prio[kind] > prio[self.labels[a]]:
            self.labels[a] = kind

    def name(self, a):
        if not hasattr(self, "_namecache"):
            self._namecache = {self._addr(k): v for k, v in self.syms.get("names", {}).items()}
        if a in self._namecache:
            return self._namecache[a]
        if a in self.libvars:
            nm = amigahw.LIBBASE_NAME.get(self.libvars[a], "LibBase")
            same = sorted(x for x, l in self.libvars.items() if l == self.libvars[a])
            return nm if len(same) == 1 else f"{nm}_{same.index(a)}"
        kind = self.labels.get(a, "dat")
        return f"{kind}_{self._short(a)}"

    def _short(self, a):
        if self.im.mode == "hunk":
            s = self.im.seg_at(a)
            return f"{s.id}_{a - s.base:04X}"
        return f"{a:05X}"

    # ---------------------------------------------------------------
    def decode(self, a):
        s = self.im.data_seg_at(a)
        if s is None or s.kind == "BSS":
            return None
        off = a - s.base
        chunk = bytes(s.data[off:off + 10])
        for i in self.md.disasm(chunk, a, count=1):
            if i.size + off > len(s.data) or i.mnemonic.startswith("dc."):
                return None
            return i
        return None

    def run(self):
        work = []
        for e in self.syms.get("entries", []):
            work.append(self._addr(e))
        if not work:
            work.append(self.im.segs[0].base)
        for w in work:
            self.label(w, "sub")
        for k in self.syms.get("names", {}):
            self.label(self._addr(k), "lbl")
        seen = set()
        while work:
            a = work.pop()
            while True:
                if a in seen or a in self.data_force:
                    break
                if a & 1:
                    self.conflicts.append((a, "odd code address"))
                    break
                if a in self.owner and self.owner[a] != a:
                    self.conflicts.append((a, f"jump into middle of insn at {self.owner[a]:X}"))
                    break
                i = self.decode(a)
                if i is None:
                    self.conflicts.append((a, "undecodable"))
                    break
                # overlap check
                if any((a + k) in self.owner for k in range(1, i.size)):
                    self.conflicts.append((a, "overlaps existing code"))
                    break
                seen.add(a)
                self.insns[a] = (i.size, i.mnemonic, i.op_str, bytes(i.bytes))
                for k in range(i.size):
                    self.owner[a + k] = a
                m = i.mnemonic
                tgt = self.flow_target(i)
                if tgt is not None:
                    if m.startswith("bsr") or m.startswith("jsr"):
                        self.label(tgt, "sub")
                    else:
                        self.label(tgt, "lbl")
                    if self.im.data_seg_at(tgt):
                        work.append(tgt)
                self.collect_refs(i)
                for sw in self.switch_entries(i):
                    work.append(sw)
                base_m = m.split(".")[0]
                if base_m in ("rts", "rte", "rtr", "jmp", "bra", "illegal"):
                    break
                a += i.size
        if self.syms.get("speculate", True):
            self.speculate()
        for b in sorted(set(self.syms.get("_switch", []))):
            sg = self.im.data_seg_at(b - 4)
            if sg and (b - 4) not in self.owner:
                raw4 = bytes(sg.data[b - 4 - sg.base:b - sg.base])
                self.formats.append((b - 4, b, "l"))
                txt = raw4.decode("latin1")
                v = int.from_bytes(raw4, "big")
                desc = f"case '{txt}'" if all(32 <= c < 127 for c in raw4) else f"case {v if v < 0x80000000 else v - 0x100000000}"
                self.comments.setdefault(b - 4, []).append(f"switch {desc}:")
                self.comments.setdefault(b, []).append(f"-> code for {desc}")
        for k, lib in self.syms.get("libs", {}).items():
            self.libvars[self._addr(k)] = lib
            self.label(self._addr(k), "dat")
        self.annotate()
        if self.syms.get("cstyle"):
            import cstyle
            names = self.syms.setdefault("names", {})
            have = {self._addr(k) for k in names}
            for a, n in cstyle.stub_names(self).items():
                if a not in have:
                    names[a] = n
            if hasattr(self, "_namecache"):
                del self._namecache
            manual = {self._addr(k) for k in self.syms.get("comments", {})}
            for a, c in cstyle.c_comments(self).items():
                if a not in manual:
                    self.comments.setdefault(a, []).insert(0, c)

    def trial(self, start, limit=3000):
        """Speculatively trace code from start without committing. Returns set of insn addrs or None."""
        work, seen, zeroish, n = [start], {}, 0, 0
        while work:
            a = work.pop()
            while True:
                if a in seen or a in self.insns:
                    break
                if a & 1 or a in self.data_force:
                    return None
                if a in self.owner:
                    return None
                i = self.decode(a)
                if i is None:
                    return None
                if any((a + k) in self.owner for k in range(i.size)):
                    return None
                seen[a] = i.size
                n += 1
                if n > limit:
                    return None
                if i.bytes[:2] == b"\0\0" or i.mnemonic.startswith("ori.b"):
                    zeroish += 1
                    if self.im.mode == "raw" and i.size >= 4:
                        pv = struct.unpack(">L", bytes(i.bytes[:4]))[0]
                        if self.im.data_seg_at(pv):
                            return None  # looks like a pointer table, not code
                m = i.mnemonic.split(".")[0]
                if m == "illegal":
                    return None
                t = self.flow_target(i)
                if t is not None and self.im.data_seg_at(t):
                    work.append(t)
                work.extend(self.switch_entries(i))
                if m in ("rts", "rte", "rtr", "jmp", "bra"):
                    break
                a += i.size
        # reject overlapping speculative instructions
        own = {}
        for a, sz in seen.items():
            for k in range(sz):
                if a + k in own:
                    return None
                own[a + k] = a
        if not seen or zeroish * 5 > len(seen):
            return None
        return set(seen)

    def speculate(self):
        """Find code reachable only through pointers/jump tables by trial-decoding gaps."""
        found = []
        changed = True
        while changed:
            changed = False
            imm_c, ptr_c, gap_c = [], [], []
            # immediate addresses stored by code (state-machine / callback pointers)
            for a, (sz, m, ops, raw) in list(self.insns.items()):
                if m.startswith("move.l") or m.startswith("lea") or m.startswith("pea"):
                    mt = HEXTOK.match(ops)
                    if mt and (mt.group(1) or m.startswith(("lea", "pea"))) and not mt.group(5):
                        v = int(mt.group(3), 16)
                        if self.im.mode == "hunk":
                            sg = self.im.seg_at(a)
                            if not any((a - sg.base + k) in sg.relocs for k in range(2, sz - 3, 2)):
                                continue
                        if m.startswith("move.l") and not (v & 1) and self.im.data_seg_at(v) and v not in self.owner:
                            imm_c.append(v)
            # longword pointers anywhere in data that land on an even, uncovered address
            for s in self.im.segs:
                if s.kind == "BSS":
                    continue
                for off in range(0, len(s.data) - 3, 2):
                    a = s.base + off
                    if a in self.owner or self.in_raw(a):
                        continue
                    if self.im.mode == "hunk":
                        if off not in s.relocs:
                            continue
                        v = s.relocs[off]
                    else:
                        v = struct.unpack(">L", s.data[off:off + 4])[0]
                    if not (v & 1) and self.im.data_seg_at(v) and v not in self.owner:
                        ptr_c.append(v)
            # starts of gaps that immediately follow code
            for a, (sz, m, ops, raw) in self.insns.items():
                nxt = a + sz
                if nxt not in self.owner and self.im.data_seg_at(nxt) and m.split(".")[0] in ("rts", "rte", "jmp", "bra"):
                    s = self.im.data_seg_at(nxt)
                    if s.kind == "CODE":
                        gap_c.append(nxt)
            # function prologues (compiled C): CODE hunk starts and labels on link/movem
            pro_c = []
            for sg in self.im.segs:
                if sg.kind != "CODE" or not sg.data:
                    continue
                for a2 in [sg.base] + [x for x in self.labels if sg.base <= x < sg.base + len(sg.data)]:
                    if a2 in self.owner or (a2 & 1):
                        continue
                    w0 = int.from_bytes(sg.data[a2 - sg.base:a2 - sg.base + 2], "big")
                    if w0 in (0x4E56, 0x4E55, 0x48E7) or a2 == sg.base:
                        pro_c.append(a2)
            cands = sorted(set(imm_c)) + sorted(set(pro_c)) + sorted(set(gap_c)) + sorted(set(ptr_c))
            for c in cands:
                if c in self.owner or self.in_raw(c):
                    continue
                s = self.im.data_seg_at(c)
                off = c - s.base
                head = s.data[off:off + 6]
                if all(0x20 <= b < 0x7F for b in head) or head[:4] == b"\0\0\0\0":
                    continue
                t = self.trial(c)
                if t:
                    found.append(c)
                    self.syms.setdefault("entries", []).append(f"{c:X}" if self.im.mode == "raw" else c)
                    self._commit(c)
                    self.syms.setdefault("_spec", []).append(c)
                    changed = True
        return found

    def _commit(self, start):
        work = [start]
        self.label(start, "sub")
        while work:
            a = work.pop()
            while a not in self.insns:
                i = self.decode(a)
                self.insns[a] = (i.size, i.mnemonic, i.op_str, bytes(i.bytes))
                for k in range(i.size):
                    self.owner[a + k] = a
                t = self.flow_target(i)
                m = i.mnemonic.split(".")[0]
                if t is not None:
                    self.label(t, "sub" if m in ("bsr", "jsr") else "lbl")
                    if self.im.data_seg_at(t):
                        work.append(t)
                self.collect_refs(i)
                work.extend(self.switch_entries(i))
                if m in ("rts", "rte", "rtr", "jmp", "bra"):
                    break
                a += i.size

    def flow_target(self, i):
        m = i.mnemonic.split(".")[0]
        if m in ("bra", "bsr") or (m.startswith("b") and m not in ("btst", "bchg", "bclr", "bset")) or m.startswith("db"):
            toks = HEXTOK.findall(i.op_str)
            if toks:
                return int(toks[-1][2], 16)
        if m in ("jmp", "jsr"):
            mt = HEXTOK.match(i.op_str)
            if mt and not mt.group(2):
                ea = mt.group(5)
                v = int(mt.group(3), 16)
                if ea is None or ea == "(pc)":
                    if self.im.in_image(v):
                        return v
        return None

    def addr_tokens(self, i):
        """Yield (match, value) for tokens in op_str that are addresses inside the image."""
        if i.address in self.noref:
            return
        relvals = set()
        if self.im.mode == "hunk":
            s = self.im.seg_at(i.address)
            off = i.address - s.base
            for k in range(2, i.size - 3, 2):
                if off + k in s.relocs:
                    relvals.add(s.relocs[off + k])
        for mt in HEXTOK.finditer(i.op_str):
            imm, neg, hx, sz, ea = mt.groups()
            if neg:
                continue
            v = int(hx, 16)
            if ea and ea.startswith("(pc"):
                if self.im.in_image(v):
                    yield mt, v
                continue
            if ea:  # displacement off an address register
                continue
            if self.im.mode == "hunk":
                if v in relvals:
                    yield mt, v
                elif not imm and not sz and self.im.in_image(v):   # branch target
                    yield mt, v
            else:
                if self.im.in_image(v):
                    yield mt, v

    def switch_entries(self, i):
        """Lattice C switch: 'jmp d(pc,Dn.l)' followed by a table of
        (case value.l, bra.w target) pairs. Returns the bra addresses."""
        out = []
        if not (i.mnemonic.startswith("jmp") and "(pc," in i.op_str):
            return out
        jt = self.word_table(i)
        if jt:
            return [t for _, t in jt[1]]
        p = i.address + i.size
        s = self.im.data_seg_at(p)
        while s and p + 8 <= s.base + len(s.data):
            w = int.from_bytes(s.data[p + 4 - s.base:p + 6 - s.base], "big")
            if w != 0x6000:
                break
            out.append(p + 4)
            p += 8
        return out

    def word_table(self, i):
        """Green Hills C switch: 'move.w T(pc,Dn.w),Dn / jmp T(pc,Dn.w)'
        with a table of word offsets from T. The table ends where the
        first case code begins. Returns (T, [(entry addr, target)])."""
        mt = re.match(r"\$([0-9a-f]+)\(pc, d[0-7]\.w\)$", i.op_str)
        if not mt:
            return None
        t = int(mt.group(1), 16)
        sg = self.im.data_seg_at(t)
        if not sg or sg.kind != "CODE":
            return None
        ents = []
        lim = sg.base + len(sg.data)
        p = t
        while p + 2 <= lim and p < lim:
            if ents and p >= min(x for _, x in ents):
                break
            off = int.from_bytes(sg.data[p - sg.base:p + 2 - sg.base], "big")
            if off >= 0x8000:
                off -= 0x10000
            tg = t + off
            if off <= 0 or tg & 1 or tg >= lim:
                break
            ents.append((p, tg))
            p += 2
        return (t, ents) if ents else None

    def collect_refs(self, i):
        jt = self.word_table(i) if i.mnemonic.startswith("jmp") else None
        if jt and jt[0] not in self.jtables:
            t, ents = jt
            self.jtables[t] = ents
            self.formats.append((t, t + 2 * len(ents), "jt"))
            self.label(t, "dat")
            for k, (p, tg) in enumerate(ents):
                self.label(tg, "lbl")
                self.comments.setdefault(tg, []).append(f"switch case {k}")
        if jt:
            return
        for sw in self.switch_entries(i):
            self.syms.setdefault("_switch", []).append(sw)
            self.label(sw, "lbl")
        m = i.mnemonic.split(".")[0]
        for mt, v in self.addr_tokens(i):
            if v not in self.labels:
                self.label(v, "dat")
        # interrupt vector installs: move.l #handler,$6c
        if m == "move" and i.op_str.startswith("#"):
            parts = i.op_str.split(", ")
            if len(parts) == 2:
                dst = HEXTOK.match(parts[1])
                src = HEXTOK.match(parts[0])
                if dst and src and not dst.group(5):
                    if 0x60 <= int(dst.group(3), 16) <= 0xBC:
                        tgt = int(src.group(3), 16)
                        if self.im.data_seg_at(tgt):
                            self.syms.setdefault("_auto_entries", []).append(tgt)

    # ---------------------------------------------------------------
    def annotate(self):
        """Linear pass over code to add hardware / LVO comments."""
        a6lib = None
        hwbase = {}
        pending_lib = None
        last_a1 = None
        prev_end = None
        for a in sorted(self.insns):
            size, m, ops, raw = self.insns[a]
            if a != prev_end:
                a6lib, hwbase, pending_lib, last_a1 = None, {}, None, None
            prev_end = a + size
            notes = []
            mb = m.split(".")[0]
            # single-bit tests on hardware registers
            bm = re.match(r"#\$([0-9a-f]+), \(?\$([0-9a-f]+)\)?(?:\.l)?$", ops)
            if mb in ("btst", "bset", "bclr", "bchg") and bm:
                bn = amigahw.bit_name(int(bm.group(2), 16), int(bm.group(1), 16))
                if bn:
                    notes.append(f"bit {int(bm.group(1), 16)} = {bn}")
            # hardware absolute addresses
            for mt in HEXTOK.finditer(ops):
                imm, neg, hx, sz, ea = mt.groups()
                if imm or neg or ea:
                    continue
                v = int(hx, 16)
                n = amigahw.hw_name(v) if (v >= 0xBF0000 or v < 0x100) else None
                if mb == "pea" and v < 0x100 and self.syms.get("cstyle"):
                    n = None   # compiled C: pea ($N).w just pushes a constant
                if v == 0xDFF000 and mb in ("lea", "movea"):
                    n = "custom chip base"
                if n:
                    notes.append(n)
            # base-register relative custom accesses
            for mt in re.finditer(r"(-?\$[0-9a-f]+)?\((a[0-6])\)", ops):
                reg = mt.group(2)
                if reg in hwbase:
                    disp = int(mt.group(1).replace("$", "0x"), 16) if mt.group(1) else 0
                    n = amigahw.hw_name(hwbase[reg] + disp)
                    if n:
                        notes.append(n)
            # track lea $dff000,aN
            mm = re.match(r"(?:#)?\$([0-9a-f]+)(?:\.l)?, (a[0-6])$", ops)
            dst = ops.split(", ")[-1] if ", " in ops else None
            if mb in ("lea", "movea", "move") and mm and int(mm.group(1), 16) in (0xDFF000, 0xBFE001, 0xBFD000):
                hwbase[mm.group(2)] = int(mm.group(1), 16)
            elif dst in hwbase and mb not in ("cmp", "cmpa", "tst", "btst"):
                hwbase.pop(dst, None)
            # library tracking
            if mb == "movea" and dst == "a6":
                src = ops.split(", ")[0]
                if src in ("$4.l", "$4.w", "($4).w"):
                    a6lib = "exec.library"
                else:
                    sm = HEXTOK.fullmatch(src)
                    if sm and not sm.group(5):
                        a6lib = self.libvars.get(int(sm.group(3), 16))
                    else:
                        a6lib = None
            elif dst == "a6" and mb not in ("cmp", "cmpa", "tst"):
                a6lib = None
            if mb == "lea" and dst == "a1":
                sm = HEXTOK.match(ops)
                last_a1 = int(sm.group(3), 16) if sm and not sm.group(5) else (int(sm.group(3), 16) if sm and sm.group(5) == "(pc)" else None)
            if mb == "jsr":
                jm = re.fullmatch(r"-\$([0-9a-f]+)\(a6\)", ops)
                if jm:
                    off = int(jm.group(1), 16)
                    n = amigahw.lvo_name(a6lib, off)
                    notes.append(n if n else f"LVO -{off} ({a6lib or 'unknown lib'})")
                    if a6lib == "exec.library" and off in (0x198, 0x228) and last_a1 is not None:
                        pending_lib = self.read_cstr(last_a1)
                        if pending_lib:
                            notes.append(f'"{pending_lib}"')
                    else:
                        pending_lib = pending_lib if off in (0x198, 0x228) else None
                    if a6lib == "exec.library" and off == 0x228 and last_a1 is None:
                        pass
            if mb == "move" and ops.startswith("d0, ") and pending_lib:
                sm = HEXTOK.fullmatch(ops[4:])
                if sm and not sm.group(5):
                    v = int(sm.group(3), 16)
                    if self.im.in_image(v):
                        self.libvars[v] = pending_lib
                        self.label(v, "dat")
                pending_lib = None
            if notes:
                self.comments.setdefault(a, []).extend(notes)
        for c in self.syms.get("_spec", []):
            self.comments.setdefault(self._addr(c) if isinstance(c, str) else c, []).append("entry found via pointer/gap scan")
        for k, v in self.syms.get("comments", {}).items():
            a = self._addr(k)
            autos = self.comments.get(a, [])
            low = v.lower()
            keep = []
            for n in autos:
                if n in ("ExecBase pointer", "entry found via pointer/gap scan"):
                    continue                      # the manual comment covers it
                if "->" in n and n.split("->", 1)[1].split()[0].lower() in low:
                    continue                      # library call already named
                if n.split()[0].lower() in low:
                    continue                      # register already named
                if n.startswith('"') and n.strip('"').lower() in low:
                    continue
                keep.append(n)
            self.comments[a] = [v] + keep

    def read_cstr(self, a):
        s = self.im.data_seg_at(a)
        if not s:
            return None
        off = a - s.base
        end = s.data.find(b"\0", off)
        if end < 0 or end - off > 64:
            return None
        try:
            return s.data[off:end].decode("ascii")
        except UnicodeDecodeError:
            return None

    # ---------------------------------------------------------------
    def fmt_ops(self, a, ops, i_size):
        class _I:
            pass
        ii = _I()
        ii.address, ii.op_str, ii.size = a, ops, i_size
        reps = []
        for mt, v in self.addr_tokens(ii):
            imm, neg, hx, sz, ea = mt.groups()
            lab = self.ref(v)
            txt = ("#" if imm else "") + lab + (ea if ea else "")
            reps.append((mt.start(), mt.end(), txt))
        out = ops
        for s, e, t in sorted(reps, reverse=True):
            out = out[:s] + t + out[e:]
        # absolute addresses outside the image -> (addr).w/.l motorola form
        out = re.sub(r"(?<![#\-\w$])\$([0-9a-f]+)\.([wl])", r"($\1).\2", out)
        return out.replace(", ", ",")

    def ref(self, v):
        if v not in self.labels:
            self.label(v, "dat")
        return self.name(v)

    @staticmethod
    def fix_mnem(m, ops=""):
        m = {"lea.l": "lea", "pea.l": "pea"}.get(m, m)
        b = m.split(".")[0]
        if b in ("btst", "bset", "bclr", "bchg"):
            # Capstone gets the implied size wrong: Dn destination is .l, memory is .b
            dst = ops.split(",")[-1].strip()
            m = b + (".l" if re.fullmatch(r"d[0-7]", dst) else ".b")
        return m

    # ---------------------------------------------------------------
    def emit(self, out, title):
        import io
        buf = io.StringIO()
        self._emit(buf, title)
        for ln in buf.getvalue().split("\n"):
            if ln.startswith("\t") and "\tequ\t" not in ln:
                parts = ln[1:].split("\t", 1)
                if len(parts) == 2:
                    head, rest = parts
                    cm = ""
                    if "\t; " in rest:
                        rest, cm = rest.split("\t; ", 1)
                    ln = (" " * 8 + head.ljust(8) + rest.strip()).rstrip()
                    if cm:
                        ln = ln.ljust(48) + "; " + cm
                else:
                    ln = " " * 8 + ln[1:].strip()
            elif "\tequ\t" in ln:
                ln = ln.expandtabs(8)
            out.write(ln + "\n")

    def _emit(self, out, title):
        w = out.write
        w(f"; {title}\n; Generated by dis68k (Capstone + vasm round-trip verified)\n")
        w(";\n; Assemble: vasmm68k_mot -m68000 -no-opt " + ("-Fhunkexe -nosym" if self.im.mode == "hunk" else "-Fbin") + "\n\n")
        # pointer pass for raw images: longwords in data pointing at known labels
        dataptr = {}
        for s in self.im.segs:
            for off in range(0, len(s.data) - 3, 2):
                a = s.base + off
                if self.im.mode == "hunk":
                    if off in s.relocs:
                        dataptr[a] = s.relocs[off]
                else:
                    if a in self.owner:
                        continue
                    if any((a + k) in self.owner for k in range(4)):
                        continue
                    v = struct.unpack(">L", s.data[off:off + 4])[0]
                    if v in self.labels and v in self.insns and not (v & 1):
                        dataptr[a] = v
            if self.im.mode == "raw":
                # runs of >=3 consecutive longwords that all point into the image -> pointer tables
                lo, hi = s.base, s.base + len(s.data)
                off = 0
                while off + 4 <= len(s.data):
                    run = 0
                    while off + 4 * (run + 1) <= len(s.data):
                        a2 = s.base + off + 4 * run
                        if any((a2 + k) in self.owner for k in range(4)):
                            break
                        v = struct.unpack(">L", s.data[off + 4 * run:off + 4 * run + 4])[0]
                        if not (lo <= v < hi):
                            break
                        run += 1
                    if run >= 3:
                        for r in range(run):
                            a2 = s.base + off + 4 * r
                            dataptr[a2] = struct.unpack(">L", s.data[off + 4 * r:off + 4 * r + 4])[0]
                        off += 4 * run
                    else:
                        off += 2
        for a in [x for x in dataptr if self.in_raw(x)]:
            del dataptr[a]
        for a, v in dataptr.items():
            self.ref(v)
        if self.im.mode == "raw":
            w(f"\torg\t${self.im.segs[0].base:X}\n\n")
        for s in self.im.segs:
            if self.im.mode == "hunk":
                kind = {"CODE": "CODE", "DATA": "DATA", "BSS": "BSS"}[s.kind]
                w(f"\n\tsection\thunk{s.id:02d},{kind}\n\n")
            self.emit_seg(s, w, dataptr)
        w("\n\tend\n")

    def emit_label(self, a, w):
        if a in self.labels:
            blk = None
            for k, v in self.syms.get("blocks", {}).items():
                if self._addr(k) == a:
                    blk = v
            if blk:
                w("\n" + "".join(f"; {ln}\n" for ln in blk.split("\n")))
            elif self.labels[a] == "sub":
                w(";" + "-" * 70 + "\n")
            loc = f"${a:05X}" if self.im.mode == "raw" else f"hunk {self._short(a).replace('_', ' +$', 1)}"
            w(f"{self.name(a)}:".ljust(48) + f"; {loc}\n")

    def emit_seg(self, s, w, dataptr):
        a = s.base
        end_data = s.base + len(s.data)
        databuf = []

        def flush():
            if databuf:
                start = databuf[0][0]
                bs = bytes(b for _, b in databuf)
                self.emit_data(start, bs, w)
                databuf.clear()

        while a < end_data:
            if a in self.labels:
                flush()
                self.emit_label(a, w)
            if a in self.insns:
                flush()
                size, m, ops, raw = self.insns[a]
                # labels inside the instruction
                for k in range(1, size):
                    if a + k in self.labels:
                        w(f"{self.name(a + k)}\tequ\t*+{k}\n")
                cm = self.comments.get(a)
                if getattr(self, "show_addrs", False):
                    cm = [f"{a:05X}"] + (cm or [])
                if a in self.force_dcw:
                    words = ",".join(f"${raw[k]:02X}{raw[k+1]:02X}" for k in range(0, size, 2))
                    line = f"\tdc.w\t{words}"
                    cm = [f"{m} {ops}"] + (cm or [])
                else:
                    fo = self.fmt_ops(a, ops, size)
                    if m == "moveq":
                        mq = re.match(r"#\$([0-9a-f]+),(d[0-7])", fo)
                        if mq and int(mq.group(1), 16) >= 0x80:
                            fo = f"#-${0x100 - int(mq.group(1), 16):x},{mq.group(2)}"
                    line = f"\t{self.fix_mnem(m, ops)}\t{fo}"
                if cm:
                    line = line + "\t; " + " | ".join(cm)
                w(line + "\n")
                a += size
                continue
            if a in dataptr:
                flush()
                v = dataptr[a]
                off = a - s.base
                cm = self.comments.get(a)
                tail = ("\t; " + " | ".join(cm)) if cm else ""
                if a & 1:
                    w(f"\tdc.b\t{','.join('$%02X' % b for b in s.data[off:off+4])}{tail}\n")
                else:
                    w(f"\tdc.l\t{self.ref(v)}{tail}\n")
                for k in range(1, 4):
                    if a + k in self.labels:
                        w(f"{self.name(a + k)}\tequ\t*-{4 - k}\n")
                a += 4
                continue
            databuf.append((a, s.data[a - s.base]))
            a += 1
        flush()
        if s.alloc > len(s.data):
            # BSS area / uninitialised tail
            a = end_data
            for la in sorted(x for x in self.labels if end_data <= x < s.end):
                if la > a:
                    w(f"\tds.b\t{la - a}\n")
                    a = la
                self.emit_label(la, w)
            if s.end > a:
                w(f"\tds.b\t{s.end - a}\n")
        if s.end in self.labels and self.im.mode == "hunk":
            self.emit_label(s.end, w)

    def fmt_at(self, a):
        for st, en, kind in self.formats:
            if st <= a < en:
                return st, en, kind
        return None

    def in_raw(self, a):
        return any(st <= a < en for st, en in self.rawranges)

    def emit_data(self, start, bs, w):
        n = len(bs)
        cuts = {0, n}
        for k in range(1, n):
            a = start + k
            if a in self.labels or a in self.comments:
                cuts.add(k)
        for st, en, kind in self.formats:
            for edge in (st, en):
                if start < edge < start + n:
                    cuts.add(edge - start)
        cuts = sorted(cuts)
        for ci in range(len(cuts) - 1):
            i, j = cuts[ci], cuts[ci + 1]
            a = start + i
            if a in self.labels and i:
                self.emit_label(a, w)
            seg = bs[i:j]
            cm = self.comments.get(a)
            f = self.fmt_at(a)
            buf = []
            if f and f[2] == "copper":
                self.emit_copper(a, seg, f[0], buf)
            elif f and f[2] == "jt" and not (len(seg) & 1) and not ((a - f[0]) & 1):
                ents = dict(self.jtables.get(f[0], []))
                for k in range(0, len(seg), 2):
                    tg = ents.get(a + k)
                    n = (a + k - f[0]) // 2
                    buf.append(f"\tdc.w\t{self.name(tg)}-{self.name(f[0])}\t; case {n}\n")
            elif f and f[2] in ("w", "l") and len(seg) % (2 if f[2] == "w" else 4) == 0 and not (a & 1):
                self.emit_words(a, seg, 2 if f[2] == "w" else 4, buf)
            else:
                self.emit_run(a, seg, buf.append)
            if cm and buf:
                first = buf[0].rstrip("\n")
                if "\t; " in first:
                    first = first.replace("\t; ", "\t; " + " | ".join(cm) + " | ", 1)
                else:
                    first = first + "\t; " + " | ".join(cm)
                buf[0] = first + "\n"
            for ln in buf:
                w(ln)

    def emit_words(self, a, seg, size, out):
        per = 8 if size == 2 else 4
        vals = [int.from_bytes(seg[k:k + size], "big") for k in range(0, len(seg), size)]
        for k in range(0, len(vals), per):
            row = vals[k:k + per]
            fmt = "$%04X" if size == 2 else "$%08X"
            out.append(f"\tdc.{'w' if size == 2 else 'l'}\t" + ",".join(fmt % v for v in row) + "\n")

    def emit_copper(self, a, seg, rstart, out):
        k = 0
        n = len(seg)
        if (a - rstart) & 1:
            self.emit_run(a, seg, out.append)
            return
        while k < n:
            pos = (a + k - rstart) % 4
            if pos == 0 and n - k >= 4:
                w1 = int.from_bytes(seg[k:k + 2], "big")
                w2 = int.from_bytes(seg[k + 2:k + 4], "big")
                out.append(f"\tdc.w\t${w1:04X},${w2:04X}\t; {copper_desc(w1, w2)}\n")
                k += 4
            elif pos == 0:
                w1 = int.from_bytes(seg[k:k + 2], "big")
                desc = copper_desc(w1, 0).split(" := ")[0] if not (w1 & 1) else "WAIT/SKIP first word"
                out.append(f"\tdc.w\t${w1:04X}\t; {desc}\n")
                k += 2
            else:
                w2 = int.from_bytes(seg[k:k + 2], "big")
                out.append(f"\tdc.w\t${w2:04X}\n")
                k += 2

    def emit_run(self, a, seg, w):
        k = 0
        n = len(seg)
        while k < n:
            # printable string?
            m = k
            while m < n and (0x20 <= seg[m] < 0x7F):
                m += 1
            if m - k >= 6 or (m - k >= 3 and m < n and seg[m] == 0):
                txt = seg[k:m].decode("ascii").replace("'", "''")
                if m < n and seg[m] == 0:
                    w(f"\tdc.b\t'{txt}',0\n")
                    m += 1
                else:
                    w(f"\tdc.b\t'{txt}'\n")
                k = m
                continue
            # binary row up to 16 bytes, stop before a string run
            e = k
            while e < n and e - k < 16:
                r = e
                while r < n and 0x20 <= seg[r] < 0x7F:
                    r += 1
                if r - e >= 6:
                    break
                e += 1
            if e == k:
                e = k + 1
            w("\tdc.b\t" + ",".join(f"${b:02X}" for b in seg[k:e]) + "\n")
            k = e


def load_ann(path, syms):
    """Merge a human-friendly annotation file into the symbol dict.

    Syntax (one item per line, '#' starts a file comment):
      ADDR = Name            label name
      ADDR : text            end-of-line comment on the instruction/data at ADDR
      ADDR {                 block comment printed above ADDR's label,
      ...text lines...       up to a line containing only '}'
      }
      entry ADDR / data ADDR extra code entry point / force data
      format START END kind  emit data in [START,END) as copper | w | l
      raw START END          opaque data: no pointer/code detection inside
      noref ADDR             immediates in the instruction at ADDR are plain numbers
      lib ADDR name          the long at ADDR holds the base of library 'name'
      cstyle                 compiled C: name glue stubs, add pseudo-C comments
      var FUNC OFF name      cstyle: call the frame slot OFF(a6) of function FUNC
                             'name' (OFF hex, -X for locals, +8.. for arguments)
    ADDR is hex (raw image vaddr) or SEG:OFF for hunk files (SEG is the
    decimal hunk number as shown in the listing, OFF is hex).
    """
    names = syms.setdefault("names", {})
    comments = syms.setdefault("comments", {})
    blocks = syms.setdefault("blocks", {})
    block_addr, block_lines = None, []
    for raw in open(path, encoding="utf-8"):
        line = raw.rstrip("\n")
        if block_addr is not None:
            if line.strip() == "}":
                text = "\n".join(block_lines)
                blocks[block_addr] = (blocks[block_addr] + "\n\n" + text) if block_addr in blocks else text
                block_addr, block_lines = None, []
            else:
                block_lines.append(line)
            continue
        st = line.strip()
        if not st or st.startswith("#"):
            continue
        m = re.match(r"(format|raw)\s+([0-9A-Fa-f:]+)\s+([0-9A-Fa-f:]+)\s*(\w*)$", st)
        if m:
            if m.group(1) == "format":
                syms.setdefault("formats", []).append([m.group(2).upper(), m.group(3).upper(), m.group(4)])
            else:
                syms.setdefault("raw", []).append([m.group(2).upper(), m.group(3).upper()])
            continue
        if st == "cstyle":
            syms["cstyle"] = True
            continue
        m = re.match(r"var\s+([0-9A-Fa-f:]+)\s+([-+]?[0-9A-Fa-f]+)\s+(\S+)$", st)
        if m:
            syms.setdefault("vars", {}).setdefault(m.group(1).upper(), {})[int(m.group(2), 16)] = m.group(3)
            continue
        m = re.match(r"lib\s+([0-9A-Fa-f:]+)\s+(\S+)$", st)
        if m:
            syms.setdefault("libs", {})[m.group(1).upper()] = m.group(2)
            continue
        m = re.match(r"(entry|data|noref)\s+([0-9A-Fa-f:]+)$", st)
        if m:
            key = {"entry": "entries", "data": "data", "noref": "noref"}[m.group(1)]
            syms.setdefault(key, []).append(m.group(2).upper())
            continue
        m = re.match(r"([0-9A-Fa-f]+(?::[0-9A-Fa-f]+)?)\s*([=:{])\s*(.*)$", st)
        if not m:
            raise SystemExit(f"{path}: cannot parse: {line}")
        addr, op, rest = m.group(1).upper(), m.group(2), m.group(3)
        if op == "=":
            names[addr] = rest.strip()
        elif op == ":":
            comments[addr] = (comments[addr] + " | " + rest) if addr in comments else rest
        else:
            block_addr, block_lines = addr, ([rest] if rest else [])
    if block_addr is not None:
        raise SystemExit(f"{path}: unterminated block at {block_addr}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--base", help="raw binary load address (hex)")
    ap.add_argument("--syms", help="JSON hints/symbols file")
    ap.add_argument("--force-dcw", help="comma list of hex addrs to emit as dc.w", default="")
    ap.add_argument("--title", default=None)
    ap.add_argument("--report", help="write JSON report of coverage/conflicts")
    ap.add_argument("--ann", action="append", default=[], help="annotation file(s) (.ann)")
    ap.add_argument("--addrs", action="store_true", help="prefix code comments with addresses (work view)")
    args = ap.parse_args()
    syms = json.load(open(args.syms)) if args.syms else {}
    for af in args.ann:
        load_ann(af, syms)
    im = Image.raw(args.file, int(args.base, 16)) if args.base else Image.hunk(args.file)
    d = Disasm(im, syms)
    d.run()
    # second round: auto-discovered interrupt handlers
    auto = syms.pop("_auto_entries", [])
    if auto:
        base_entry = f"{im.segs[0].base:X}" if im.mode == "raw" else "0:0"
        syms["entries"] = list(syms.get("entries") or [])
        if not any(isinstance(e, str) and e.upper() == base_entry for e in syms["entries"]):
            syms["entries"].insert(0, base_entry)
        syms["entries"] = list(syms["entries"]) + [f"{x:X}" for x in auto]
        d = Disasm(im, syms)
        d.run()
        syms.pop("_auto_entries", None)
    d.force_dcw = set(int(x, 16) for x in args.force_dcw.split(",") if x)
    d.show_addrs = args.addrs
    with open(args.out, "w") as f:
        d.emit(f, args.title or args.file)
    code_bytes = sum(v[0] for v in d.insns.values())
    total = sum(len(s.data) for s in im.segs)
    rep = {"code_bytes": code_bytes, "total_bytes": total, "insns": len(d.insns),
           "labels": len(d.labels), "conflicts": [(f"{a:X}", r) for a, r in d.conflicts],
           "insn_addrs": sorted(d.insns), "mode": im.mode,
           "seg_bases": {s.id: s.base for s in im.segs}}
    if args.report:
        json.dump(rep, open(args.report, "w"))
    print(f"{args.file}: {len(d.insns)} insns, {code_bytes}/{total} bytes code, "
          f"{len(d.labels)} labels, {len(d.conflicts)} conflicts")


if __name__ == "__main__":
    main()
