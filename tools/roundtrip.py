#!/usr/bin/env python3
"""Disassemble -> reassemble with vasm -> compare, iterating until byte-identical.

Instructions that vasm encodes differently from the original (Capstone
syntax quirks, alternative encodings) are re-emitted as dc.w with the
disassembly kept in a comment, so the final source always rebuilds the
exact original bytes.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from dis68k import Image  # noqa: E402

VASM = os.path.expanduser("~/work/src/vasm/vasmm68k_mot")


def assemble(src, out, hunk):
    fmt = ["-Fhunkexe", "-nosym"] if hunk else ["-Fbin"]
    r = subprocess.run([VASM, "-m68000", "-no-opt", "-quiet", *fmt, "-o", out, src],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def images_equal(orig, rebuilt, base):
    if base is not None:
        a = Image.raw(orig, base)
        b = Image.raw(rebuilt, base)
    else:
        a = Image.hunk(orig)
        b = Image.hunk(rebuilt)
    # vasm drops empty sections: compare only non-empty ones, relocs as (rank, offset)
    def norm(img):
        segs = [s for s in img.segs if s.alloc > 0]
        def loc(v):
            for r, s in enumerate(segs):
                if s.base <= v <= s.end:
                    return (r, v - s.base)
            return ("?", v)
        return segs, loc
    sa_list, loca = norm(a)
    sb_list, locb = norm(b)
    diffs = []
    if len(sa_list) != len(sb_list):
        return [("segcount", len(sa_list), len(sb_list))], a
    for sa, sb in zip(sa_list, sb_list):
        if sa.alloc != sb.alloc:
            diffs.append(("segsize", sa.id, sa.alloc, sb.alloc))
            continue
        ra = {o: loca(v) for o, v in sa.relocs.items()}
        rb = {o: locb(v) for o, v in sb.relocs.items()}
        da = bytearray(sa.data + bytes(sa.alloc - len(sa.data)))
        db = bytearray(sb.data + bytes(sb.alloc - len(sb.data)))
        for o in ra:
            da[o:o + 4] = b"RRRR"
        for o in rb:
            db[o:o + 4] = b"RRRR"
        for k in range(len(da)):
            if da[k] != db[k]:
                diffs.append(("byte", sa.base + k))
        for o in set(ra) | set(rb):
            if ra.get(o) != rb.get(o):
                diffs.append(("reloc", sa.base + o))
    return diffs, a


def main():
    f, out, title = sys.argv[1], sys.argv[2], sys.argv[3]
    base = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] != "-" else None
    syms = sys.argv[5] if len(sys.argv) > 5 else None
    hunk = base is None
    force = set()
    for it in range(12):
        cmd = [sys.executable, os.path.join(HERE, "dis68k.py"), f, "-o", out, "--title", title,
               "--report", out + ".json", "--force-dcw", ",".join(f"{x:X}" for x in sorted(force))]
        if base:
            cmd += ["--base", base]
        if syms:
            for sf in syms.split(","):
                cmd += ["--ann", sf] if sf.endswith(".ann") else ["--syms", sf]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            print(r.stderr)
            sys.exit(1)
        print(r.stdout.strip())
        rep = json.load(open(out + ".json"))
        insns = rep["insn_addrs"]
        binout = out + ".bin"
        rc, msg = assemble(out, binout, hunk)
        if rc:
            # map assembler error lines to instructions
            bad = set()
            lines = open(out).read().split("\n")
            import re
            for m in re.finditer(r"line (\d+) of", msg):
                ln = lines[int(m.group(1)) - 1]
                bad.add(int(m.group(1)))
            # find address for those lines by re-scanning: instructions are in order
            addr_of_line = map_lines(lines, insns, rep)
            new = {addr_of_line[l] for l in bad if l in addr_of_line} - force
            if not new:
                print(msg[:3000])
                sys.exit(1)
            print(f"  iteration {it}: {len(new)} lines rejected by vasm -> dc.w")
            force |= new
            continue
        diffs, img = images_equal(f, binout, int(base, 16) if base else None)
        if not diffs:
            print(f"  ROUND-TRIP OK (byte-identical), {len(force)} insns kept as dc.w")
            return
        new = set()
        import bisect
        for d in diffs:
            if d[0] in ("byte", "reloc"):
                k = bisect.bisect_right(insns, d[1]) - 1
                if k >= 0:
                    new.add(insns[k])
        new -= force
        if not new:
            print("  unresolved diffs:", diffs[:20])
            sys.exit(1)
        print(f"  iteration {it}: {len(diffs)} differing bytes -> {len(new)} insns to dc.w")
        force |= new
    sys.exit(1)


def map_lines(lines, insns, rep):
    """Map source line numbers (1-based) of instruction lines to addresses, in order."""
    res = {}
    k = 0
    for n, ln in enumerate(lines, 1):
        tok = ln.split()[0] if ln.strip() else ""
        if ln.startswith(" ") and tok not in ("dc.b", "dc.w", "dc.l", "ds.b", "org", "section", "end") \
                and not tok.startswith(";"):
            if k < len(insns):
                res[n] = insns[k]
                k += 1
        elif tok == "dc.w" and "; " in ln and k < len(insns):
            # forced dc.w instruction line
            res[n] = insns[k]
            k += 1
    return res


if __name__ == "__main__":
    main()
