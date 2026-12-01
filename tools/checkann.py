#!/usr/bin/env python3
"""Check that every comment/name address in .ann files lands on an
instruction start or in data (not inside an instruction).

usage: checkann.py REPORT.json BINARY BASE|- FILE.ann...
REPORT.json is the report roundtrip.py writes next to the listing
(OUT.json); BASE is the load address of a raw binary, '-' for a hunk
executable (addresses in the .ann files are then SEG:OFF)."""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from capstone import Cs, CS_ARCH_M68K, CS_MODE_BIG_ENDIAN, CS_MODE_M68K_000  # noqa: E402
from dis68k import Image  # noqa: E402

rep = json.load(open(sys.argv[1]))
hunk = sys.argv[3] == "-"
im = Image.hunk(sys.argv[2]) if hunk else Image.raw(sys.argv[2], int(sys.argv[3], 16))
bases = {int(k): v for k, v in rep.get("seg_bases", {}).items()}
md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_000)
owner = {}
for a in rep["insn_addrs"]:
    seg = im.seg_at(a)
    off = a - seg.base
    i = next(md.disasm(bytes(seg.data[off:off + 10]), a, count=1), None)
    if i is None:
        continue
    for k in range(1, i.size):
        owner[a + k] = a


def addr(tok):
    if ":" in tok:
        s, o = tok.split(":")
        return bases[int(s)] + int(o, 16)
    return int(tok, 16)


bad = 0
for f in sys.argv[4:]:
    inblock = False
    for n, line in enumerate(open(f, encoding="utf-8"), 1):
        st = line.strip()
        if inblock:
            inblock = st != "}"
            continue
        m = re.match(r"([0-9A-Fa-f]+(?::[0-9A-Fa-f]+)?)\s*([=:{])", st)
        if not m:
            continue
        if m.group(2) == "{":
            inblock = True
        a = addr(m.group(1))
        if a in owner:
            print(f"{f}:{n}: {m.group(1)} is inside the instruction at ${owner[a]:X}")
            bad += 1
print("bad:", bad)
