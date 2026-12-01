import json,sys
r=json.load(open(sys.argv[1])); d=open(sys.argv[2],'rb').read(); base=int(sys.argv[3],16)
from capstone import *
md=Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN|CS_MODE_M68K_000)
code=set()
for a in r['insn_addrs']:
    i=next(md.disasm(d[a-base:a-base+10],a,count=1)); code.update(range(a,a+i.size))
a=base
while a<base+len(d):
    if a not in code:
        s=a
        while a<base+len(d) and a not in code: a+=1
        if a-s>=int(sys.argv[4]) if len(sys.argv)>4 else 8: print(f"{s:05X} {a-s:6d}  {d[s-base:s-base+20].hex()}")
    else: a+=1
