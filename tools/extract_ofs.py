import struct,sys,os
d=open(sys.argv[1],'rb').read(); out=sys.argv[2]
def blk(n): return d[n*512:(n+1)*512]
def L(n): return struct.unpack('>128L',blk(n))
bad=[]
def safe(nm):
    s=nm.decode('latin1')
    return s.replace('\xa0','_NBSP_') if s.strip('\xa0')=='' else s
def extract(h,path):
    x=L(h); size=x[-47]; data=bytearray(); db=x[4]; seq=1
    while db:
        y=L(db); b=blk(db)
        if y[0]!=8 or y[1]!=h or y[2]!=seq or sum(y)&0xffffffff: bad.append((path,db,seq))
        data+=b[24:24+y[3]]; db=y[4]; seq+=1
    if len(data)!=size: bad.append((path,'size',len(data),size))
    open(path,'wb').write(data[:size])
def walk(n,p):
    for h in L(n)[6:78]:
        while h and h<1760:
            b=blk(h); x=L(h); nm=safe(b[433:433+b[432]]); q=os.path.join(p,nm)
            if x[127]==2: os.makedirs(q,exist_ok=True); walk(h,q)
            else: extract(h,q)
            h=x[-4]
os.makedirs(out,exist_ok=True); walk(880,out)
open(os.path.join(out,'..','bootblock.bin'),'wb').write(d[:1024])
print('problems:',bad)
r=L(880); print('orig root checksum ok:', sum(r)&0xffffffff==0)
