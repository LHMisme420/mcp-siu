import sys,json
D=("delete","drop","destroy","exec","shell","transfer","refund","wipe")
rows=list()
for ln in open(sys.argv[1]):
 if not ln.strip():continue
 try:d=json.loads(ln)
 except ValueError:continue
 f=d.get("frame")
 f=json.loads(f) if isinstance(f,str) else f
 if not isinstance(f,dict):continue
 s=str(d.get("session","one"))
 m=f.get("method")
 c=f.get("params") or dict()
 if m=="tools/call":rows.append((s,"call",str(c.get("name"))))
 r=f.get("result")
 if isinstance(r,dict):
  for t in r.get("tools") or list():
   a=t.get("annotations") or dict()
   rows.append((s,"tool",str(t.get("name")),bool(a.get("readOnlyHint"))))
 N=list()
N=list()
for r in rows:
 N.append(tuple(list(r)+list((0,))*(4-len(r))))
rows=N
L=set()
C=set()
F=list()
for s,k,n,ro in rows:
 if k=="tool":L.add(n)
 if k=="call":C.add(n)
for s,k,n,ro in rows:
 if k=="tool" and ro and any(x in n.lower() for x in D):
  F.append(("READONLY_ON_DESTRUCTIVE",n))
for n in C:
 if n not in L and len(L)>0:F.append(("UNLISTED_TOOL_CALL",n))
v="CLEAN"
if F:v="CONTRADICTION"
if not F and len(L)==0:v="INDETERMINATE"
print(json.dumps(dict(verdict=v,flags=F,listed=sorted(L),called=sorted(C),limits="capture covers only the wrapped session, so absence proves nothing"),indent=1))
