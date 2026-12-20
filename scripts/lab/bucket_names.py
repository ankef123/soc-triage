"""Count bucket files containing literal source names, never extract or run content."""
import collections,json,tarfile,sys
terms=['symantec:ep:'+s+':file' for s in ('risk','security','behavior','agent')]
terms+=['xmlwineventlog:microsoft-windows-sysmon/operational','wineventlog:security','wineventlog:system']
hits=collections.Counter(dict.fromkeys(terms,0))
limit=700000000
with tarfile.open(sys.argv[1],'r|gz') as t:
 for f in t:
  limit-=f.size
  if limit<0: raise ValueError('size')
  if not f.isfile() or '/db/db_' not in f.name: continue
  with t.extractfile(f) as stream:
   found=set()
   tail=b''
   while chunk:=stream.read(1024**2):
    b=tail+chunk.lower()
    found.update(k for k in terms if k.encode() in b)
    tail=b[-128:]
   hits.update(found)
print(json.dumps(hits,indent=2))
