import tarfile, pathlib, hashlib, json, collections, sys
p=pathlib.Path(sys.argv[1])
with p.open("rb") as f: sha=hashlib.file_digest(f,"sha256").hexdigest()
with p.open("rb") as f: md5=hashlib.file_digest(f,"md5").hexdigest()
out=dict(size=p.stat().st_size,sha256=sha,md5_legacy=md5,files=0,expanded=0,unsafe=0)
names=set()
dirs=collections.Counter()
with tarfile.open(p,"r|gz") as t:
 for m in t:
  path=pathlib.PurePosixPath(m.name)
  if path.is_absolute() or ".." in path.parts or ":" in m.name or "\\" in m.name or not(m.isfile() or m.isdir()) or (m.isfile() and m.name in names): out["unsafe"]+=1
  names.add(m.name)
  if m.isfile():
   out['files']+=1
   out['expanded']+=m.size
   dirs["/".join(path.parts[:2])]+=1
   if out['expanded']>1500000000 or len(names)>20000: raise ValueError("archive limit")
out.update(roots=dict(dirs.most_common(10)),matches_current=sha=="bc7519b649a61564d83c435a10cc8652c89aad3614d6053d0ace653861a4bd92",matches_legacy=md5=="d7ccca99a01cff070dff3c139cdc10eb")
print(json.dumps(out,indent=2))
