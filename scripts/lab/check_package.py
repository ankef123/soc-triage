import sys,tarfile,posixpath,hashlib
from pathlib import Path
src=Path(sys.argv[1])
with src.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
if digest!='5f53ecf10e4d9f2912aed209b0d3301de6e2fde80f6245dbf6b767c41b36a75a': raise ValueError('checksum')
count=total=links=0
with tarfile.open(src,'r|gz') as archive:
    for m in archive:
        if not (m.name=="splunk" or m.name.startswith("splunk/")) or ".." in m.name.split('/') or m.isdev():raise ValueError(m.name)
        if m.issym() or m.islnk():
            dest=posixpath.normpath(posixpath.join(posixpath.dirname(m.name) if m.issym() else "",m.linkname))
            if not dest.startswith("splunk/"):raise ValueError((m.name,dest))
            links+=1
        count+=1
        total+=m.size
        if total>12*1024**3:raise ValueError('budget')
print(digest,count,total,links)

