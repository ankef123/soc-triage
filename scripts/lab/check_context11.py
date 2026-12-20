"""Read back one episode via Splunk, as lab_reader. Run in ~/lab5 with sudo timestamp."""
from context11 import snapshot,publish,TABLES
from pathlib import Path
import admin,hashlib,base64,json,time,sys,csv
def call(route,data=None):
    if not route.startswith(('/search/','NS/lab_reader/soc_lab/search/')):raise ValueError("unexpected route")
    ssl=admin.ssl
    req=admin.req
    client=req.build_opener(req.ProxyHandler({}),req.HTTPSHandler(context=ssl.create_default_context(cafile='pki/ca.crt')),admin.NoRedirect())
    auth=base64.b64encode(b'lab_reader:'+Path('pki/reader.secret').read_bytes().strip()).decode()
    url=admin.api+route+('&' if '?' in route else '?')+'output_mode=json'
    r=req.Request(url,data=admin.enc.urlencode(data).encode() if data else None,headers={'Authorization':'Basic '+auth})
    with client.open(r,timeout=15) as f:return json.load(f)
def read():
    sid=call("NS/lab_reader/soc_lab/search/jobs",{"search":"| inputlookup strict=true lab11_scope.csv | table dataset_id namespace category available_at cutoff fact"})["sid"]
    for _ in range(60):
        s=call('/search/jobs/'+sid)['entry'][0]['content']
        if s['dispatchState']=='FAILED':raise ValueError(s.get("messages"))
        if s['dispatchState']=='DONE':
            data=call('/search/v2/jobs/'+sid+'/results?count=100')['results']
            if int(s['resultCount'])!=len(data):raise ValueError("pagination")
            return sid,data
        time.sleep(.2)
    raise TimeoutError
def main():
    seen=set()
    try:
        for ds in ["dev11","pilot11"]:
            folder=Path("sets")/ds
            checksum=hashlib.sha256((folder/"manifest.json").read_bytes()).hexdigest()
            with (folder/"lookups/source_coverage.csv").open() as f:
                episodes=[r['namespace'] for r in csv.DictReader(f)]
            covered=set()
            for ns in episodes:
                rows=snapshot(folder,ds,ns,checksum)
                tables=set(r[2] for r in rows)
                if not tables-covered:continue
                publish(rows)
                sid,data=read()
                keys="dataset_id namespace category available_at cutoff fact".split()
                if sorted([[r[k] for k in keys] for r in data])!=sorted(rows):raise ValueError("scope/readback mismatch")
                covered.update(tables)
                print(json.dumps(dict(sid=sid,dataset=ds,rows=len(data),categories=sorted(tables),exact=True)))
            if covered!=set(TABLES):raise ValueError("tables missing")
            seen.update(covered)
    finally:
        publish([])
        sid,data=read()
        if data:raise ValueError("residual")
        print(json.dumps(dict(sid=sid,cleared=True)))
if __name__=="__main__":main()
