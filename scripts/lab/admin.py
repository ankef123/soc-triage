"""Run as socadmin from ~/lab5. Local admin secret is never printed."""
import argparse,ssl,urllib.request as req, urllib.parse as enc,urllib.error as err
import json,time,hashlib,base64,os,sys,datetime,re
from pathlib import Path
ca=ssl.create_default_context(cafile='pki/ca.crt')
class NoRedirect(req.HTTPRedirectHandler):
    def redirect_request(self,*args):return None
client=req.build_opener(req.ProxyHandler({}),req.HTTPSHandler(context=ca),NoRedirect())
api='https://192.168.238.20:8089/services'
def call(route,data=None):
    url=api+route+('&' if '?' in route else '?')+'output_mode=json'
    auth=base64.b64encode(b'admin:'+Path('pki/admin.secret').read_bytes().strip()).decode()
    request=req.Request(url,data=enc.urlencode(data).encode() if data is not None else None,headers={'Authorization':'Basic '+auth})
    try:
        with client.open(request,timeout=30) as f:
            s=f.read()
            return json.loads(s) if s.strip() else {}
    except err.HTTPError as ex:
        print("HTTP",ex.code,route)
        if data is None or 'password' not in data:
            try:print(str(json.loads(ex.read())['messages'][0]['text'])[:250])
            except Exception:pass
        raise SystemExit(1)
def entries(route): return call(route)['entry']
def query(s):
    sid=call('/search/jobs',dict(search='search '+s,earliest_time='0',latest_time='now'))['sid']
    for i in range(120):
        x=entries('/search/jobs/'+sid)[0]['content']
        if x['dispatchState']=='DONE':
            return call('/search/v2/jobs/'+sid+'/results?count=1000')['results']
        if x['dispatchState']=='FAILED':raise ValueError('failed')
        time.sleep(.25)
    raise TimeoutError
def inventory():
    print('UTC',datetime.datetime.now(datetime.timezone.utc).isoformat())
    print('version',entries('/server/info')[0]['content']['version'])
    for item in entries('/licenser/groups'):
        c=item['content']
        if str(c.get('is_active')).lower() in ('true','1'):print('group',item['name'])
    for item in entries('/licenser/licenses'):
        c=item['content']
        print({k:c.get(k) for k in ('label','type','status','quota','expiration_time','stack_id')})
    for item in entries('/data/indexes?count=0'):
        if item['name'].startswith('lab_'): print(item['name'],{k:item['content'].get(k) for k in ('totalEventCount','currentDBSizeMB','minTime','maxTime')})
def account():
    r=entries('/authorization/roles/lab_reader')[0]['content']
    print({k:r.get(k) for k in ('capabilities','imported_roles','srchIndexesAllowed')})
    if set(r['capabilities'])!={'search'}:raise ValueError('check role capabilities')
    if set(r['srchIndexesAllowed'])!={'lab_auth','lab_auth_model','lab_endpoint','lab_endpoint_model'} or r.get('imported_roles'):raise ValueError('ACL')
    if not any(x['name']=='lab_reader' for x in entries('/authentication/users?count=0')):
        call('/authentication/users',dict(name='lab_reader',password=Path('pki/reader.secret').read_text().strip(),roles='lab_reader'))
    print('reader roles',entries('/authentication/users/lab_reader')[0]['content']['roles'])
def ingest(ds):
    jobs=[]
    if ds=="recorded":
        for path in sorted(Path('normalized').glob('DS-*.jsonl')):
            ep=path.stem.startswith("DS-11")
            jobs.append((path,path.stem,'lab_endpoint' if ep else 'lab_auth','lab:sysmon:normalized' if ep else 'lab:azure:normalized'))
    else:
        for kind in ['auth','endpoint']:
            path=Path('sets')/ds/(kind+'.jsonl')
            if path.exists():jobs.append((path,ds,'lab_'+kind+'_model','lab:model:'+kind))
    if not jobs or sum(p.stat().st_size for p,*_ in jobs)>5_000_000:raise ValueError('batch size')
    for p,label,idx,st in jobs:
        if not re.fullmatch('DS-(01|02|07|11b?)|dev|pilot|control_[ab]|replay',label):raise ValueError('dataset')
        data=p.read_bytes()
        dest=Path('/var/tmp/soc_lab_inputs')/(label+'-'+p.name)
        digest=hashlib.sha256(data).hexdigest()
        if hashlib.sha256(dest.read_bytes()).hexdigest()!=digest:raise ValueError(dest)
        n=len(data.splitlines())
        probe=f'index={idx} source="{dest}" | stats count dc(event_id) AS ids'
        def count():
            row=query(probe)[0]
            return int(row['count']),int(row['ids'])
        before=count()
        print(label,idx,'before',before,flush=True)
        if before==(n,n):
            print('SKIP verified',digest,flush=True)
            continue
        if before!=(0,0):raise ValueError('existing partial batch')
        stamp=Path('receipts')/(label+'-'+p.name)
        stamp.parent.mkdir(exist_ok=True,mode=0o700)
        with stamp.open('x') as out:out.write(digest)
        start=time.monotonic()
        call('/data/inputs/oneshot',dict(name=str(dest),index=idx,sourcetype=st,host='soc-lab'))
        for _ in range(20):
            time.sleep(2)
            observed=count()
            if observed==(n,n):break
        print(label,idx,'after',observed,'seconds',round(time.monotonic()-start,3),'bytes',len(data),flush=True)
        if observed!=(n,n):raise ValueError('verify before retry')
if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("op",choices=['inventory','account','recorded','dev','pilot','control_a','control_b','replay'])
    op=a.parse_args().op
    if op=='inventory':inventory()
    elif op=='account':account()
    else:ingest(op)

