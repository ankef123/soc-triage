"""Run as socadmin from ~/lab5. Local admin secret is never printed."""
import argparse,ssl,urllib.request as req, urllib.parse as enc,urllib.error as err
import json,time,hashlib,base64,os,sys,datetime,re
from pathlib import Path

class NoRedirect(req.HTTPRedirectHandler):
    def redirect_request(self,*args):return None

api='https://192.168.238.20:8089/services'
def call(route,data=None):
    ca=ssl.create_default_context(cafile='pki/ca.crt')
    client=req.build_opener(req.ProxyHandler({}),req.HTTPSHandler(context=ca),NoRedirect())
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
    sid=call('/search/jobs',dict(search='search '+s,earliest_time='0',latest_time='+10y'))['sid']
    for i in range(120):
        x=entries('/search/jobs/'+sid)[0]['content']
        if x['dispatchState']=='DONE':
            if any(m.get('type') in ('ERROR','FATAL','WARN') for m in x.get('messages',[])):raise ValueError('incomplete search')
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
    if set(r["capabilities"])!={"search"}:raise ValueError("check role capabilities")
    if set(r['srchIndexesAllowed'])!={'lab_auth','lab_auth_model','lab_endpoint','lab_endpoint_model'} or r.get('imported_roles'):raise ValueError('ACL')
    if not any(x['name']=='lab_reader' for x in entries('/authentication/users?count=0')):
        call('/authentication/users',dict(name='lab_reader',password=Path('pki/reader.secret').read_text().strip(),roles='lab_reader'))
    print('reader roles',entries('/authentication/users/lab_reader')[0]['content']['roles'])
STAGE=Path('/var/tmp/soc_lab_inputs')
RECEIPTS=Path('receipts')
def verify_batch(data,label,idx,st,dest,stamp,initial=False):
    """Match both the file and every indexed row. Never repair data implicitly."""
    if dest.is_symlink() or dest.read_bytes()!=data:raise ValueError('staged content mismatch')
    digest=hashlib.sha256(data).hexdigest()
    expected={}
    for line in data.splitlines():
        obj=json.loads(line)
        eid=obj.get('event_id')
        if obj.get('dataset_id')!=label or not eid or eid in expected:raise ValueError('bad input identity')
        expected[eid]=hashlib.sha256(line).hexdigest()
    if not expected or len(expected)>1000:raise ValueError('batch must fit audited result limit')
    if stamp.is_symlink():raise ValueError('unsafe receipt')
    if stamp.exists():
        if stamp.read_bytes()!=digest.encode('ascii'):raise ValueError('invalid receipt or changed SHA-256')
    elif not initial:raise ValueError('missing receipt; no automatic import')
    def indexed():
        # Include all matching sources AND all rows labelled as this dataset in its index.
        scope=" OR ".join("index="+i for i in ("lab_auth","lab_endpoint","lab_auth_model","lab_endpoint_model"))
        probe=(f'({scope}) (source="{dest}" OR (index={idx} dataset_id="{label}")) '
               '| eventstats count AS batch_size | eval raw_digest=sha256(_raw) '
               '| table index sourcetype source dataset_id event_id raw_digest batch_size')
        observed={}
        rows=query(probe)
        for row in rows:
            if int(row['batch_size'])!=len(rows): raise ValueError('truncated verification')
            if [row.get(k) for k in ('index','sourcetype','source','dataset_id')]!=[idx,st,str(dest),label]:
                raise ValueError('index/source/sourcetype/dataset mismatch')
            eid=row.get('event_id')
            if not eid or eid in observed or expected.get(eid)!=row.get('raw_digest'):
                raise ValueError('duplicate or unexpected indexed content')
            observed[eid]=row['raw_digest']
        return len(observed)
    n=len(expected)
    before=indexed()
    if stamp.exists() or before:
        if not stamp.exists() or stamp.read_bytes()!=digest.encode('ascii'):raise ValueError('unreceipted indexed source')
        if before!=n:raise ValueError('incomplete batch or existing reservation')
        print('SKIP verified',label,idx,n,digest)
        return
    stamp.parent.mkdir(exist_ok=True,mode=0o700)
    # Exclusive reservation remains on any failure, including timeouts.
    with stamp.open('xb') as f:
        f.write(digest.encode('ascii'))
        f.flush()
        os.fsync(f.fileno())
    if dest.read_bytes()!=data:raise ValueError('staged content changed')
    start=time.monotonic()
    call('/data/inputs/oneshot',dict(name=str(dest),index=idx,sourcetype=st,host='soc-lab'))
    for _ in range(25):
        time.sleep(2)
        if indexed()==n:
            print('IMPORTED verified',label,idx,n,digest,'seconds',round(time.monotonic()-start,3))
            return
    raise TimeoutError('verify existing reservation before any retry')

def ingest(ds,initial=False):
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
        if not re.fullmatch('DS-(01|02|07|11b?)|dev(?:11)?|pilot(?:11)?|control(?:11)?_[ab]|replay',label):raise ValueError('dataset')
        data=p.read_bytes()
        dest=STAGE/(label+'-'+p.name)
        verify_batch(data,label,idx,st,dest,RECEIPTS/dest.name,initial)
if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("op",choices=['inventory','account','dev11','pilot11','control11_a','control11_b','recorded','dev','pilot','control_a','control_b','replay'])
    a.add_argument('--initial',action='store_true',help='allow a brand new empty batch only')
    args=a.parse_args()
    op=args.op
    if op=='inventory':inventory()
    elif op=='account':account()
    else:ingest(op,args.initial)
