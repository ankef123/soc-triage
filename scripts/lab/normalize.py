"""Verify original bytes and convert one source file per namespace to NDJSON."""
import argparse,collections,datetime as dt,hashlib,json,xml.etree.ElementTree as ET
from pathlib import Path
from urllib.request import urlopen

def save(path,data):
    if path.exists():
        if path.read_bytes()!=data: raise FileExistsError(path)
    else:
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as f: f.write(data)

def convert(key,raw):
    if key.startswith("DS-11"):
        if "<!" in raw: raise ValueError("unexpected XML declaration")
        for e in ET.fromstring("<root>"+raw+"</root>"):
            sys=e.find("{*}System")
            fields={v.get("Name"):v.text for v in e.findall(".//{*}Data")}
            code=int(sys.findtext("{*}EventID"))
            yield dict(event_time=sys.find("{*}TimeCreated").get("SystemTime"),kind={1:"process",3:"network"}[code],
                event_code=code,host_id=sys.findtext("{*}Computer"),record_id=sys.findtext("{*}EventRecordID"),
                process_guid=fields.get("ProcessGuid"),pid=fields.get("ProcessId"),image=fields.get("Image"),
                parent_guid=fields.get("ParentProcessGuid"),src_ip=fields.get("SourceIp"),dest_ip=fields.get("DestinationIp"),
                hashes=fields.get("Hashes"))
    else:
        for line in raw.splitlines():
            if not line.strip(): continue
            r=json.loads(line)
            p=r['properties']
            common=dict(user_id=p.get("userId") or p.get("userPrincipalName"),tenant=r.get("tenantId"),
                        src_ip=p.get("ipAddress") or r.get("callerIpAddress"),record_id=p["id"],source_time=r["time"])
            if r["category"]=="UserRiskEvents":
                yield dict(**common,kind="risk",event_time=p["activityDateTime"],risk_type=p.get("riskEventType"),
                           detected_at=p.get("detectedDateTime"))
                continue
            if r["category"]!="SignInLogs": raise ValueError("category")
            code=str(p["status"]["errorCode"])
            if code!=str(r['resultType']): raise ValueError("inconsistent status")
            yield dict(**common,event_time=r["time"],kind="login",sign_in_id=p['id'],error_code=code,
                status={"0":"success","50126":"failure"}.get(code,"other"),
                device=p.get("deviceDetail",{}).get("deviceId"),app=p.get("appDisplayName"),
                region=r.get("location"),mfa_requirement=p.get("authenticationRequirement"))

def main():
    a=argparse.ArgumentParser()
    a.add_argument("raw",type=Path)
    a.add_argument("out",type=Path)
    a.add_argument("--fetch",action="store_true")
    args=a.parse_args()
    base=Path(__file__).resolve().parents[2]
    stats={}
    for m in json.loads((base/"datasets/manifests/attack.json").read_text()):
        path=args.raw/m['name']
        if not path.exists() and args.fetch:
            if not m['url'].startswith('https://media.githubusercontent.com/media/splunk/attack_data/'): raise ValueError("url")
            with urlopen(m['url'],timeout=45) as r: b=r.read(m["bytes"]+1)
        else: b=path.read_bytes()
        if len(b)!=m["bytes"] or hashlib.sha256(b).hexdigest()!=m["sha256"]: raise ValueError(path)
        save(path,b)
        key=path.stem
        rows=[]
        for i,row in enumerate(convert(key,b.decode('utf-8-sig')),1):
            t=dt.datetime.fromisoformat(row['event_time'])
            if t.utcoffset()!=dt.timedelta(): raise ValueError("UTC required")
            rows.append(dict(ts=f"{t.timestamp():.6f}",dataset_id=key,namespace=key,
                event_id=f"{key}-{i}",source_ordinal=i,provenance="recorded",**{k:v for k,v in row.items() if v not in (None,"")}))
        out=''.join(json.dumps(r,ensure_ascii=False)+'\n' for r in rows).encode()
        save(args.out/(key+".jsonl"),out)
        times=[r['event_time'] for r in rows]
        stats[key]=dict(count=len(rows),first=min(times),last=max(times),
            distinct_ids=len(set(r["record_id"] for r in rows)),sha256=hashlib.sha256(out).hexdigest(),
            categories=collections.Counter(r.get('error_code',r["kind"]) for r in rows),
            present={k:sum(k in r for r in rows) for k in "user_id tenant src_ip sign_in_id status app device region mfa_requirement host_id process_guid pid".split()})
    print(json.dumps(stats,indent=2))
if __name__=="__main__": main()
