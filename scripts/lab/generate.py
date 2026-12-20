"""Synthetic telemetry only. Keep the evaluator output outside the project."""
from pathlib import Path
import argparse, csv, io, json, hashlib, random, re, secrets, os, collections
from datetime import datetime, timezone
from normalize import save

V="1.0"
def sha(b): return hashlib.sha256(b).hexdigest()
def stamp(t): return datetime.fromtimestamp(t,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def encode(x): return (json.dumps(x,ensure_ascii=False,sort_keys=True)+"\n").encode()
def read_cards(file):
    rows={}
    for line in file.read_text(encoding="utf-8-sig").splitlines():
        if re.match(r"^\| (BF|AU|ED)-\d\d \|",line):
            k,desc,c,p,r=map(str.strip,line.strip("|").split("|"))
            rows[k]=(desc,c,p,r)
    if len(rows)!=24: raise ValueError("Check task 3 cards")
    return rows

def episode(k,r,ds,base):
    uid=lambda: "%016x"%r.getrandbits(64)
    ns=uid()
    who="u"+uid()[:7]
    host="h"+uid()[:7]
    device="d"+uid()[:7]
    ip="198.51.100."+str(r.randint(1,250))
    usual="192.0.2."+str(r.randint(1,250))
    app=r.choice(["Wiki","Reports","Mail","Portal","Files"])
    region=r.choice(["DE","AT","NL","FI","BE"])
    sid=uid()
    events=[]
    ctx=collections.defaultdict(list)
    refs=[]
    def emit(delta,kind,**kw):
        ident=uid()
        ev=dict(ts=str(base+delta),event_time=stamp(base+delta),namespace=ns,dataset_id=ds,
            provenance="synthetic",event_id=ident,kind=kind,**kw)
        events.append({a:b for a,b in ev.items() if b is not None})
        return ident
    def fact(table,**kw):
        ctx[table].append(dict(dataset_id=ds,namespace=ns,**kw))
    def approve(activity,subject,issuer):
        fact("approved_activity",activity=activity,subject=subject,issuer=issuer,ticket=uid(),
            valid_from=stamp(base-86400),valid_to=stamp(base+1800))
    priv=k in ("BF-09","AU-08")
    role="admin" if priv else "service" if k=="BF-04" else r.choice(["finance","support","sales","engineering"])
    endpoint=k.startswith("ED") or k=="N4"
    fact("users",user_id=who,role=role,privileged=int(priv),state="active",known_device=device)
    fact("assets",host_id=host,owner=who,criticality="critical" if k=="ED-07" else r.choice(["standard","low"]),
        purpose="server" if k=="ED-07" else r.choice(["workstation","laptop"]),device=device)
    faults={"BF-06":"success_log_unavailable","AU-05":"history_missing","AU-06":"response_timeout",
            "AU-07":"partial_signin","ED-04":"process_log_unavailable","ED-05":"ti_conflict","ED-06":"quarantine_error"}
    fault=faults.get(k)
    fact("source_coverage",window_start=stamp(base-7200),cutoff=stamp(base+300),
        success_log="unavailable" if k=="BF-06" else "partial" if k=="AU-07" else "complete",
        history="missing" if k in ("AU-05","AU-07") else "available",
        process_log="unavailable" if k=="ED-04" else "complete" if endpoint else "not_collected",
        audit="partial" if k=="AU-07" else "complete")
    tenant="org"+str(r.randint(1,50))
    def login(delta,user,addr,dev,ok,loc,ident=None):
        thin=k=="AU-07"
        return emit(delta,"login",tenant=tenant,user_id=user,src_ip=addr,sign_in_id=ident or uid(),
            status="success" if ok else "failure",error_code=0 if ok else 50126,
            app=None if thin else app,device=None if thin else dev,region=loc,
            geo_precision="coarse" if thin else "country",mfa="satisfied" if ok and not thin else None)
    if not endpoint:
        series=k.startswith("BF") or k in ("N1","N2")
        if k not in ("AU-05","AU-07"):
            for j in range(r.randint(2,5)):
                login(-6800+1100*j+r.randint(0,500),who,usual,device,True,"CH")
        if series:
            spray=k in ("BF-05","N2")
            n=4 if k=="N1" else 3 if k=="N2" else r.randint(6,14)
            interval=r.randint(9,32)
            for i in range(n):
                u=who if not spray or i==0 else "u"+uid()[:7]
                if u!=who: fact("users",user_id=u,role="staff",privileged=0,state="active",known_device="d"+uid()[:7])
                refs.append(login(-(n-i)*interval,u,ip,device if k in ("BF-01","BF-04") else None,False,region))
            if k in ("BF-01","BF-04"):
                reason="keyboard_layout" if k=="BF-01" else "old_job_credential"
                approve(reason,who,"support" if k=="BF-01" else "job_owner")
                emit(24,"device_audit",host_id=host,device=device,user_id=who,src_ip=ip,observation=reason,
                    correction="layout_reset" if k=="BF-01" else "credential_rotated",errors_stopped=True)
            if k=="BF-02": emit(8,"identity_sensor",user_id=who,src_ip=ip,signal="password_guessing_confirmed")
        if not series or k in ("BF-03","BF-07","BF-08","BF-09"):
            dev="d"+uid()[:7] if k in ("AU-03","AU-08","BF-07") else device
            refs.append(login(0,who,usual if k=="N3" else ip,dev,True,"CH" if k in ("AU-01","N3") else region,sid))
            if k in ("AU-01","AU-02"):
                if k=="AU-01": fact("trusted_networks",src_ip=ip,network_type="corporate_vpn",owner="network_team")
                approve("vpn" if k=="AU-01" else "travel",ip if k=="AU-01" else region,who)
                emit(36,"access_audit",sign_in_id=sid,user_id=who,device=dev,operation="read_own_profile",authorization="granted")
            if k in ("BF-03","BF-08","BF-09","AU-04","AU-08"):
                emit(r.randint(12,75),"role_audit",user_id=who,sign_in_id=sid,operation="role_granted",
                     authorization="unauthorized",new_role=r.choice(["owner","administrator"]),active=True)
            if k in ("BF-07","BF-08","AU-03","AU-04","AU-06"):
                emit(90,"verification",user_id=who,sign_in_id=sid,channel="registered",simulated=True,
                    response="timeout" if k=="AU-06" else "denied" if k in ("BF-07","AU-03") else "confirmed")
    else:
        det=uid()
        digest=sha(uid().encode())
        path=r.choice(["C:\\Stage\\","D:\\Build\\","C:\\Temp\\","C:\\Apps\\"])+r.choice(["module","update","client","helper"])+str(r.randint(1,250))+".exe"
        proc=uid()
        file=dict(host_id=host,file_path=path,file_hash=digest,hash_type="SHA256")
        if k!="N4":
            refs.append(emit(0,"av_detection",event_code=1116,detection_id=det,provider="Defender-model",
                             signature="Generic.File."+str(r.randint(10,99)),**file))
            if k not in ("ED-04","ED-05"):
                action={"ED-01":"allow","ED-02":"block","ED-07":"report"}.get(k,"quarantine")
                emit(r.randint(4,17),"av_action",event_code=1117,detection_id=det,action=action,
                     action_status="failed" if k=="ED-06" else "completed",**file)
            if k=="ED-01":
                approve("package_deployment",digest,"release_manager")
                emit(-55,"catalog",**file,signed=True,registered=True,release=uid())
                emit(50,"behavior_review",host_id=host,process_guid=proc,observed="approved_package_install")
            values={"ED-01":["catalog_match"],"ED-04":["not_found"],"ED-05":["malicious","clean"]}.get(k,["malicious"])
            for i,v in enumerate(values):
                fact("ti_snapshot",indicator=digest,provider="fixture"+str(i),observed_at=stamp(base-50),response=v)
        if k in ("ED-01","ED-03","ED-07","N4"):
            emit(-r.randint(5,35),"process",event_code=1,process_guid=proc,pid=r.randint(900,6000),user_id=who,**file)
            if k in ("ED-03","ED-07"):
                emit(3,"behavior",host_id=host,process_guid=proc,signal="unapproved_persistence",active=True)
        if k=="ED-02": emit(29,"execution_control",outcome="prevented",detection_id=det,**file)
    return ns,sorted(events,key=lambda e:int(e["ts"])),ctx,refs,([fault] if fault else [])

def generate(cards,ds,plan,seed,out,private=None):
    rng=random.Random(seed)
    rng.shuffle(plan)
    base={"dev":1770000000,"pilot":1775000000,"control_a":1780000000,"control_b":1785000000}[ds]
    data=collections.defaultdict(list)
    tables=collections.defaultdict(list)
    matrix=collections.Counter()
    counts=collections.Counter()
    passports=[]
    events=set()
    for i,(k,group,hidden) in enumerate(plan):
        t=base+36000*i+rng.randint(0,8000)
        ns,rows,ctx,refs,faults=episode(k,rng,ds,t)
        if any(e["event_id"] in events or int(e["ts"])>t+300 for e in rows): raise ValueError(ns)
        events.update(x["event_id"] for x in rows)
        for key,items in ctx.items(): tables[key].extend(items)
        data["endpoint" if k.startswith("ED") or k=="N4" else "auth"].extend(rows)
        matrix[k]+=1
        if k.startswith("N"): continue
        desc,c,p,route=cards[k]
        sc={"BF":"SC-01","AU":"SC-02","ED":"SC-03"}[k[:2]]
        counts[sc+"/"+c]+=1
        if (route=="close_recommended")!=(c=="benign"): raise ValueError(k)
        rules=["DET-02" if k=="BF-05" else "DET-01" if sc=="SC-01" else "DET-03" if sc=="SC-02" else "DET-04"]
        if k in ("BF-03","BF-07","BF-08","BF-09"): rules.append("DET-03")
        truth=desc if c!="unknown" else {"BF":("ошибка сохранённого пароля","попытка подбора"),
            "AU":("штатный вход в поездке","вход постороннего"),"ED":("легитимный пакет","вредоносный файл")}[k[:2]][hidden]
        passports.append(dict(case_id="%016x"%rng.getrandbits(64),scenario_id=sc,template_id=k,variant_group=group,
            dataset_id=ds,namespace=ns,provenance="synthetic",version=V,ground_truth=truth,
            context_snapshot=dict(cutoff=stamp(t+300),sources=ctx,events=[x["event_id"] for x in rows]),
            expected_class=c,expected_priority=p,expected_route=route,required_facts=desc,evidence_refs=refs,
            expected_reason=desc,faults=faults,expected_detection=rules,observed_detection=None,alert=None))
    files={}
    for key,rows in data.items(): files[key+".jsonl"]=b"".join(map(encode,rows))
    for key,rows in tables.items():
        f=io.StringIO()
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
        files["lookups/"+key+".csv"]=f.getvalue().encode()
    for path,b in files.items(): save(out/path,b)
    manifest=dict(version=V,dataset_id=ds,seed=seed if not ds.startswith("control") else "private",
        earliest=base-7200,latest=base+36000*len(plan),cases=len(passports),negative=len(plan)-len(passports),
        events=len(events),counts=counts,templates=matrix,sha256={p:sha(b) for p,b in files.items()})
    if private:
        ref=b"".join(map(encode,passports))
        save(private/(ds+".jsonl"),ref)
        manifest["reference_sha256"]=sha(ref)
    save(out/"manifest.json",encode(manifest))
    return manifest

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("cards",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--private",type=Path,help="Linux owner-only evaluation directory outside source tree")
    parser.add_argument("--freeze",type=Path)
    args=parser.parse_args()
    cards=read_cards(args.cards)
    p=args.private
    if p:
        os.umask(0o077)
        if os.name!="posix" or p.is_symlink() or p.stat().st_mode & 0o077 or p.stat().st_uid!=os.getuid(): raise ValueError("private ACL")
        if p.resolve().is_relative_to(Path(__file__).resolve().parents[2]) or p.resolve().is_relative_to(args.out.resolve()): raise ValueError("separate directories required")
        if not args.freeze: raise ValueError("freeze required")
        freeze=json.loads(args.freeze.read_text())
        for path,h in freeze.items():
            if sha((args.freeze.resolve().parents[2]/path).read_bytes())!=h: raise ValueError(path)
        key=p/"seed"
        if not key.exists(): save(key,secrets.token_bytes(32))
        seed=int.from_bytes(key.read_bytes(),"big")
        rng=random.Random(seed)
        groups=[]
        for prefix in ("BF","AU","ED"):
            for c in ("benign","suspicious","unknown"):
                options=[k for k in cards if k.startswith(prefix) and cards[k][1]==c]
                rng.shuffle(options)
                for i in range(10):
                    groups.append((options[i%len(options)],"%016x"%rng.getrandbits(64),i%2))
        summary={}
        for ds,plan,n in [("dev",[(k,k,i%2) for i,k in enumerate([*cards,"N1","N2","N3","N4"])],505),
            ("pilot",[(k,k,i%2) for i,k in enumerate("BF-04 BF-05 BF-06 AU-01 AU-03 AU-05 ED-01 ED-03 ED-05".split())],506),
            ("control_a",groups[:],seed+1),("control_b",groups[:],seed+2)]:
            summary[ds]=generate(cards,ds,plan,n,args.out/ds,p)
        save(args.out/"summary.json",encode(summary))
    else:
        for ds,keys,n in [("dev",[*cards,"N1","N2","N3","N4"],505),
                          ("pilot","BF-04 BF-05 BF-06 AU-01 AU-03 AU-05 ED-01 ED-03 ED-05".split(),506)]:
            generate(cards,ds,[(k,k,i%2) for i,k in enumerate(keys)],n,args.out/ds)
if __name__=="__main__": main()
