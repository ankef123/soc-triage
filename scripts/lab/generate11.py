"""Version 1.1. No control output unless an evaluator explicitly supplies a private root."""
import argparse, csv, io, json, os, random, secrets, collections, stat
from pathlib import Path
from generate import episode, read_cards, sha, stamp, encode, save

V="1.1"
ROOT=Path(__file__).resolve().parents[2]
def session(k,rng,ds,t):
    # N5 has the same missing history as an AU-05 event. No IdP warning.
    ns,rows,ctx,refs,faults=episode("AU-05" if k=="N5" else k,rng,ds,t)
    for row in rows:
        if row["kind"]=="login" and row["status"]=="success":
            row.update(idp_provider="entra_model",idp_risk_event="none",idp_observed_at=row["event_time"])
            if k in ("AU-05","AU-07"):
                row["idp_risk_event"]="anonymizedIPAddress"
    for table,records in ctx.items():
        for record in records:
            record["available_at"]=record.get("observed_at",stamp(t+300 if table=="source_coverage" else t-600))
    return ns,rows,ctx,refs,faults

def generate(cards,ds,plan,seed,out,private=None):
    rng=random.Random(seed)
    rng.shuffle(plan)
    if ds=="pilot11": plan.append(("AU-07","AU-07",0))
    if not private: plan.append(("N5","N5",0))
    base={"dev11":1770000000,"pilot11":1775000000,"control11_a":1780000000,"control11_b":1785000000}[ds]
    data=collections.defaultdict(list)
    tables=collections.defaultdict(list)
    matrix=collections.Counter()
    counts=collections.Counter()
    passports=[]
    tests={}
    events=set()
    for i,(k,group,hidden) in enumerate(plan):
        t=base+36000*i+rng.randint(0,8000)
        ns,rows,ctx,refs,faults=session(k,rng,ds,t)
        if any(e["event_id"] in events or int(e["ts"])>t+300 for e in rows): raise ValueError(ns)
        events.update(x["event_id"] for x in rows)
        for key,items in ctx.items(): tables[key].extend(items)
        data["endpoint" if k.startswith("ED") or k=="N4" else "auth"].extend(rows)
        matrix[k]+=1
        if not private: tests[ns]=dict(template=k,expected=[])
        if k.startswith("N"): continue
        desc,c,p,route=cards[k]
        sc={"BF":"SC-01","AU":"SC-02","ED":"SC-03"}[k[:2]]
        counts[sc+"/"+c]+=1
        if (route=="close_recommended")!=(c=="benign"): raise ValueError(k)
        rules=["DET-02" if k=="BF-05" else "DET-01" if sc=="SC-01" else "DET-03" if sc=="SC-02" else "DET-04"]
        if k in ("BF-03","BF-07","BF-08","BF-09"): rules.append("DET-03")
        if not private: tests[ns]["expected"]=rules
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
    if not private:save(out.parent/"checks"/(ds+".json"),encode(tests))
    if private:
        ref=b"".join(map(encode,passports))
        save(private/(ds+".jsonl"),ref)
        manifest["reference_sha256"]=sha(ref)
    save(out/"manifest.json",encode(manifest))
    return manifest


def groups(cards,rng):
    for prefix in ("BF","AU","ED"):
        for c in ("benign","suspicious","unknown"):
            choices=[k for k in cards if k.startswith(prefix) and cards[k][1]==c]
            rng.shuffle(choices)
            for i in range(10):
                yield choices[i%len(choices)],"%032x"%rng.getrandbits(128),i%2

def freeze_inputs():
    paths=["scripts/lab/"+p for p in ("generate11.py","generate.py","normalize.py","context11.py")]
    paths+=["datasets/manifests/schema11.json","docs/Исследование задачи 3.md",
            "splunk_app/local/savedsearches.conf"]
    paths+=["detections/v1.1/DET-0%d.spl"%i for i in range(1,5)]
    for ds in ["dev11","pilot11"]:
        paths.append(f"datasets/model/v1.1/checks/{ds}.json")
        paths.extend(p.relative_to(ROOT).as_posix() for p in (ROOT/"datasets/model/v1.1"/ds).rglob("*") if p.is_file())
    return {p:sha((ROOT/p).read_bytes().replace(b"\r\n",b"\n")) for p in sorted(paths)}

def evaluate(cards,root):
    if os.name!="posix" or os.getuid()==0 or root.is_symlink():raise ValueError("use an evaluator-owned Linux directory")
    root=root.resolve(strict=True)
    s=root.stat()
    if s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o700 or any(root.iterdir()):raise ValueError("empty directory with mode 0700 required")
    if any(root.is_relative_to(p) for p in [ROOT,Path("/opt/splunk"),Path("/var/tmp/soc_lab_inputs")]):raise ValueError("unsafe destination")
    frozen=json.loads((ROOT/"datasets/manifests/freeze11.json").read_bytes())
    if frozen["sha256_lf"]!=freeze_inputs():raise ValueError("freeze mismatch")
    os.umask(0o077)
    private=root/"review"
    private.mkdir(mode=0o700)
    seed=secrets.token_bytes(32)
    save(private/"seed",seed)
    rng=random.Random(seed)
    plan=list(groups(cards,rng))
    if len(set(p[1] for p in plan))!=90:raise ValueError("variant groups")
    pairs={}
    for ds in ("control11_a","control11_b"):
        m=generate(cards,ds,plan[:],rng.getrandbits(256),root/"sets"/ds,private)
        if m["cases"]!=90 or len(m["counts"])!=9 or set(m["counts"].values())!={10}:raise ValueError("balance")
        rows=[json.loads(line) for line in (private/(ds+".jsonl")).read_bytes().splitlines()]
        pairs[ds]={r["variant_group"]:(r["template_id"],r["ground_truth"],r["expected_class"],r["expected_priority"],r["expected_route"]) for r in rows}
    if pairs["control11_a"]!=pairs["control11_b"]:raise ValueError("pair mismatch")
    save(private/"generation.json",encode(dict(version=V,freeze=sha((ROOT/"datasets/manifests/freeze11.json").read_bytes()),pairs=90,independent_review="pending")))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--evaluator-root",type=Path)
    parser.add_argument("--public-root",type=Path,default=ROOT/"datasets/model/v1.1")
    args=parser.parse_args()
    cards=read_cards(ROOT/"docs/Исследование задачи 3.md")
    if args.evaluator_root:
        evaluate(cards,args.evaluator_root)
        return
    for ds,keys,n in [("dev11",[*cards,"N1","N2","N3","N4"],505),
                      ("pilot11","BF-04 BF-05 BF-06 AU-01 AU-03 AU-05 ED-01 ED-03 ED-05".split(),506)]:
        generate(cards,ds,[(k,k,i%2) for i,k in enumerate(keys)],n,args.public_root/ds)
if __name__=="__main__":main()
