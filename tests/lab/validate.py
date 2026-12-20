"""Independent checks of inputs. Does not execute SPL or output alerts."""
import csv,hashlib,json,re,datetime,argparse,collections
from pathlib import Path
def check(ok,why):
    if not ok: raise ValueError(why)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def lines(p):return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()]
def conditions(rows):
    # Input feasibility only, at most one episode per namespace.
    login=sorted([x for x in rows if x['kind']=='login'],key=lambda x:float(x["ts"]))
    fail=[e for e in login if e.get('status')=='failure']
    ok=[e for e in login if e.get('status')=='success']
    possible=set()
    for e in fail+ok:
        earlier=lambda f: 0<=float(e["ts"])-float(f["ts"])<600 and e["src_ip"]==f["src_ip"]
        sample=[f for f in fail if earlier(f)]
        burst=sum(f["user_id"]==e["user_id"] for f in sample)>=5
        if e in fail:
            if burst: possible.add("DET-01")
            if len({f["user_id"] for f in sample})>=4:possible.add("DET-02")
        else:
            hist=[o for o in ok if o["user_id"]==e["user_id"] and 0<float(e["ts"])-float(o["ts"])<86400]
            new=any(e.get(k) and (values:={o[k] for o in hist if o.get(k)}) and e[k] not in values for k in ("src_ip","device"))
            if burst or new:possible.add("DET-03")
    if any(x["kind"]=="av_detection" and x["event_code"]==1116 and x["file_hash"] for x in rows):possible.add("DET-04")
    return possible
def run(root,review=None):
    seen=set()
    pairs={}
    result={}
    for ds in ["dev","pilot"]+(["control_a","control_b"] if review else []):
        base=root/ds
        m=lines(base/"manifest.json")[0]
        groups=collections.defaultdict(list)
        counts=collections.Counter()
        for f,h in m["sha256"].items():
            check(digest(base/f)==h,"digest "+f)
            if f.endswith(".csv"):continue
            for row in lines(base/f):
                check(row["dataset_id"]==ds and row["provenance"]=="synthetic","origin")
                check(row["event_id"] not in seen,"duplicate")
                seen.add(row["event_id"])
                check(int(row["ts"])==datetime.datetime.fromisoformat(row["event_time"]).timestamp(),"time")
                check(m["earliest"]<=int(row["ts"])<m["latest"],"bound")
                groups[row["namespace"]].append(row)
        check(len(groups)==m["cases"]+m["negative"] and sum(map(len,groups.values()))==m["events"],"size")
        look={}
        for f in sorted((base/"lookups").glob("*.csv")):
            with f.open(encoding="utf-8") as stream: look[f.stem]=list(csv.DictReader(stream))
            check(all(x["namespace"] in groups and x["dataset_id"]==ds for x in look[f.stem]),"lookup key")
        gaps=collections.Counter()
        for ns,rows in groups.items():
            cov=[x for x in look["source_coverage"] if x["namespace"]==ns]
            check(len(cov)==1 and all(cov[0]["window_start"]<=e["event_time"]<=cov[0]["cutoff"] for e in rows),"coverage")
            check(not re.search(r"expected_|ground_truth|case_id|template_id|variant_group|(?:BF|AU|ED)-\d\d",json.dumps([rows,look])),"leak")
            check(all(any(u["namespace"]==ns and u["user_id"]==e["user_id"] for u in look["users"]) for e in rows if "user_id" in e),"user")
            check(all(any(u["namespace"]==ns and u["host_id"]==e["host_id"] for u in look["assets"]) for e in rows if "host_id" in e),"asset")
            if ds in ("dev","pilot"): counts.update(conditions(rows))
        if review:
            ref=review/(ds+".jsonl")
            check(digest(ref)==m["reference_sha256"] and not ref.stat().st_mode & 0o077,"ACL or hash")
            cards=lines(ref)
            check(len(cards)==m["cases"]==len(set(c['namespace'] for c in cards)),"cards")
            for c in cards:
                ns=c["namespace"]
                check(c["observed_detection"] is None and c["alert"] is None,"unverified")
                check(set(c["context_snapshot"]["events"])=={e["event_id"] for e in groups[ns]},"snapshot")
                check(c['expected_route']==dict(benign='close_recommended',unknown='review',suspicious='escalate')[c['expected_class']],"route")
                if ds in ("dev","pilot"):
                    gaps.update(set(c["expected_detection"])^conditions(groups[ns]))
            if ds=="dev":
                neg=set(groups)-{c['namespace'] for c in cards}
                check(len(neg)==4 and all(not conditions(groups[n]) for n in neg),"negative input")
            if ds.startswith("control"):
                pairs[ds]={c["variant_group"]:(c["template_id"],c["expected_class"],c["expected_priority"],c["expected_route"],c["ground_truth"]) for c in cards}
                dist=collections.Counter((c["scenario_id"],c["expected_class"]) for c in cards)
                check(len(dist)==9 and set(dist.values())=={10},"balance")
        result[ds]=dict(events=m["events"],namespaces=len(groups),lookups={k:len(v) for k,v in look.items()},
            eligible_input_groups=dict(counts) if counts else None,condition_gaps=dict(gaps) if review and counts else None)
    if review:
        check(len(pairs['control_a'])==90 and pairs['control_a']==pairs['control_b'],"pairs")
        result["pairs"]=90
    print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("root",type=Path)
    p.add_argument("--review",type=Path)
    a=p.parse_args()
    run(a.root,a.review)
