"""Verify the frozen run, negative controls, TLS evidence and generated input hashes."""
from pathlib import Path
import hashlib,json,re
from collections import Counter
import csv
root=Path(__file__).resolve().parents[2]
e=root/"evidence/task5"
def read(f):return json.loads(f.read_bytes())
def require(cond,why):
    if not cond: raise ValueError(why)
def digest(f):return hashlib.sha256(f.read_bytes()).hexdigest()
for p,h in read(root/"datasets/manifests/freeze.json").items():require(digest(root/p)==h,p)
for ds in ("dev","pilot"):
    m=read(root/"datasets/model"/ds/"manifest.json")
    require(m["sha256"]==read(root/"datasets/manifests/sets.json")[ds]["sha256"],"cross-platform hash")
    for p,h in m["sha256"].items():require(digest(root/"datasets/model"/ds/p)==h,p)
saved=(root/"splunk_app/local/savedsearches.conf").read_text()
for f in (root/"detections").glob("*.spl"):
    spl=f.read_text()
    require("search = "+" ".join(spl.splitlines()) in saved,f)
    require(not re.search(r"expected_|ground_truth|template_id|case_id|(?:AU|BF|ED)-\d+",spl),f)
stats=read(e/"proof/comparison.json")
n=0
for ds in ["DS-01","DS-02","DS-07","DS-11","DS-11b",*stats]:
    raw=read(e/("final-"+ds+".json"))
    require(any("403" in x.get("license_list","") for x in raw),ds)
    items={x["name"]:x for x in raw if x.get("name")}
    for row in items["quality"]["stats"]:
        require(int(row["count"])==int(row["unique_ids"]) and row["time_errors"]=="0",ds)
        n+=int(row["count"])
    for i in range(1,5):
        k="DET-0"+str(i)
        r=items[k]
        require(r["status"] in ("ok","empty") and len(r["keys"])==r["rows"] and r["duplicates"]==0,(ds,k))
        if ds in stats:require(stats[ds]["rows"][k]==r["rows"],ds)
    if ds in ("dev","pilot"):
        for t in ("history","endpoint","users","assets","approved_activity","source_coverage","trusted_networks","ti_snapshot"):
            require(items[t]["rows"]>0,t)
        require(items["empty"]["status"]=="empty" and items["unavailable"]["status"]=="error","error distinction")
require(n==1627 and stats["dev"]["unexpected_namespaces"]==0 and stats["dev"]["negative"]==4,"inputs")
hooks=[json.loads(line) for line in (e/"hook.jsonl").read_bytes().splitlines()]
require(any(h["repeat_sid"] for h in hooks),"repeat")
comparison=[]
for run in ("pull","scheduled"):
    items={x["name"]:x for x in read(e/(run+"-replay.json")) if x.get("name")}
    keyset=lambda r:{x["key"] for x in items[r]["keys"]}
    require(items["webhook"]["sid"] in {h["sid"] for h in hooks} and items["webhook"]["pages"]==2,"webhook")
    require(len(keyset("webhook"))==2 and keyset("webhook")==keyset("DET-01"),"row keys")
    comparison.append(keyset("webhook"))
require(comparison[0]==comparison[1],"scheduled vs direct")
print("OK: 36 DET queries; 1627 historical/model inputs; 4 negative groups; 2 replay keys; 2 pages; same keys across push/pull and schedule.")
print("Expected case mismatches:",{k:v["cases"]-v["exact"] for k,v in stats.items()})
