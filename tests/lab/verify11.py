"""Check release 1.1 against archived dev/pilot runs. Does not read control logs or passports."""
from pathlib import Path
import collections, json, re, sys, tempfile, subprocess, hashlib,configparser
root=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root/"scripts/lab"))
from generate11 import freeze_inputs
e=root/"evidence/task5"
v=e/"revision11"
d=root/"datasets/model/v1.1"
def read(path):return json.loads(path.read_bytes())
def require(x,msg):
    if not x:raise ValueError(msg)
def jobs(tag,ds):
    rows=read(e/(tag+"-"+ds+".json"))
    require(any(x.get("login_page")==200 for x in rows) or tag=="final","Web")
    require(any(x.get('identity')=='lab_reader' for x in rows),"REST auth")
    return {x['name']:x for x in rows if x.get("name")}
def keys(r):return sorted(k['key'] for k in r['keys'])
rules=['DET-0'+str(n) for n in range(1,5)]
cfg=configparser.ConfigParser(interpolation=None)
cfg.read(root/"splunk_app/local/savedsearches.conf",encoding="utf-8")
for r in rules:
    text=(root/("detections/v1.1/"+r+".spl")).read_text()
    require(' '.join(text.splitlines())==cfg["V11-"+r]["search"],r)
    require(not re.search(r'(?i)expected_|ground_truth|template_id|variant_group|case_id|(?:AU|BF|ED)-\d\d|priority|route|class',text),r)
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run([sys.executable,str(root/"scripts/lab/generate11.py"),"--public-root",tmp],check=True)
    for f in Path(tmp).rglob("*"):
        if f.is_file():require(f.read_bytes()==(d/f.relative_to(tmp)).read_bytes(),"model drift")
for ds in ("dev11","pilot11"):
    plan=read(d/"checks"/(ds+".json"))
    before,after=jobs("before",ds),jobs("after",ds)
    old=ds[:-2]
    base,again=jobs("final",old),jobs("after",old)
    for r in rules:
        require(before[r]["status"]==after[r]["status"]=="ok" and before[r]["rows"]==after[r]["rows"]>0,r)
        require(keys(before[r])==keys(after[r]) and not after[r]['duplicates'],r)
        require(keys(base[r])==keys(again[r]),"legacy "+r)
        want=collections.Counter(ns for ns,x in plan.items() if r in x["expected"])
        got=collections.Counter(x["namespace"] for x in after[r]["keys"])
        require(got==want,ds+" "+r)
        old_groups=collections.Counter(x["namespace"] for x in base[r]["keys"])
        require(not old_groups-got,"lost old result")
        if r!="DET-03":require(old_groups==got,"new regression")
        else:
            require({plan[k]["template"] for k in (got-old_groups)}=={"AU-05","AU-07"},"unexpected delta")
            for sample in (before,after):
                require({plan[x["namespace"]]["template"] for x in sample[r]["reasons"] if x["reason"]=="anonymous_ip"}=={"AU-05","AU-07"},"IDP")
    for run in (before,after):
        stats=run['quality']['stats']
        require(sum(int(row["count"]) for row in stats)==read(d/ds/"manifest.json")["events"],"size")
        require(all(row["count"]==row["unique_ids"] and int(row["time_errors"])==0 for row in stats),"timestamps")
    print(ds,len(plan),"episodes including negatives, exact",*[after[r]['rows'] for r in rules],"legacy preserved, stable keys")
a,b=[(v/(x+".txt")).read_text() for x in ("before","after")]
require(a.splitlines()[1]!=b.splitlines()[1],"boot ID")
for s in (a,b):
    require("KV ready" in s and "loopback TCP 5432 OK" in s and "User=splunk" in s,"health")
    require(s.count("scheduled False webhook 0")==9 and "scheduled True" not in s,"schedules")
    require(s.count("\nactive\n")>=1 and "enabled\nenabled" in s and 'table inet soc_lab' in s,"startup")
for pattern,size in [(r"^([0-9a-f]{64}  /opt/splunk/.*csv)$",7),(r"^(lab_\w+ .*?'totalEventCount': \d+)",4),(r"^(ens3[34].+)$",2)]:
    x,y=[re.findall(pattern,s,re.M) for s in (a,b)]
    require(x==y and len(x)==size,"state comparison")
for tag in ("before","after"):
    rows=[json.loads(line) for line in (v/("context-"+tag+".jsonl")).read_bytes().splitlines()]
    require(rows[-1]['cleared'],"context residual")
    for ds in ("dev11","pilot11"):
        require(len({t for row in rows if row.get('dataset')==ds and row['exact'] for t in row["categories"]})==6,"context coverage")
p=read(e/"ready-ports.json")
require({x['port']:x['reachable'] for x in p["ports"]}=={22:True,8000:True,8089:True,5432:False},"ports")
require(not any(p[k] for k in ("nat_8000","nat_8089","receiver_processes","receiver_listeners")),"isolation")
require((v/"skip.txt").read_text().count("SKIP verified")==8,"import check")
require(read(root/"datasets/manifests/freeze11.json")["sha256_lf"]==freeze_inputs(),"release drift")
print("OK: reboot, 4 indices, 7 lookup files, 6 fact categories, 8 receipts, ports, schedule, release freeze")
