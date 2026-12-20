"""Evaluator-side, one active time-bounded episode. Never accepts passport directories."""
import csv, io, re, json, hashlib, argparse, datetime as dt, os, subprocess
from pathlib import Path
DS=("dev11","pilot11","control11_a","control11_b")
TABLES={
 "users":"user_id role privileged state known_device",
 "assets":"host_id owner criticality purpose device",
 "approved_activity":"activity subject issuer ticket valid_from valid_to",
 "trusted_networks":"src_ip network_type owner",
 "source_coverage":"window_start cutoff success_log history process_log audit",
 "ti_snapshot":"indicator provider observed_at response"
}
HEAD=["dataset_id","namespace","category","available_at","cutoff","fact"]
def instant(s):
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",s):raise ValueError("UTC required")
    return dt.datetime.fromisoformat(s)
def validate(table,row,ds):
    keys={"dataset_id","namespace","available_at",*TABLES[table].split()}
    if set(row)!=keys or row["dataset_id"]!=ds or not re.fullmatch("[0-9a-f]{16}",row["namespace"]):raise ValueError("invalid scope or fields")
    if any(not v or len(v)>96 or not re.fullmatch(r"[a-zA-Z0-9_.:-]+",v) or
           re.search(r"(?i)expected_|ground_truth|template_id|variant_group|case_id|(?:AU|BF|ED)-\d\d|^(?:benign|suspicious|unknown|escalate|review|close_recommended)$",v) for v in row.values()):
        raise ValueError("unexpected context value")
    instant(row["available_at"])
def snapshot(folder,ds,ns,approved_hash):
    if ds not in DS or not re.fullmatch("[0-9a-f]{16}",ns):raise ValueError("scope")
    def checked(p,h):
        if p.is_symlink() or not p.resolve().is_relative_to(folder.resolve()):raise ValueError("path")
        b=p.read_bytes()
        if hashlib.sha256(b).hexdigest()!=h:raise ValueError("manifest mismatch")
        return b.decode("utf8")
    m=json.loads(checked(folder/"manifest.json",approved_hash))
    if m["dataset_id"]!=ds or m["version"]!="1.1":raise ValueError("version")
    selected=[]
    for table in TABLES:
        path="lookups/"+table+".csv"
        data=checked(folder/path,m["sha256"][path])
        reader=csv.DictReader(io.StringIO(data))
        if not reader.fieldnames or len(set(reader.fieldnames))!=len(reader.fieldnames):raise ValueError("header")
        for r in reader:
            validate(table,r,ds)
            if r["namespace"]==ns:selected.append((table,r))
    coverage=[r for k,r in selected if k=="source_coverage"]
    if len(coverage)!=1:raise ValueError("no single coverage record")
    cutoff=coverage[0]["cutoff"]
    end=instant(cutoff)
    if instant(coverage[0]["window_start"])>end or instant(coverage[0]["available_at"])>end:raise ValueError("invalid cutoff")
    result=[]
    for table,r in selected:
        if instant(r["available_at"])>end:continue
        if table=="ti_snapshot" and instant(r["observed_at"])>end:continue
        if table=="approved_activity" and not instant(r["valid_from"])<=end<=instant(r["valid_to"]):continue
        fact={k:r[k] for k in TABLES[table].split()}
        result.append([ds,ns,table,r["available_at"],cutoff,json.dumps(fact,sort_keys=True,separators=(",",":"))])
    return result

def render(rows):
    f=io.StringIO()
    w=csv.writer(f,lineterminator="\n")
    w.writerow(HEAD)
    w.writerows(rows)
    return f.getvalue().encode()

def publish(rows):
    # Fixed target on Ubuntu. One atomic replace by the Splunk OS user.
    if os.name!="posix":raise RuntimeError("Ubuntu only")
    program="""import tempfile,sys,os
d='/opt/splunk/etc/apps/soc_lab/lookups'
with tempfile.NamedTemporaryFile(dir=d,delete=False) as f:
 f.write(sys.stdin.buffer.read())
 os.fsync(f.fileno())
os.replace(f.name,d+'/lab11_scope.csv')
"""
    subprocess.run(["sudo","-n","-u","splunk","/usr/bin/python3","-I","-c",program],input=render(rows),check=True)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--dataset",choices=DS)
    p.add_argument("--episode")
    p.add_argument("--manifest-sha256")
    p.add_argument("--sets",type=Path,default=Path("sets"))
    p.add_argument("--publish",action="store_true")
    p.add_argument("--clear",action="store_true")
    a=p.parse_args()
    if a.clear:
        if a.dataset or a.episode or not a.publish:p.error("--clear --publish only")
        publish([])
    else:
        if not all([a.dataset,a.episode,a.manifest_sha256]):p.error("dataset, episode and trusted manifest digest required")
        records=snapshot(a.sets/a.dataset,a.dataset,a.episode,a.manifest_sha256)
        if a.publish:publish(records)
        print(json.dumps({"dataset":a.dataset,"rows":len(records),"categories":sorted(set(r[2] for r in records))}))
