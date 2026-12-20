"""Evaluator only. Join diagnostic keys outside Git and Splunk. Never modify frozen passports."""
import collections,json,sys,hashlib
from pathlib import Path
from normalize import save
summary={}
for ds in ["dev","pilot","control_a","control_b"]:
    read=Path("review")/(ds+".jsonl")
    m=json.loads((Path("sets")/ds/"manifest.json").read_text())
    if hashlib.sha256(read.read_bytes()).hexdigest()!=m['reference_sha256']:raise ValueError("passport drift")
    cards=[json.loads(line) for line in read.read_bytes().splitlines()]
    result=json.loads(Path("final-"+ds+".json").read_bytes())
    searches={s["name"]:s for s in result if s.get("name","").startswith("DET-")}
    if len(searches)!=4 or any(s["status"] not in ("ok","empty") for s in searches.values()):raise ValueError("search failed")
    seen=collections.defaultdict(list)
    for rule,r in searches.items():
        for key in r["keys"]:
            if key['rule_id']!=rule: raise ValueError(rule)
            seen[key["namespace"]].append(dict(rule=rule,sid=r["sid"],key=key["key"]))
    missing=collections.Counter()
    extra=collections.Counter()
    total=0
    for card in cards:
        obs=seen.pop(card["namespace"],[])
        card["observed_detection"]=obs
        card["alert"]=[x["key"] for x in obs]
        expected=collections.Counter(card["expected_detection"])
        actual=collections.Counter(x['rule'] for x in obs)
        for k,n in (expected-actual).items():missing[card["template_id"]+"/"+k]+=n
        extra.update(actual-expected)
        total+=int(expected==actual)
    save(Path("review")/(ds+".observed.jsonl"),b''.join((json.dumps(c,ensure_ascii=False)+"\n").encode() for c in cards))
    summary[ds]=dict(cases=len(cards),exact=total,missing=missing,extra=extra,negative=m["negative"],
        unexpected_namespaces=len(seen),duplicates=sum(s['duplicates'] for s in searches.values()),
        rows={k:v['rows'] for k,v in searches.items()})
print(json.dumps(summary,indent=2))
