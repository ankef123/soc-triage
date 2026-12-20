"""Replay two dev login series using one offset. No index operations."""
from pathlib import Path
import json,time,datetime,collections,uuid
from normalize import save
rows=[json.loads(line) for line in Path('sets/dev/auth.jsonl').read_text().splitlines()]
groups=collections.defaultdict(list)
for e in rows:
    if e.get('status')=='failure':groups[e['namespace']].append(e)
chosen=[g for g in groups.values() if len(g)>=5 and len({e['user_id'] for e in g})==1][:2]
if len(chosen)!=2:raise ValueError("two series required")
# Each independent episode has its own constant shift.
run=uuid.uuid4().hex
output=[]
now=int(time.time())-10
for g in chosen:
    shift=now-max(int(e['ts']) for e in g)
    for e in g:
        t=int(e['ts'])+shift
        output.append(dict(e,ts=str(t),original_event_time=e['event_time'],replay_run_id=run,
           namespace=run+"-"+e['namespace'],dataset_id="replay",
           event_time=datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat().replace("+00:00","Z")))
save(Path("sets/replay/auth.jsonl"),''.join(json.dumps(e)+'\n' for e in output).encode())
print(run,len(output),now)
