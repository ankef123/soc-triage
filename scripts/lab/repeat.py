from admin import *
sid=sys.argv[1]
if not re.fullmatch('[a-zA-Z0-9._:-]+',sid):raise ValueError('sid')
row=call('/search/v2/jobs/'+sid+'/results?count=1')['results'][0]
if row['dataset_id']!='replay' or row['rule_id']!='DET-01':raise ValueError('scope')
payload=json.dumps(dict(sid=sid,result=row)).encode()
with client.open(req.Request('http://192.168.238.1:8001/task5',data=payload,headers={'Content-Type':'application/json'}),timeout=4) as response:
    print('repeat',response.status)
