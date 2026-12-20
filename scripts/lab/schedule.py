from admin import *
# Only this temporary replay search may be enabled.
name='LAB5-MULTI'
base='NS/admin/soc_lab/saved/searches'
op=sys.argv[1]
if op=='enable':
    spl=entries('NS/nobody/soc_lab/saved/searches/DET-01')[0]['content']['search'].replace('dataset_id="dev"','dataset_id="replay"')
    if 'dataset_id="replay"' not in spl or '1.0.2' not in spl:raise ValueError("version")
    settings=dict(search=spl,cron_schedule='* * * * *',is_scheduled='1',alert_type='number of events',alert_comparator='greater than',alert_threshold='0',actions='webhook',disabled='0')
    settings.update({'dispatch.earliest_time':'-30m','dispatch.latest_time':'now','alert.track':'1','alert.digest_mode':'1','action.webhook':'1','action.webhook.param.url':'http://192.168.238.1:8001/task5'})
    if name not in {x['name'] for x in entries(base+'?count=0')}:
        call(base,dict(name=name,**settings))
    else:call(base+'/'+name,settings)
    call(base+'/'+name+'/acl',{'sharing':'app','owner':'admin','perms.read':'admin,lab_reader','perms.write':'admin'})
elif op=='disable':
    base='NS/nobody/soc_lab/saved/searches'
    call(base+'/'+name,{'is_scheduled':'0','disabled':'1','actions':''})
    call(base+'/_reload',{})
elif op!='status':raise ValueError(op)
c=entries(base+'/'+name)[0]
print({k:c['content'].get(k) for k in ('disabled','is_scheduled','cron_schedule','alert_type','action.webhook','actions','next_scheduled_time')})
print(c['acl']['sharing'])
if op=='enable':call('NS/nobody/soc_lab/saved/searches/_reload',{})
