"""No secrets and no NAS writes. Human and JSON health for the local operator."""
from pathlib import Path
import sys,json,datetime as dt,subprocess as sp,os,contextlib,sqlite3
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
from publisher import *
sys.path.insert(0,str(MG))
import core
def space(path):return round(shutil.disk_usage(path).free/GIB,2)
def check():
 out={'time':time_now(),'root_free_gib':space(OPS),'sync':{},'warnings':[]}
 monitor=read(OPS/'safety.json',{})
 out['safety']=monitor
 out['warnings'].extend(monitor.get('alerts',[]))
 if not monitor or time.time()-dt.datetime.fromisoformat(monitor['time']).timestamp()>720:out['warnings'].append('monitor_stale')
 if out['root_free_gib']<100:out['warnings'].append('root_under_100GiB')
 try:
  info=guard();out['raid']=dict(free_gib=space(RAID),uuid=info[0],ok=True,members=5)
  cur={}
  for k,names in [('status','phase started_utc last_success_utc last_scan_failed last_failure elapsed_s'),('job','phase total pending failed updated_batches skipped_batches'),('content','phase counts'),('sensor-status','phase built reused failed pending')]:
   q=read(RAID/'state'/(k+'.json'),{})
   cur[k]={n:q[n] for n in names.split() if n in q}
  out['work']=cur
  out['history']=read(DEPOT/'backup/generations/order.json',{}).get('generations',[])
 except Exception as e:
  out['raid']=dict(ok=False,reason=str(e) if type(e)==RuntimeError else type(e).__name__);out['warnings'].append('RAID')
 try:
  n=core.mount();out['mount']={k:n.get(k) for k in ('id','source','flags','type')}
 except Exception:out['warnings'].append('CIFS')
 try:
  s=json.loads(sp.check_output([str(MG/'mcp'),'status'],stderr=sp.DEVNULL,timeout=25))
  if 'version' not in s and 'result' in s:s=s['result']
  out['production']={k:s.get(k) for k in ('version','supervisor','active','clients','client','tree','health')}
  out['production']['storage_fault']=s.get('storage',{}).get('fault')
  if out['production']['storage_fault']:out['warnings'].append(out['production']['storage_fault'])
  if not s.get('active') or len(s.get('clients',[]))!=1 or not s.get('health',{}).get('ready'):out['warnings'].append('TUNNEL')
 except Exception:out['warnings'].append('MANAGER')
 for v,r in V.items():
  o=out['sync'][v]={}
  dropin=(HOME/'.config/systemd/user'/('etc-zspace-next-sync-'+v.replace('.','-')+'.service.d')/'80-raid-20261228.conf').is_file()
  try:
   cfg=core.load(v,False);sy=core.sync(cfg)
   o.update(role=('single_writer' if r==LIVE else 'local_replica') if dropin else 'original_writer',unit=cfg['unit'],tools=len(cfg['tools']))
   o.update({k:sy[k] for k in ('lock_held','active','healthy','phase','last_success','age_s','scan_age_s','last_failure','job','content')})
   o.update({k:sy['service'].get(k) for k in ('MainPID','NRestarts','ActiveState','Nice','UnitFileState')})
   if not (sy['active'] and sy['lock_held'] and (sy['age_s'] or 0)<=45 and sy['age_s'] is not None):out['warnings'].append(v+':worker')
   if not sy.get('healthy'):out['warnings'].append(v+':native_gate')
   if not dropin:
    out['warnings'].append(v+':outside_raid_workflow')
    continue
   if v=='1.7.0' and out['sync'].get('1.7.1',{}).get('role')=='original_writer':
    o['role']='frozen_replica'
    out['warnings'].append(v+':frozen_replica')
   recent=read(OPS/(v+'-last.json'),{})
   o['last_publication']={k:y for k,y in recent.items() if k not in ('materialized','counts')}
   o['operation']=read(OPS/(v+'-operation.json'),{})
   with contextlib.closing(core.db(cfg,'catalog')) as c,contextlib.closing(core.db(cfg,'text')) as t:
    a,b=[json.loads(x.execute('select value from info').fetchone()[0]) for x in [c,t]]
    origin=read(r/'state/origins.json')
    o['db_match']=a['snapshot']==b['snapshot']==origin.get('snapshot')==recent.get('snapshot') and a['mount_id']==b['mount_id']==origin.get('mount_id')==out.get('mount',{}).get('id')
    if not o['db_match']:out['warnings'].append(v+':snapshots')
    o['local']=dict(snapshot=a['snapshot'],counts=a['counts'],shards=a['formats'].get('mcap'),candidates=a['candidates'],text=b['counts'],segments=b['segments'],searchable=t.execute('select count(*) from docs where segments>0').fetchone()[0])
    o['verified_paths']=len(recent.get('materialized',{}))
    o['current_identities']=bool(o['verified_paths']) and all(allowed(k) and ident(r/k)==x['inode'] for k,x in recent['materialized'].items())
    if not o['current_identities']:out['warnings'].append(v+':materialization')
  except Exception as e:
   o['error']=type(e).__name__;out['warnings'].append(v+':check_error')
 if all(v.get('role') in ('single_writer','local_replica')for v in out['sync'].values()):
  try:
   capacity=[]
   for r in V.values():
    physical=sum(f.stat().st_size for k in ('state','index','checkpoints') for f in (r/k).iterdir() if f.is_file())
    capacity.append((2*physical+GIB,(r/'state/content.sqlite3').stat().st_size))
   need={'both':max(x[0]for x in capacity)+sum(x[1]for x in capacity)+GIB,'single':sum(capacity[0])+GIB}
   free=shutil.disk_usage(OPS).free
   out['rollback_estimate_gib']={k:round(n/GIB,2)for k,n in need.items()}
   for label,n in need.items():
    if free<=n:out['warnings'].append('rollback_'+label+'_space')
  except Exception:out['warnings'].append('rollback_estimate_unknown')
 try:
  from capacity import collect
  cap,early=collect()
  out['publication_capacity']=cap
  out['warnings'].extend(early)
 except Exception:out['warnings'].append('space_estimate_unavailable')
 return out
if __name__=='__main__':print(json.dumps(check(),ensure_ascii=False,indent=2))
