"""Administrative commands for the two index units only. Never operates on the tunnel."""
import os,sys,time,subprocess as sp,json
from pathlib import Path
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
sys.path.insert(1,'/home/mcp-example/ETC-ZSpace-deploy-next')
from publisher import *
os.umask(0o077)
UNITS=HOME/'.config/systemd/user'
NAME='80-raid-20261228.conf'
CODE=['worker.py','publisher.py','raid_paths.py','keep_versions.py']
SPECS=OPS/'units'
def user(*args,strict=True):
 return sp.run(['/usr/bin/systemctl','--user',*args],check=strict,capture_output=True,text=True,timeout=170).stdout.strip()
def unit(v):return 'etc-zspace-next-sync-'+v.replace('.','-')+'.service'
def path(v):return UNITS/(unit(v)+'.d')/NAME
def src(v):return SPECS/(unit(v)+'.d')/NAME
def ensure_original(v):
 p=UNITS/unit(v)
 private(p,'file')
 require(digest(p)==digest(OPS/'pre'/unit(v)),'original_unit_changed')
 others=user('show',unit(v),'-p','DropInPaths','--value')
 require(others in ('',str(path(v))),'additional_dropin')
def inspect(v):
 p=path(v);ensure_original(v)
 if os.path.lexists(p):
  private(p,'file');private(p.parent)
  require(digest(p)==digest(src(v)),'unexpected_override')
  return True
 return False
def checkcode():
 private(OPS/'worker.sha256','file')
 sp.run(['/usr/bin/sha256sum','--quiet','--strict','--check',OPS/'worker.sha256'],check=True)
def prepare():
 for v in V:
  require(not inspect(v),'already_installed')
 SPECS.mkdir(mode=0o700,exist_ok=True)
 for f in CODE:private(OPS/f,'file')
 (OPS/'worker.sha256').write_text(''.join(digest(OPS/f)+'  '+str(OPS/f)+'\n' for f in CODE))
 checkcode()
 for v,d in V.items():
  unitfile=UNITS/unit(v)
  tmp=SPECS/unit(v)
  tmp.write_bytes(unitfile.read_bytes())
  src(v).parent.mkdir(exist_ok=True)
  cmd=next(x for x in tmp.read_text().splitlines() if x.startswith('ExecStart='))
  fragment=cmd.replace(' -I -B ',' -I -B '+str(OPS/'worker.py')+' ')
  require(str(OPS/'worker.py')+' '+str(d/'sync_catalog.py')+' --watch 300 --log-local' in fragment,'base_unit')
  src(v).write_text('[Service]\nExecStartPre=/usr/bin/sha256sum --strict --quiet --check '+str(OPS/'worker.sha256')+'\nExecStart=\n'+fragment+'\n')
 env=dict(os.environ);env['SYSTEMD_UNIT_PATH']=str(SPECS)+':'
 sp.run(['/usr/bin/systemd-analyze','--user','verify',*[str(SPECS/unit(v)) for v in V]],env=env,check=True)
 print('user units verified',*V)
def safe_to_stop(v):
 f=OPS/(v+'-operation.json')
 if not inspect(v) or not user('show',unit(v),'-p','ActiveState','--value')=='active':return
 require(not list((V[v]/'tmp').glob('raid-publish-*')),'active_publication')
 require(read(f,{}).get('phase') in ['waiting','awaiting_lock'],'wait_for_completed_cycle')
def install_units():
 guard();checkcode()
 require(read(OPS/'trial-passed.json')['seal_sha']==digest(RAID/'seal.json'),'trial_not_current')
 require((OPS/'backup.verified').is_file() and (OPS/'publish-tests.json').is_file(),'missing_preflight')
 for v in V:
  require(not inspect(v) and user('show',unit(v),'-p','ActiveState','--value') in ('inactive','failed'),'existing_writer')
  require(user('is-enabled',unit(v))=='enabled','unit_not_enabled')
  with lock(V[v]/'state/worker.lock'):pass
 with lock(RAID/'state/worker.lock'):pass
 changed=[]
 try:
  for v in V:
   p=path(v);p.parent.mkdir(mode=0o700,exist_ok=True)
   private(p.parent)
   with p.open('xb') as f:
    changed.append(p);f.write(src(v).read_bytes());f.flush();os.fsync(f.fileno())
   flushdir(p.parent)
  user('daemon-reload')
  for v in V:
   require(inspect(v) and user('show',unit(v),'-p','DropInPaths','--value')==str(path(v)),'not_loaded')
 except Exception:
  for p in changed:p.unlink()
  user('daemon-reload');raise
 for v in V:
  user('start',unit(v))
 print('unit overrides active',time_now())
def rollback_report():
 # Pure inspection of local units, local published identities, thresholds and NAS flags.
 # Never touches the RAID, signals existing processes or mounts a storage device.
 out={'checked':time_now(),'operation':'preview','units':{},'blockers':[]}
 import core
 try:mount=core.mount();out['mount']=mount
 except Exception:mount={};out['blockers'].append('nas_unavailable')
 budget=[]
 for v,d in V.items():
  fields=out['units'][v]={}
  try:
   require(inspect(v),'not_managed')
   s=user('show',unit(v),'-p','ActiveState','--value')
   op=read(OPS/(v+'-operation.json'),{})
   fields.update(state=s,phase=op.get('phase'),override=True)
   if s not in ('active','inactive','failed'):out['blockers'].append(v+'_transition')
   if s=='active' and op.get('phase') not in ['waiting','awaiting_lock']:out['blockers'].append(v+'_wait_for_idle')
   if s=='active' and list((d/'tmp').glob('raid-publish-*')):out['blockers'].append(v+'_staging')
   rec=read(OPS/(v+'-last.json'))
   require(rec['mid']==mount.get('id'),'remount_rescan_required')
   items=rec['materialized']
   require(set('state/'+k for k in FIXED)<=set(items) and all(allowed(k) and ident(d/k)==row['inode'] for k,row in items.items()),'changed_local_files')
   fields.update(snapshot=rec['snapshot'],files=len(items))
   for name in ('job','content','sensor-status'):
    db=read(d/'state'/(name+'.json'))
    require(db['phase'] in ('completed','partial') and db['snapshot']==rec['snapshot'],'await_publication')
   for nm in ('catalog','content'):
    with closing(sqlite3.connect((d/'state'/(nm+'.sqlite3')).as_uri()+'?mode=ro&immutable=1',uri=True)) as c:
     m=json.loads(c.execute('select value from info').fetchone()[0])
     require(m['snapshot']==rec['snapshot'] and m['mount_id']==rec['mid'],'database_generation')
   total=sum(f.stat().st_size for k in ('state','index','checkpoints') for f in (d/k).iterdir() if f.is_file())
   fields.update(original_writer_min_bytes=2*total+GIB,free=shutil.disk_usage(d).free)
   budget.append((2*total+GIB,(d/'state/content.sqlite3').stat().st_size))
  except Exception as exc:out['blockers'].append(v+'_'+(str(exc) if type(exc)==RuntimeError and re.fullmatch('[a-z_]{1,48}',str(exc)) else type(exc).__name__))
 if len(budget)==2:
  # Permit both independent SSD writers to stage work simultaneously.
  out['required_free']=max(x[0] for x in budget)+sum(x[1] for x in budget)+GIB
  out['free']=shutil.disk_usage(OPS).free
  if out['free']<=out['required_free']:out['blockers'].append('need_more_ssd_space')
 out['ready']=not out['blockers']
 return out
def rollback():
 # Always preserve the latest sealed SSD copies. No RAID mount is required.
 report=rollback_report()
 require(report['ready'],'rollback_precheck_failed')
 for v in V:safe_to_stop(v)
 changed=[]
 try:
  user('stop',*(unit(v) for v in reversed(V)))
  for v,d in V.items():
   require(user('show',unit(v),'-p','ActiveState','--value') in ('inactive','failed'),'stop_pending')
   with lock(d/'state/worker.lock'):recover(d)
   require(inspect(v),'not_managed')
  require(rollback_report()['ready'],'changed_before_restore')
  for v in V:
   path(v).unlink();changed.append(v);flushdir(path(v).parent)
  user('daemon-reload')
  for v in V:require(not inspect(v),'unit_restore')
 except Exception:
  for v in changed:
   p=path(v)
   if not os.path.lexists(p):
    with p.open('xb') as f:f.write(src(v).read_bytes());f.flush();os.fsync(f.fileno())
    flushdir(p.parent)
  user('daemon-reload')
  for v in V:
   if inspect(v) and report['units'][v]['state']=='active':user('start',unit(v),strict=False)
  raise
 # A writer already running in local mode must never be interrupted to revert a peer.
 for v in V:user('start',unit(v))
 print('original SSD writers selected',time_now())
if __name__=='__main__':
 with lock(OPS/'admin.lock',create=True):
  if sys.argv[1:]==['prepare']:prepare()
  elif sys.argv[1:]==['enable']:install_units()
  elif sys.argv[1:]==['restore-check']:
   r=rollback_report();print(json.dumps(r,ensure_ascii=False,indent=2))
   if not r['ready']:raise SystemExit(3)
  elif sys.argv[1:]==['restore-local','--apply']:rollback()
  elif sys.argv[1:]==['verify']:
   checkcode()
   for v in V:print(unit(v),inspect(v),user('show',unit(v),'-p','ActiveState','--value'))
  else:raise SystemExit('prepare | enable | verify | restore-local')
