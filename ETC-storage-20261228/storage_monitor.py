"""Read-only disk and service checks. Only an operator-owned snapshot and edge events are written."""
import os,sys,shlex,subprocess as sp,json,datetime as dt,re,shutil,stat,time
from pathlib import Path
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
from publisher import read,lock,allowed,ident,FIXED
from raid_paths import *
BLK='org.freedesktop.UDisks2'
def call(*args):
 p=sp.run(['/usr/bin/busctl','--system','--timeout=5','--json=short',*args],env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},capture_output=True,text=True,timeout=8,check=True)
 return json.loads(p.stdout)['data']
def smart(d):
 drive=call('get-property',BLK,'/org/freedesktop/UDisks2/block_devices/'+d,BLK+'.Block','Drive')
 if isinstance(drive,list):drive=drive[0]
 require(isinstance(drive,str) and drive.startswith('/org/freedesktop/UDisks2/drives/'),'drive_unavailable')
 values=call('call',BLK,drive,BLK+'.Drive.Ata','SmartGetAttributes','a{sv}','0')[0]
 raw={n:int(v) for n,_,_,_,_,_,v,*_ in values if n in (5,197,198,199)}
 def prop(name):
  x=call('get-property',BLK,drive,BLK+'.Drive.Ata',name)
  return x[0] if isinstance(x,list) else x
 return dict(pending=raw.get(197),offline_uncorrectable=raw.get(198),reallocated=raw.get(5),crc=raw.get(199),failing=prop('SmartFailing'),updated=prop('SmartUpdated'))
def publication(version,d,mount,warnings,st,act):
 # No data body reads or directory walks. Validate the sealed identities and the actual mount ID.
 rec=read(OPS/(version+'-last.json'),{})
 if not rec:return {'present':False}
 scan=round(time.time()-dt.datetime.fromisoformat(rec['scan']).timestamp())
 age=round(time.time()-dt.datetime.fromisoformat(rec['published']).timestamp())
 x=dict(present=True,age_s=age,scan_age_s=scan,snapshot=rec['snapshot'],sensors=rec.get('sensors'),catalog_shards=rec.get('catalog_shards'))
 if mount is not None and rec['mid']!=mount['id']:warnings.append(version+'_mount_changed')
 if scan>900 or scan<-5:warnings.append(version+'_scan_not_recent')
 if age>3600 or age<-5:warnings.append(version+'_old_publication')
 if rec.get('batches_summary',{}).get('failed') or rec.get('sensor_summary',{}).get('failed'):warnings.append(version+'_input_partial')
 if rec.get('batches_summary',{}).get('pending') or rec.get('sensor_summary',{}).get('pending'):warnings.append(version+'_settling')
 if act.get('phase')!='publishing':
  files=rec.get('materialized',{})
  current=set('state/'+k for k in FIXED)<=set(files) and st.get('snapshot')==rec['snapshot'] and all(allowed(n) and ident(d/n)==r['inode'] for n,r in files.items())
  x.update(verified_file_identities=len(files),matches=current)
  if not current:warnings.append(version+'_publication_mismatch')
 return x
def run():
 private(OPS)
 path=OPS/'safety.json';prev=read(path,{})
 warnings=[];v={'time':time_now(),'disks':{},'sync':{},'root_free_gib':round(shutil.disk_usage(OPS).free/GIB,2)}
 if v['root_free_gib']<10:warnings.append('root_critical')
 elif v['root_free_gib']<30:warnings.append('root_low')
 try:
  guard()
  v['raid_free_gib']=round(shutil.disk_usage(RAID).free/GIB,2)
  try:
   state=read(RAID/'state/status.json')
   v['source_scan']={k:state.get(k) for k in ['phase','last_scan_failed','last_success_utc','started_utc']}
   signal=state.get('last_failure') or {}
   if signal and state.get('last_scan_failed'):
    code=signal.get('reason','unknown')
    if not re.fullmatch(r'[a-zA-Z0-9_]{1,64}',code):code='unknown'
    v['source_scan']['last_failure']={'reason':code,'utc':signal.get('utc')}
    warnings.append('source_scan_retry_'+code)
  except Exception:warnings.append('scan_state_unavailable')
  members=sorted(x.name for x in (Path('/sys/fs/btrfs')/UUID/'devices').iterdir())
  require(len(members)==5,'members')
  for d in members:
   require(re.fullmatch('[A-Za-z0-9_-]+',d),'unknown_name')
   try:
    x=smart(d);v['disks'][d]=x
    for k in ['failing','pending','offline_uncorrectable','reallocated','crc']:
     if x[k]:warnings.append(d+'_'+k+'_'+str(x[k]))
    if not x['updated'] or time.time()-x['updated']>7200:warnings.append(d+'_smart_stale')
   except Exception:warnings.append(d+'_smart_unknown')
 except Exception as e:warnings.append('raid_unavailable_or_device_error')
 mount=None
 try:
  sys.path.insert(0,str(MG))
  import core
  mount=core.mount()
  v['mount']=mount
  try:
   stats=Path('/proc/fs/cifs/Stats')
   if os.access(stats,os.R_OK):
    p=re.search(r'([0-9]+) session ([0-9]+) share reconnects',stats.read_text())
    if p:v['global_cifs_reconnects']=list(map(int,p.groups()))
  except OSError:pass
 except Exception:warnings.append('nas_mount_invalid')
 for version,d in V.items():
  try:
   hb=read(d/'state/heartbeat.json',{})
   age=round(time.time()-dt.datetime.fromisoformat(hb['utc']).timestamp())
   fd=os.open(d/'state/worker.lock',os.O_RDONLY|os.O_NOFOLLOW)
   try:
    try:fcntl.flock(fd,fcntl.LOCK_NB|fcntl.LOCK_SH);held=False
    except BlockingIOError:held=True
   finally:os.close(fd)
   st=read(d/'state/status.json')
   act=read(OPS/(version+'-operation.json'),{})
   v['sync'][version]=dict(age=age,locked=held,phase=act.get('phase'),last_publication=st.get('last_success_utc'))
   if not held or not (-2<=age<=45):warnings.append(version+'_no_heartbeat')
   if act.get('failures'):warnings.append(version+'_retrying')
   if (HOME/'.config/systemd/user'/('etc-zspace-next-sync-'+version.replace('.','-')+'.service.d')/'80-raid-20261228.conf').is_file():
    pub=publication(version,d,mount,warnings,st,act)
    v['sync'][version]['publication']=pub
    if not pub['present']:warnings.append(version+'_no_publication')
   else:v['sync'][version]['mode']='local_original'
  except Exception:warnings.append(version+'_state_unavailable')
 # Retain the last real failure recorded by this worker across retries.
 try:
  cycles=read(LIVE/'state/cycles.json',{}).get('scans',[])
  if cycles and cycles[-1].get('role')=='writer':
   current=[c for c in cycles if c.get('worker_session')==cycles[-1]['worker_session']]
   faults=[c for c in current if not c.get('ok')]
   if faults:
    bad=faults[-1]
    v['writer_fault']=dict(reason=bad.get('reason'),since=bad.get('started_utc'),
      recovered=bool(cycles[-1].get('ok')),last_good=next((c.get('published') for c in reversed(current) if c.get('ok')),None))
    if not v['writer_fault']['recovered']:warnings.append('awaiting_validated_publication')
 except Exception:warnings.append('writer_cycles_unavailable')
 # Nonblocking estimate only. Neither a gate nor permission to revert.
 try:
  from capacity import collect
  cap,early=collect()
  v['publication_capacity']=cap
  warnings.extend(early)
 except Exception:warnings.append('space_estimate_unavailable')
 v['alerts']=sorted(warnings);write_json(path,v)
 if prev.get('global_cifs_reconnects') and v.get('global_cifs_reconnects') and prev['global_cifs_reconnects']!=v['global_cifs_reconnects']:
  print('Host CIFS reconnect counts changed',v['global_cifs_reconnects'],flush=True)
 if prev.get('alerts')!=v['alerts']:
  print(('ETC storage alerts '+' '.join(v['alerts'])) if warnings else 'ETC storage checks clear',flush=True)
 return v
if __name__=='__main__':
 os.umask(0o077)
 with lock(OPS/'safety.lock',create=True):run()
