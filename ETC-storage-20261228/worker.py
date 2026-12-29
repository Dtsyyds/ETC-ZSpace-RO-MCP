"""One V1.7.1 NAS scan. Private RAID writer. Independently locked local publications.
Execution is constrained to the two verified releases, an administrator-created unit,
read-only input and fixed output paths. There are no MCP arguments here.
"""
import sys,os,time,datetime as dt,signal,threading,logging,logging.handlers,traceback,errno
from pathlib import Path
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
from publisher import *
PERIOD=300
BOSS='1.7.1'
STANDBY='1.7.0'

def utc():return dt.datetime.now(dt.UTC).isoformat(timespec='seconds')
def stamp(s):return dt.datetime.fromisoformat(s).timestamp()
def reason(e):
 if isinstance(e,OSError):return errno.errorcode.get(e.errno,'io_error')
 if type(e).__name__ in ('RuntimeError','Refused','Fault','Problem'):
  v=str(e).split(' ',1)[0]
  if re.fullmatch('[a-zA-Z0-9_]{1,65}',v):return v
 return type(e).__name__

def audit(logger,step,**fields):
 m=dict(t=time_now(),event=step,**fields)
 logger.info(json.dumps(m,ensure_ascii=False,separators=(',',':')))
 if step in {'published','fault','watchdog'}:print(json.dumps(m,ensure_ascii=False,separators=(',',':')),flush=True)

def logging_for(dst):
 log=logging.getLogger('storage')
 log.setLevel(logging.INFO)
 p=dst/'state/worker.log'
 if os.path.lexists(p):private(p,'file')
 log.addHandler(logging.handlers.RotatingFileHandler(p,maxBytes=1024**2,backupCount=3,encoding='utf8'))
 return log

class Worker:
 def __init__(self,version,cfg):
  self.v=version; self.cfg=cfg; self.dst=V[version];self.local=self.dst/'state';self.rec=OPS/(version+'-last.json')
  self.info=OPS/(version+'-operation.json');self.log=logging_for(self.dst)
  self.role='writer' if version==BOSS else 'replica'
  self.start=time.monotonic();self.last=self.start;self.step='initializing'
  self.job={}; self.stop=threading.Event();self.tag=str(os.getpid())+'-'+str(time.monotonic_ns())
  self.rounds=read(self.local/'cycles.json',{}).get('scans',[])[-31:]
  self.result=read(self.rec,{})
  self.old=read(self.local/'status.json',{})
  self.fresh=False
 def note(self,step,**extra):
  self.last=time.monotonic();self.step=step
  write_json(self.info,dict(pid=os.getpid(),role=self.role,phase=step,updated=utc(),**extra))
 def emit(self,phase,**extra):
  prev=self.result
  base=dict(phase=phase,started_utc=self.started,last_scan_failed=False,updated_utc=utc(),
    last_success_utc=prev.get('scan',self.old.get('last_success_utc')),
    snapshot=prev.get('snapshot',self.old.get('snapshot')),role=self.role,
    last_failure=None,interval=PERIOD)
  base.update(extra)
  write_json(self.local/'status.json',base)
 def pulse(self):
  last=None
  while not self.stop.is_set():
   try:
    # Count the main thread alone. Heartbeats cannot mask a stuck scan.
    io=Path('/proc/self/task',str(os.getpid()),'io').read_bytes()
    if io!=last:last=io;self.last=time.monotonic()
    elapsed=time.monotonic()-self.last
    if elapsed>1800:
     write_json(self.local/'stall.json',dict(utc=utc(),reason='current_writer_no_progress_1800s'))
     audit(self.log,'watchdog',state=self.step);os._exit(75)
    write_json(self.local/'heartbeat.json',dict(utc=utc(),stage=self.step,role=self.role))
   except Exception:os._exit(74)
   self.stop.wait(10)
 def progress(self,ndirs,files):
  if time.monotonic()-getattr(self,'update',0)>20:
   self.update=time.monotonic()
   self.note('scanning',visited=ndirs,files=files)
   self.emit('scanning',visited=ndirs,files=files)
 def finish(self,m,start,ok,**extra):
  self.rounds.append(dict(worker_session=self.tag,start_mono_ns=start,end_mono_ns=time.monotonic_ns(),
   started_utc=self.started,snapshot=m.get('snapshot'),role=self.role,ok=ok,**extra))
  self.rounds=self.rounds[-32:];write_json(self.local/'cycles.json',dict(scans=self.rounds))
 def post(self,m,tc,start,adopt=False):
  # Duplicate copies are never made from an unsealed or mutable source.
  require(not self.result or stamp(m['scan'])>=stamp(self.result['scan']),'snapshot_regression')
  for k,d in m['files'].items():
   require(allowed(k) and d['inode']==ident(RAID/k),'seal_changed')
  self.note('publishing',snapshot=m['snapshot'])
  if self.v==BOSS:
   from keep_versions import save
   save(m)
  out=install(self.dst,m,tc,self.rec)
  self.result=out
  elapsed=round((time.monotonic_ns()-start)/1e9,3)
  self.emit('waiting',elapsed_s=elapsed,scan_duration_s=m.get('scan_duration_s'),published=out['published'])
  self.finish(m,start,True,adopt=adopt,elapsed_s=elapsed,scan_finished=m['scan'],published=out['published'],bytes_copied=out['copied_bytes'],changed=out['changed'],scan_duration_s=m.get('scan_duration_s'))
  audit(self.log,'published',role=self.role,scan=m['scan'],snapshot=m['snapshot'],seconds=elapsed,
   duration=m.get('scan_duration_s'),adopt=adopt,files=m['counts']['file'],pending=m['counts']['pending'],
   searchable=m['searchable'],sensors=m['sensors'],expected=m['expected'],bytes=out['copied_bytes'],
   new_files=m['counts']['new'],changed=m['counts']['changed'],sensor_results=m['sensor_results'])
  return out
 def mirror(self,tc,start):
  other=read(OPS/(BOSS+'-last.json'),{})
  if not other or self.result.get('issued')==other.get('issued'):
   if self.result and time.time()-stamp(self.result['scan'])>900 and not read(self.local/'status.json',{}).get('last_scan_failed'):
    self.emit('waiting',last_scan_failed=True,last_failure=dict(utc=utc(),reason='source_scan_overdue'))
   return 12
  with lock(RAID/'state/worker.lock',shared=True):
   m=read(RAID/'seal.json')
   require((m['issued'],m['snapshot'])==(other['issued'],other['snapshot']),'leader_not_published')
   validate_mount(tc,m['mid'])
   self.post(m,tc,start)
  return 12
 def leader(self,sync,tc,h,start):
  with sync.exclusive() as d:
   # One-time warm snapshot requires a passed independent local stdio trial.
   entry=read(OPS/'trial-passed.json',{})
   if not self.result and entry and (RAID/'seal.json').is_file():
    m=read(RAID/'seal.json')
    if digest(RAID/'seal.json')==entry['seal_sha'] and entry['snapshot']==m['snapshot']:
     with tc.public_root() as fd:same=tc.mount_id(fd)==m['mid']
     if same and all(allowed(k) and ident(RAID/k)==v['inode'] for k,v in m['files'].items()):
      self.post(m,tc,start,True);return PERIOD
   self.emit('scanning');self.note('scanning')
   validate_source(tc)
   state,report=sync.scan(d)
   if not report:raise RuntimeError(state['last_failure']['reason'])
   require(report['state']=='ok','catalog_partial')
   self.note('indexing',snapshot=report['snapshot'],counts=report['counts'])
   self.emit('indexing',working_snapshot=report['snapshot'])
   guard()
   job=sync.process_all(d)
   require(job.get('phase') in ('partial','completed'),'batch_processing_failed')
   issues=Counter(i.get('reason',i['state']) for i in job.get('rows',[]))
   write_json(OPS/'latest-job.json',dict(at=utc(),snapshot=report['snapshot'],results=issues))
   self.note('verifying',snapshot=report['snapshot'])
   m=seal(tc,self.cfg)
   require(m['snapshot']==report['snapshot'],'stale_publication')
   self.post(m,tc,start)
   return PERIOD
 def run(self,sync,tc,h):
  recover(self.dst)
  self.started=utc()
  # Never use an indexing status from a lost PID as evidence of current progress.
  for name in ('sensor-status','job','content'):
   p=self.local/(name+'.json');obj=read(p,{})
   if obj.get('phase')=='indexing':
    obj.update(phase='interrupted',interrupted_utc=utc());write_json(p,obj)
  self.note('starting')
  self.emit('waiting' if self.result else 'indexing',last_scan_failed=not self.result,last_failure=None if self.result else self.old.get('last_failure'))
  heartbeat=threading.Thread(target=self.pulse,daemon=True);heartbeat.start()
  failures=0
  try:
   while not self.stop.is_set():
    self.started=utc();start=time.monotonic_ns()
    try:
     self.step='checking'
     guard()
     if shutil.disk_usage(self.dst).free<5*GIB:raise RuntimeError('ssd_reserve')
     if self.v==BOSS:pause=self.leader(sync,tc,h,start)
     else:pause=self.mirror(tc,start)
     failures=0
    except Exception as exc:
     if (isinstance(exc,BlockingIOError) or reason(exc)=='refresh_busy') and self.step!='publishing':
      self.note('awaiting_lock',delay_s=15)
      self.stop.wait(15)
      continue
     failures+=1;pause=min(PERIOD,30*2**min(failures-1,4))
     msg=reason(exc)
     if any((p/'intent.json').exists() for p in (self.dst/'tmp').glob('raid-publish-*')):recover(self.dst)
     self.emit('waiting',last_scan_failed=True,last_failure=dict(utc=utc(),reason=msg))
     self.finish(self.result,start,False,reason=msg)
     audit(self.log,'fault',stage=self.step,reason=msg,retry_s=pause,where=[f'{Path(f.filename).name}@{f.lineno}' for f in traceback.extract_tb(exc.__traceback__)[-4:]])
    self.note('waiting',delay_s=pause,failures=failures,next_check_utc=(dt.datetime.now(dt.UTC)+dt.timedelta(seconds=pause)).isoformat(timespec='seconds'))
    self.stop.wait(pause)
  finally:self.stop.set();heartbeat.join(3)

def validate_source(tc):
 with tc.public_root() as root,tc.opened(root) as fd,os.scandir(fd) as stream:
  require(next(stream,None) is not None,'empty_mount')

def main():
 os.umask(0o077)
 eligible=[v for v,d in V.items() if sys.argv[1:]==[str(d/'sync_catalog.py'),'--watch','300','--log-local'] and Path.cwd()==d]
 require(len(eligible)==1,'unit_only')
 v=eligible[0];dst=V[v]
 require(Path(sys.executable)==dst/'.venv/bin/python' and os.getuid()==1000 and sys.flags.isolated,'wrong_runtime')
 private(OPS);dirs(dst)
 sys.path.insert(0,str(MG))
 import core
 cfg=core.load(v,False)
 require(cfg['root']==dst and len(cfg['tools'])==31 and 'sync_catalog.py'==cfg['sync']['file'],'wrong_release')
 sys.path.insert(0,str(dst))
 import sync_catalog as sync,team_catalog as tc,health as h
 require(str(Path(sync.__file__))==sys.argv[1],'entry_mismatch')
 with sync.exclusive():
  # Repair incomplete local swaps even if storage disappeared during shutdown.
  recover(dst)
  if v==BOSS:
   require(core.load(STANDBY,False)['storage']==cfg['storage'],'fallback_format')
   sync,tc,h=attach(v)
  Worker(v,cfg).run(sync,tc,h)
if __name__=='__main__':
 try:main()
 except Exception as e:print('worker_precheck',reason(e),flush=True);sys.exit(1)
