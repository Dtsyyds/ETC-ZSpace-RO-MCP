"""Transfer only sealed local data. Publish under the existing foreground lock.
No data root, argument, path or code comes from the network.
"""
from raid_paths import *
import re,errno,ctypes,shutil,tempfile,uuid,struct,sqlite3
from contextlib import contextmanager,closing
from collections import Counter
STRUCT=struct.Struct('<8sI32s')
FIXED={'catalog.sqlite3','content.sqlite3','origins.json','sensor-status.json','sensors.json','content.json','job.json','links.json'}
def allowed(path):
 k,div,n=path.partition('/')
 return bool(div and ((k=='state' and n in FIXED) or
    (k=='sensors' and re.fullmatch(r'[0-9a-f]{64}\.s14',n)) or
    (k=='index' and re.fullmatch(r'batch-[0-9a-f]{64}\.idx',n)) or
    (k=='checkpoints' and re.fullmatch(r'[0-9a-f]{64}-p[0-9]{1,3}\.bin',n))))
def ident(p):
 s=private(p,'file')
 return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(p,default=None):
 try:private(p,'file')
 except FileNotFoundError:
  if default is not None:return default
  raise
 with p.open('rb') as f:return json.load(f)
def check_shard(p):
 sig,limit={'index':(b'ETCIDX11',256<<10),'sensors':(b'ETCTIM14',8<<20),'checkpoints':(b'ETC12CP1',1<<20)}[p.parent.name]
 with p.open('rb') as f:
  magic,n,h=STRUCT.unpack(f.read(STRUCT.size))
  require(magic==sig and 0<n<=limit and hashlib.file_digest(f,'sha256').digest()==h,'integrity_sidecar')
  f.seek(STRUCT.size);meta=json.loads(f.read(n))
 if p.parent.name=='sensors':require(meta['key']==p.stem and meta['format']=='time14.1' and p.stat().st_size==STRUCT.size+n+meta['count']*31,'invalid_sensor')
 elif p.parent.name=='index':require(meta['batch']==p.stem[6:] and not meta.get('error'),'invalid_index')
 else:require(meta['batch']+'-p'+str(meta['part'])==p.stem,'invalid_checkpoint')
def locked_file(p,create=False):
 f=os.fdopen(os.open(p,os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK|(os.O_RDWR|os.O_CREAT if create else os.O_RDONLY),0o600),'r+b' if create else 'rb')
 private(p,'file')
 return f
@contextmanager
def lock(p,create=False,wait=False,shared=False):
 with locked_file(p,create) as f:
  fcntl.flock(f,(fcntl.LOCK_SH if shared else fcntl.LOCK_EX)|(0 if wait else fcntl.LOCK_NB))
  yield f
def validate_mount(tc,mid):
 with tc.public_root() as fd,tc.opened(fd) as directory,os.scandir(directory) as entries:
  require(tc.mount_id(fd)==mid,'mount_changed')
  require(next(entries,None) is not None,'empty_mount')
def seal(tc,cfg):
 guard()
 a=RAID/'state'; span={}
 for nm in ('catalog','content'):
  p=a/(nm+'.sqlite3')
  private(p,'file')
  require(not any(p.parent.glob(p.name+'-*')),'unpublished_database')
  with closing(tc.reader(p)) as c:
   meta=tc.meta(c);span[nm]=meta
   if nm=='catalog':
    require(meta['state']=='ok' and meta['counts']['file']>0 and meta['counts']['dir']>0 and not meta.get('skipped'),'catalog_not_complete')
    require(c.execute('select count(*) from items').fetchone()[0]==meta['counts']['file']+meta['counts']['dir']+1,'catalog_size')
    valid={r[0] for r in c.execute('select id from datasets where pending=0')}
    doc_live={r[0]:r[1] for r in c.execute("select id,revision from items where kind='file' and stable")}
    expected_count=c.execute("select count(*) from datasets").fetchone()[0]
    catalog_items=c.execute("select count(*) from items where kind='file' and marker='mcap'").fetchone()[0]
    known={hashlib.sha256(json.dumps(['time14.1',*r],separators=(',',':'),ensure_ascii=False).encode()).hexdigest() for r in c.execute("select dataset,id,revision from items where stable and marker='mcap' and dataset is not null")}
    mid=meta['mount_id'];snap=meta['snapshot']
   else:
    require(meta['snapshot']==snap and meta['mount_id']==mid and meta['mode']=='auto' and meta['version']==cfg['storage']['parser_version'] and meta['segments']>0 and meta.get('selection')=='auto','text_not_current')
    require(not meta['counts'].get('retry'),'content_retry')
    span['searchable']=c.execute('select count(*) from docs where segments>0').fetchone()[0]
    require(all(doc_live.get(i)==r for i,r in c.execute('select id,revision from docs')),'text_revision_mismatch')
    require(sum(meta['counts'].get(k,0) for k in ['settling','ok','partial','rejected','unsupported'])==span['catalog']['counts']['file'],'content_coverage')
 validate_mount(tc,mid)
 for name in ['origins','links','content','job','sensor-status','sensors']:
  v=read(a/(name+'.json'));require(v.get('snapshot')==snap,name+'_inconsistent')
  if name=='origins':
   require(v['mount_id']==mid and v['parser']==2,'origins_mount')
   require(all(doc_live.get(k)==x['expected_revision'] for k,x in v['rows'].items()),'origin_revision_mismatch')
  if name=='job':
   require(v['total']==v['finished_batches']==expected_count and v['skipped_batches']+v['updated_batches']+v['failed']+v['pending']==expected_count,'batch_coverage')
   batch_ok=v['skipped_batches']+v['updated_batches']
   job_summary={k:v[k] for k in ('failed','pending','skipped_batches','updated_batches','total')}
  if name=='sensor-status':sensor_summary={k:v[k] for k in ['built','reused','failed','pending']}
  if name in ('job','sensor-status','content'):require(v['phase'] in ('completed','partial'), 'job_not_finished')
  if name=='links':require(not v.get('failed'),'links_failed')
  if name=='sensors':
   reasons=Counter(str(x.get('reason','ok')) for x in v['parts'])
   success={hashlib.sha256(json.dumps(['time14.1',x['dataset'],x['file'],x['revision']],separators=(',',':'),ensure_ascii=False).encode()).hexdigest() for x in v['parts'] if x.get('action') in ('built','reused')}
   require(success<=known and len(success)==v['built']+v['reused'],'sensor_identity')
   require(all(v[key]==number for key,number in sensor_summary.items()),'sensor_counts')
   require(not (set(reasons)&{'EACCES','EPERM','ENOENT','ENOSPC','catalog_stale','index_stale','stale_revision','mount_changed','foreign_mount','EIO','network_unavailable','ETIMEDOUT','ESTALE'}),'sensor_retry')
 prev=read(RAID/'seal.json',{})
 paths=['state/'+n for n in FIXED]
 for d,glob in [('sensors','*.s14'),('checkpoints','*.bin'),('index','*.idx')]:
  for p in (RAID/d).glob(glob):
   path=d+'/'+p.name
   require(allowed(path),'invalid_shard_name')
   if d=='sensors' and p.stem not in success:continue
   if d=='index' and p.stem[6:] not in valid:continue
   if d=='checkpoints' and p.name[:64] not in valid:continue
   paths.append(path)
 files={}; verify_time=time.time()
 for name in sorted(paths):
  p=RAID/name
  inode=ident(p);old=prev.get('files',{}).get(name,{})
  if old.get('inode')==inode and 0<=verify_time-old.get('checked',0)<86400:
   files[name]=old;continue
  if not name.startswith('state/'):check_shard(p)
  if name.endswith('.sqlite3'):
   with closing(tc.reader(p)) as c:
    require([tuple(x) for x in c.execute('PRAGMA quick_check')]==[('ok',)],'sqlite_integrity')
  files[name]=dict(inode=inode,sha=digest(p),checked=verify_time)
  require(ident(p)==inode,'changed_during_hash')
 ns=sum(n.startswith('sensors/') for n in files)
 ni=sum(n.startswith('index/') for n in files)
 require(ns>=cfg['minimum']['shards'] and ni>=cfg['minimum']['batches'],'coverage_regressed')
 require(ns==len(success) and ni>=batch_ok and sum(n.startswith('checkpoints/') for n in files)>=cfg['minimum']['shards'],'time_coverage')
 require(ns>=cfg['minimum']['shards'] and batch_ok>=cfg['minimum']['batches'],'recent_coverage')
 status=read(a/'status.json');require(status['phase']=='completed' and status['snapshot']==snap and not status['last_scan_failed'],'source_scan_failed')
 validate_mount(tc,mid)
 result=dict(issued=time_now(),scan_duration_s=status['elapsed_s'],batches_summary=job_summary,sensor_summary=sensor_summary,catalog_shards=catalog_items,snapshot=snap,mid=mid,files=files,counts=span['catalog']['counts'],searchable=span['searchable'],batches=ni,sensors=ns,expected=len(known),sensor_results=reasons,scan=span['catalog']['finished_utc'])
 write_json(RAID/'seal.json',result)
 return result
def exchange(a,b):
 libc=ctypes.CDLL(None,use_errno=True)
 if libc.renameat2(-100,os.fsencode(a),-100,os.fsencode(b),2):
  e=ctypes.get_errno();raise OSError(e,os.strerror(e))
def dirs(base):
 private(base)
 for n in ['tmp','index','state','sensors','checkpoints']:
  require(private(base/n).st_dev==base.stat().st_dev,'not_local')
def mkpath(dst,q,name):
 require(allowed(name),'invalid_local_output')
 return dst/name,q/name.replace('/','--')
def restore_locked(dst,q):
 txn=read(q/'intent.json')
 require(txn['root']==str(dst),'wrong_recovery_root')
 for entry in reversed(txn['changes']):
  target,t=mkpath(dst,q,entry['name'])
  old=entry['old'];new=entry['new']
  now=ident(target)[:2] if os.path.lexists(target) else None
  if now==old:continue
  require(now==new,'transaction_target_changed')
  if old:
   require(ident(t)[:2]==old,'transaction_backup_changed')
   if new is None:os.rename(t,target)
   else:exchange(t,target)
  else:os.rename(target,t)
 for p in [q,dst/'state',dst/'index',dst/'sensors',dst/'checkpoints']:flushdir(p)
 os.rename(q/'intent.json',q/'cancelled.json');flushdir(q)
def clean_stage(q):
 private(q)
 for p in q.iterdir():
  require(p.name in ['cancelled.json','done.json'] or allowed(p.name.replace('--','/',1)),'unexpected_staging')
  private(p,'file');p.unlink()
 q.rmdir();flushdir(q.parent)
def recover(dst):
 dirs(dst)
 for q in (dst/'tmp').glob('raid-publish-*'):
  private(q)
  if (q/'intent.json').exists():
   with lock(dst/'state/foreground.lock',wait=True):restore_locked(dst,q)
  clean_stage(q)
def copy_verified(source,stage,entry):
 require(ident(source)==entry['inode'],'source_changed')
 with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW),'rb') as r,stage.open('xb') as f:
  if entry['inode'][2] >= 16*1024**2:
   # Bound ext4 dirty-page bursts and the resulting latency on the serving disk.
   # No attempt to change the process or device scheduler outside this writer.
   while True:
    tick=time.monotonic();block=r.read(4*1024**2)
    if not block:break
    f.write(block);f.flush();os.fdatasync(f.fileno())
    time.sleep(max(0,len(block)/(16*1024**2)-(time.monotonic()-tick)))
  else:shutil.copyfileobj(r,f,2**20)
  f.flush();os.fsync(f.fileno())
 require(ident(source)==entry['inode'] and digest(stage)==entry['sha'],'copy_invalid')
def install(dst,seal,tc,receipt,*,source=RAID,inject=None):
 dirs(dst)
 require(set('state/'+n for n in FIXED)<=set(seal['files']),'missing_publication')
 prev=read(receipt,{});require(all(allowed(k) for k in seal['files']),'invalid_source_name')
 need=[];accepted={};items=seal['files']
 for name,entry in sorted(items.items(),key=lambda t:(t[0]=='state/catalog.sqlite3',t[0].startswith('state/'),t[0])):
  current=dst/name;key=ident(current) if os.path.lexists(current) else None
  last=prev.get('materialized',{}).get(name,{})
  if key and key[2]==entry['inode'][2] and (last.get('inode')==key and last['sha']==entry['sha'] and 0<=time.time()-last.get('checked',0)<86400 or digest(current)==entry['sha']):
   lastcheck=last.get('checked',0) if last.get('inode')==key and last.get('sha')==entry['sha'] else 0
   accepted[name]=dict(sha=entry['sha'],inode=key,checked=lastcheck if 0<=time.time()-lastcheck<86400 else time.time());continue
  need.append((name,key))
 size=sum(items[n]['inode'][2] for n,_ in need)
 require(shutil.disk_usage(dst).free>size+6*GIB,'ssd_reserve')
 q=Path(tempfile.mkdtemp(prefix='raid-publish-',dir=dst/'tmp'))
 changes=[]
 try:
  for name,key in need:
   t,p=mkpath(dst,q,name);copy_verified(source/name,p,items[name])
   changes.append(dict(name=name,old=key[:2] if key else None,new=ident(p)[:2]))
  if dst in V.values():
   from keep_versions import retired
   guard()
   changes=retired(dst,seal)+changes
  if source==RAID or dst in V.values():
   guard();validate_mount(tc,seal['mid'])
  if changes:
   write_json(q/'intent.json',dict(root=str(dst),changes=changes));flushdir(q.parent)
   with lock(dst/'state/foreground.lock',wait=True):
    try:
     for i,c in enumerate(changes):
      t,p=mkpath(dst,q,c['name'])
      if c['new'] is None:
       require(ident(t)[:2]==c['old'] and not os.path.lexists(p),'retire_collision')
       os.rename(t,p)
       if inject:inject(i)
       continue
      if c['old'] is None:require(not os.path.lexists(t),'new_collision');os.rename(p,t)
      else:require(ident(t)[:2]==c['old'],'changed_target');exchange(p,t)
      if inject:inject(i)
      accepted[c['name']]=dict(sha=items[c['name']]['sha'],inode=ident(t),checked=time.time())
     for p in [q,dst/'state',dst/'index',dst/'sensors',dst/'checkpoints']:flushdir(p)
     os.rename(q/'intent.json',q/'done.json');flushdir(q)
    except BaseException:
     if (q/'intent.json').exists():restore_locked(dst,q)
     raise
  out={k:v for k,v in seal.items() if k!='files'}
  out.update(published=time_now(),changed=len(changes),retired=sum(c['new'] is None for c in changes),copied_bytes=size,materialized=accepted)
  write_json(receipt,out)
  return {k:v for k,v in out.items() if k!='materialized'}
 finally:
  if not (q/'intent.json').exists():clean_stage(q)
