"""Private, hashed local rollback generations. No NAS writes, no credential copies."""
from raid_paths import *
from pathlib import Path
import tempfile,shutil,re,fcntl
GENDIR=DEPOT/'backup/generations'
def mkdir(p):
 p.mkdir(mode=0o700,exist_ok=True);private(p)
def clone(path,dest,sha):
 # Btrfs snapshot by reflink, otherwise verified independent file copy.
 require(not os.path.lexists(dest),'backup_exists')
 private(path,'file')
 with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as src,dest.open('xb') as f:
  try:fcntl.ioctl(f.fileno(),0x40049409,src.fileno())
  except OSError:shutil.copyfileobj(src,f,1024*1024)
  f.flush();os.fsync(f.fileno())
 require(private(dest,'file').st_size==path.stat().st_size and digest(dest)==sha,'archive_digest')
def save(m):
 from publisher import read,ident,allowed
 guard();mkdir(GENDIR)
 key=m['snapshot'];require(re.fullmatch('[a-f0-9]{32}',key),'invalid_generation')
 dest=GENDIR/key
 if dest.exists():
  private(dest);ref=read(dest/'record.json')
  require(ref['snapshot']==key,'generation_mismatch')
  if (ref['files']['state/content.sqlite3']['sha']==m['files']['state/content.sqlite3']['sha'] and
      set(k for k in m['files'] if k.startswith('sensors/'))==set(k for k in ref['files'] if k.startswith('sensors/'))):
   return
  # A changed content generation on the same catalog never replaces an existing restore point.
  key=key+'-'+m['files']['state/content.sqlite3']['sha'][:16]
  dest=GENDIR/key
  if dest.exists():private(dest);require(read(dest/'record.json')['snapshot']==m['snapshot'],'generation_conflict');return
 stage=Path(tempfile.mkdtemp(dir=GENDIR,prefix='building-'))
 n=dict(m);n['files']={}
 for d in ('state','index','sensors','checkpoints'):mkdir(stage/d)
 for k,entry in m['files'].items():
  require(allowed(k) and ident(RAID/k)==entry['inode'],'input_moved')
  clone(RAID/k,stage/k,entry['sha'])
  n['files'][k]=dict(sha=entry['sha'],inode=ident(stage/k))
 for d in ('state','index','sensors','checkpoints'):flushdir(stage/d)
 write_json(stage/'record.json',n);flushdir(stage)
 os.rename(stage,dest);flushdir(GENDIR)
 # Retain two previous versions plus the current one. Never touch pre-migration backup.
 old=read(GENDIR/'order.json',{}).get('generations',[])
 entries=[key]+[v for v in old if key!=v]
 write_json(GENDIR/'order.json',dict(time=time_now(),generations=entries[:3]))
 for name in entries[3:]:
  require(re.fullmatch('[a-f0-9]{32}(-[a-f0-9]{16})?',name),'generation_path')
  base=GENDIR/name;private(base)
  ref=read(base/'record.json')
  require(ref['snapshot']==name[:32] and all(allowed(k) for k in ref['files']),'not_managed')
  files={str(p.relative_to(base)) for p in base.rglob('*') if not p.is_dir()}
  require(files==set(ref['files'])|{'record.json'},'changed_generation')
  for k,e in ref['files'].items():require(ident(base/k)==e['inode'],'changed_generation')
  for k in files:(base/k).unlink()
  for d in ('state','index','sensors','checkpoints'):(base/d).rmdir()
  base.rmdir();flushdir(GENDIR)

def retired(dst,seal):
 # Archive *only* superseded managed sidecars. They are never silently dropped.
 from publisher import ident,allowed
 ver='1.7.1' if dst==LIVE else '1.7.0'
 result=[]
 for name,mask in [('index','batch-*.idx'),('checkpoints','*-p*.bin'),('sensors','*.s14')]:
  for file in (dst/name).glob(mask):
   k=name+'/'+file.name
   if not allowed(k) or k in seal['files']:continue
   old=ident(file);sha=digest(file)
   guard();d=DEPOT/'archive/retired';mkdir(d);d=d/ver;mkdir(d)
   b=d/(sha+'--'+file.name)
   if b.exists():
    private(b,'file');require(digest(b)==sha,'retired_collision')
   else:
    with tempfile.TemporaryDirectory(dir=d) as temp:
     t=Path(temp)/'one'
     clone(file,t,sha);os.rename(t,b)
    flushdir(d)
   require(ident(file)==old,'retired_changed')
   result.append(dict(name=k,old=old[:2],new=None,retired_sha=sha))
 return result
