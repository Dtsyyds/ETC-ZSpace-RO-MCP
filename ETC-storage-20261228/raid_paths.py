"""Private local storage. The CIFS path, application code and read permissions never change."""
import os,sys,stat,subprocess,time,datetime as dt,hashlib,json,fcntl,contextlib,socket
from pathlib import Path
HOME=Path('/home/mcp-example')
OPS=HOME/'ETC-storage-20261228'
MG=HOME/'ETC-ZSpace-deploy-next'
MOUNT=Path('/media/mcp-example/btrfs_raid5')
UUID='00000000-0000-0000-0000-000000000000'
DEPOT=MOUNT/'@home/mcp-example/ETC-Storage-20261228'
RAID=DEPOT/'run'
LIVE=HOME/'ETC-ZSpace-RO-v1.7.1'
BACK=HOME/'ETC-ZSpace-RO-v1.7'
V={'1.7.1':LIVE,'1.7.0':BACK}
GIB=1024**3
def require(cond,err):
 if not cond:raise RuntimeError(err)
def time_now():return dt.datetime.now().astimezone().isoformat(timespec='seconds')
def private(p,kind='dir'):
 s=p.lstat()
 require(p.resolve(strict=True)==p and s.st_uid==1000 and not s.st_mode&0o077 and (stat.S_ISDIR(s.st_mode) if kind=='dir' else stat.S_ISREG(s.st_mode) and s.st_nlink==1),'unsafe_local_object')
 return s
def guard():
 require(os.getuid()==1000 and os.geteuid()==1000,'invalid_user')
 private(OPS)
 disk=subprocess.check_output(['/usr/bin/findmnt','-nr','-M',MOUNT,'-o','UUID,FSTYPE,VFS-OPTIONS'],timeout=6,text=True,stderr=subprocess.DEVNULL).split()
 require(len(disk)==3 and disk[:2]==[UUID,'btrfs'] and {'rw','nodev','nosuid'}<=set(disk[-1].split(',')),'raid_not_available')
 a=MOUNT/'@home/mcp-example'
 for p in [MOUNT,a.parent,a]:
  s=p.lstat();require(s.st_uid in (0,1000) and not s.st_mode&0o022 and stat.S_ISDIR(s.st_mode),'unsafe_ancestor')
 require(private(DEPOT).st_dev==a.stat().st_dev==private(RAID).st_dev and DEPOT.stat().st_dev!=OPS.stat().st_dev,'wrong_device')
 sysdir=Path('/sys/fs/btrfs')/UUID/'devinfo'
 rows=list(sysdir.iterdir());require(len(rows)==5,'disk_number')
 for d in rows:
  require((d/'missing').read_text().strip()=='0' and (d/'writeable').read_text().strip()=='1','disk_missing')
  require(all(int(l.split()[-1])==0 for l in (d/'error_stats').read_text().splitlines()),'disk_error')
 fs=os.statvfs(RAID)
 require(fs.f_bavail*fs.f_frsize>=30*GIB,'raid_space_low')
 for leaf in ('state','index','checkpoints','sensors'):
  require(private(RAID/leaf).st_dev==RAID.stat().st_dev,'storage_cross_device')
 return disk
def attach(version='1.7.1'):
 guard()
 sys.path.insert(0,str(MG))
 import core
 cfg=core.load(version,False)
 require(V[version]==cfg['root'],'unexpected_release')
 sys.path.insert(0,str(V[version]))
 import sync_catalog as sync,team_catalog as tc,sensor_store,health,read_index,part_store,origins,schedule_io
 tc.DB=RAID/'state/catalog.sqlite3'
 health.STATE=RAID/'state'
 sensor_store.DIR=RAID/'sensors'
 read_index.INDEX=RAID/'index'
 part_store.CACHE=RAID/'checkpoints'
 origins.CACHE=RAID/'state/origins.json'
 schedule_io.STATUS=[RAID/'state/status.json']
 # The active user-facing foreground lock remains on the live SSD.
 schedule_io.MARK=V[version]/'state/foreground.lock'
 return sync,tc,health
def flushdir(d):
 fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try:os.fsync(fd)
 finally:os.close(fd)
def write_json(p,obj):
 import tempfile
 private(p.parent)
 with tempfile.NamedTemporaryFile(dir=p.parent,delete=False) as f:
  f.write(json.dumps(obj,sort_keys=True,ensure_ascii=False).encode());f.flush();os.fsync(f.fileno())
 os.replace(f.name,p);flushdir(p.parent)
def digest(p):
 with os.fdopen(os.open(p,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK),'rb') as f:
  require(stat.S_ISREG(os.fstat(f.fileno()).st_mode),'not_regular')
  return hashlib.file_digest(f,'sha256').hexdigest()
