"""Validate sealed publications and extract a rollback set to a NEW LOCAL offline area only.
No daemon changes. No live paths, security state or NAS operations in extraction.
"""
import sys,os,datetime,tempfile
from pathlib import Path
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
from publisher import *
from keep_versions import GENDIR
def quick(p):
 with closing(sqlite3.connect(p.as_uri()+'?mode=ro&immutable=1',uri=True)) as c:
  c.execute('PRAGMA trusted_schema=off')
  c.execute('PRAGMA query_only=on')
  require(c.execute('pragma quick_check').fetchall()==[('ok',)],'sqlite_check')
  return json.loads(c.execute('select value from info').fetchone()[0])
def validate(base,record,full=True):
 rows=record.get('files') or record.get('materialized')
 require(set('state/'+n for n in FIXED)<=set(rows),'file_set')
 stats=Counter();sz=0
 for k,v in rows.items():
  require(allowed(k) and ident(base/k)==v['inode'],'identity_changed')
  stats[k.partition('/')[0]]+=1;sz+=v['inode'][2]
  if full:
   require(digest(base/k)==v['sha'],'sha_mismatch')
   if not k.startswith('state/'):check_shard(base/k)
 snap=record['snapshot']
 for name in ['content','catalog']:
  p=base/'state'/(name+'.sqlite3');meta=quick(p)
  require(meta['snapshot']==snap and meta['mount_id']==record['mid'],'database_generation')
 for name in FIXED:
  if name.endswith('.json'):
   require(read(base/'state'/name)['snapshot']==snap,'status_mismatch')
 require(stats['sensors']==record['sensors'] and stats['index']==record['batches'],'sidecar_count')
 for k,v in rows.items():require(ident(base/k)==v['inode'],'recheck_snapshot')
 return dict(snapshot=snap,issued=record['issued'],files=len(rows),bytes=sz,by_directory=stats,verified=full,sqlite=['ok','ok'],sha256=full)
def live():
 now=time_now()
 data={}
 hashes={}
 for v,r in V.items():
  label=OPS/(v+'-last.json')
  a=read(label)
  data[v]=validate(r,a)
  hashes[v]={k:t['sha'] for k,t in a['materialized'].items()}
  require(read(label)['issued']==a['issued'],'publication_changed_retry')
 require(len({a['issued'] for a in data.values()})==1 and hashes['1.7.1']==hashes['1.7.0'],'replication_not_complete')
 x=dict(start=now,end=time_now(),mode='live_immutable',verification=data,replication_identical=True)
 write_json(OPS/'live-verified.json',x)
 return x
def history(key):
 guard()
 private(GENDIR)
 keys=read(GENDIR/'order.json')['generations']
 if key=='latest':key=keys[0]
 require(re.fullmatch('[a-f0-9]{32}(-[a-f0-9]{16})?',key) and key in keys,'unknown_generation')
 p=GENDIR/key;private(p)
 for name in ['index','state','sensors','checkpoints']:private(p/name)
 m=read(p/'record.json');require(m['snapshot']==key[:32],'snapshot_id')
 return p,m
def check_parent(d):
 require(d.is_absolute() and d.resolve(strict=True)==d,'private_absolute_path_required')
 private(d)
 fs=subprocess.check_output(['/usr/bin/findmnt','-nrT',d,'-o','FSTYPE'],text=True).strip()
 require(fs in ('tmpfs','ext4','btrfs','xfs','zfs') and not d.is_relative_to('/mnt/zspace'),'local_only')
 for app in [*V.values(),MG,DEPOT,OPS,*HOME.glob('ETC-ZSpace-RO-v*')]:
  require(not d.is_relative_to(app),'not_an_offline_target')
def extraction(key,d,trial=False):
 check_parent(d);t=time_now()
 src,m=history(key)
 out=d/('offline-'+src.name)
 require(not os.path.lexists(out),'existing_output')
 # Check identities and a bounded read of the two SQLite files first.
 validate(src,m,False)
 out.mkdir(mode=0o700)
 for name in ['state','index','sensors','checkpoints','tmp']:(out/name).mkdir(mode=0o700)
 (out/'state/foreground.lock').touch(mode=0o600,exist_ok=False)
 install(out,m,None,out/'receipt.json',source=src)
 receipt=read(out/'receipt.json')
 data=validate(out,receipt)
 require(read(src/'record.json')==m,'source_changed')
 result=dict(start=t,end=time_now(),type='isolated_restore' if trial else 'offline_copy',source=src.name,verification=data)
 write_json(out/'VERIFIED.json',result);flushdir(d)
 if trial:write_json(OPS/('generation-test-'+src.name+'.json'),result)
 else:result['output']=str(out)
 return result
def run():
 args=sys.argv[1:]
 if args==['--live']:return live()
 if args==['--list']:
  guard()
  return read(GENDIR/'order.json')
 if len(args)==2 and args[0]=='--verify':
  p,m=history(args[1]);return validate(p,m)
 if len(args)==3 and args[0]=='--export':return extraction(args[1],Path(args[2]))
 if len(args)==2 and args[0]=='--test':
  total=sum(x['inode'][2] for x in history(args[1])[1]['files'].values())
  mem=next(int(l.split()[1])*1024 for l in open('/proc/meminfo') if l.startswith('MemAvailable:'))
  require(mem>total+20*GIB,'low_ram')
  with tempfile.TemporaryDirectory(prefix='etc-staging-',dir='/dev/shm') as d:return extraction(args[1],Path(d),True)
 raise SystemExit('--live | --list | --verify ID | --test ID | --export ID /private/local/directory')
if __name__=='__main__':
 os.umask(0o077)
 print(json.dumps(run(),ensure_ascii=False))
