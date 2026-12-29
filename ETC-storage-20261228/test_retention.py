"""Exercise generation rotation, obsolete-file archival, lock and fail-closed behavior only under a private disposable test directory."""
import os,sys,tempfile,contextlib,unittest.mock as mock
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
import publisher as p,keep_versions as k,raid_paths as r
from raid_paths import *
# No physical RAID in the repository tests. Stub only the device check in this process.
os.umask(0o077)
p.guard=k.guard=lambda: None
DEPOT=OPS
checks=[]
with tempfile.TemporaryDirectory(dir=DEPOT) as temp:
 temp=Path(temp);iso=temp/'app';q=temp/'run';a=temp/'archive';a.mkdir()
 for d in (iso,q):
  d.mkdir()
  for sub in ['tmp','state','sensors','index','checkpoints']:(d/sub).mkdir()
  (d/'state/foreground.lock').touch()
 k.RAID=q;k.DEPOT=temp;k.GENDIR=temp/'history';k.LIVE=iso
 p.V={'1.7.1':iso}
 old='sensors/'+'f'*64+'.s14';(iso/old).write_bytes(os.urandom(1510))
 orig=p.digest(iso/old)
 for i in range(5):
  files={}
  for n in sorted(p.FIXED):
   f=q/'state'/n;f.write_bytes(os.urandom(650))
   files['state/'+n]=dict(sha=p.digest(f),inode=p.ident(f))
  m=dict(snapshot=str(i)*32,files=files,mid='local-test')
  k.save(m)
  assert (k.GENDIR/m['snapshot']/'record.json').is_file()
  earlier=[x for x in k.GENDIR.iterdir() if x.is_dir()]
  assert len(earlier)==min(i+1,3)
  for v in earlier:
   d=p.read(v/'record.json')
   for n,z in d['files'].items():assert p.digest(v/n)==z['sha'] and p.ident(v/n)==z['inode']
 checks+=['btrfs_private_history','last_three_only','hash_and_metadata']
 with mock.patch.object(p,'validate_mount',side_effect=RuntimeError('simulated_disconnection')):
  try:p.install(iso,m,None,temp/'receipt.json',source=q)
  except RuntimeError as e:assert str(e)=='simulated_disconnection'
  else:raise AssertionError()
  assert not (iso/'state/catalog.sqlite3').exists() and p.digest(iso/old)==orig;checks.append('disconnect_keeps_publication')
 with mock.patch.object(p,'validate_mount',return_value=None):
  def abrupt(i):
   if i==0:os._exit(88)
  pid=os.fork()
  if pid==0:p.install(iso,m,None,temp/'receipt.json',source=q,inject=abrupt);os._exit(89)
  assert os.waitpid(pid,0)[1]==88<<8
  assert not (iso/old).exists()
  p.recover(iso)
  assert p.digest(iso/old)==orig;checks.append('retirement_rollback')
  out=p.install(iso,m,None,temp/'receipt.json',source=q)
  assert out['retired']==1 and not (iso/old).exists()
  assert p.digest(next((a/'retired/1.7.1').glob('*.s14')))==orig
  checks.append('retired_verified')
  assert p.install(iso,m,None,temp/'receipt.json',source=q)['changed']==0
print('snapshot simulations passed',len(checks))
