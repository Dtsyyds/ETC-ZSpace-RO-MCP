import sys,os,tempfile
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
from publisher import *
os.umask(0o077)
history=[]
def good(name):history.append(name)
with tempfile.TemporaryDirectory(dir=OPS) as q:
 q=Path(q); src=q/'src'; dst=q/'test'; rec=q/'receipt.json'
 for d in src,dst:
  d.mkdir()
  for n in ('state','index','checkpoints','sensors','tmp'):(d/n).mkdir()
  for n in ('worker.lock','foreground.lock'):(d/'state'/n).touch()
 names=sorted(['state/'+n for n in FIXED]+['sensors/'+'b'*64+'.s14','index/batch-'+'c'*64+'.idx','checkpoints/'+'d'*64+'-p1.bin'])
 for i,n in enumerate(names):
  (src/n).write_bytes(os.urandom(567))
  if i%2:(dst/n).write_bytes(os.urandom(54))
 def actual():
  return {n:digest(dst/n) if (dst/n).exists() else None for n in names}
 before=actual()
 s=dict(files={n:dict(sha=digest(src/n),inode=ident(src/n)) for n in names})
 def run(inject=None):return install(dst,s,None,rec,source=src,inject=inject)
 def fail(i):
  if i==5:raise ValueError()
 try:run(fail)
 except ValueError:pass
 else:raise AssertionError
 assert actual()==before;good('sync_failure_rollback')
 for limit in [0,4,10]:
  def kill(i):
   if i==limit:os._exit(98)
  pid=os.fork()
  if pid==0:run(kill);os._exit(99)
  assert os.waitpid(pid,0)[1]==98<<8
  assert actual()!=before
  recover(dst);assert actual()==before
  good('unexpected_exit_recovery_'+str(limit))
 assert not any((dst/'tmp').iterdir())
 try:
  with lock(dst/'state/worker.lock'):
   with lock(dst/'state/worker.lock'):raise AssertionError
 except BlockingIOError:good('mutex')
 for bad in ('state/sensor-seed','state/../state/job.json','state/startup-verified.lock','state/grants.json','state/heartbeat.json','index/../../x','/x','state/content.building','sensors/'+'a'*64+'.s14\n'):
  assert not allowed(bad),bad
 good('reject_unauthorized_path')
 with tempfile.TemporaryDirectory(dir=q) as r:
  p=src/names[0]; old=p.read_bytes();p.write_bytes(b'changed')
  try:run()
  except RuntimeError as exc:assert str(exc)=='source_changed' and actual()==before
  else:raise AssertionError
  p.write_bytes(old);s['files'][names[0]]['inode']=ident(p)
  good('changed_input_denied')
 o=run();assert o['changed']==11 and actual()=={n:digest(src/n) for n in names}
 good('verified_copy')
 assert run()['changed']==0;good('repeat_no_copy')
 (dst/names[1]).write_bytes(os.urandom(567))
 assert run()['changed']==1 and digest(dst/names[1])==digest(src/names[1]);good('altered_local_repaired')
 (dst/names[1]).unlink(); (dst/names[1]).symlink_to(src/names[1])
 try:run()
 except RuntimeError:good('link_denied')
 else:raise AssertionError
print('publication simulations passed',len(history))
