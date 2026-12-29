import os,sys,contextlib,sqlite3,errno,tempfile,hashlib,json
from pathlib import Path
p=Path(os.environ['W'])
sys.path.insert(0,str(p))
import team_catalog as tc,sync_catalog as sync,etc_zspace_mcp as app
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
for err,expected in [(errno.EHOSTDOWN,'NETWORK_UNAVAILABLE'),(errno.EACCES,'PERMISSION_DENIED'),(errno.ESTALE,'MOUNT_UNAVAILABLE'),(errno.EIO,'FILESYSTEM_ERROR'),(sqlite3.OperationalError('redacted'),'DATABASE_UNAVAILABLE'),(tc.Problem('index_stale'),'INDEX_UNAVAILABLE')]:
 exc=OSError(err,'redacted') if type(err)==int else err
 assert app.access_failure(exc)==expected and 'redacted' not in app.clean_error(exc)
 print('classified',app.clean_error(exc))
delays=[sync.retry_delay(300,[{'ok':False}]*i,False) for i in range(1,7)]
assert delays==[30,60,120,240,300,300] and sync.retry_delay(300,[],True)==300
print('retry_seconds',delays)
with tempfile.TemporaryDirectory(dir=os.environ['X']) as td:
 t=Path(td);db=t/'local.sqlite3';src=t/'test';src.mkdir()
 @contextlib.contextmanager
 def source():
  fd=os.open(src,tc.DIR_FLAGS)
  try:yield fd
  finally:os.close(fd)
 @contextlib.contextmanager
 def network():
  raise OSError(errno.EHOSTUNREACH,'test')
  yield
 (src/'item.txt').write_text('test')
 report=tc.publish(db,source=source,settle=0)
 assert report['counts']['file']==1
 sig=h(db)
 (src/'item.txt').rename(t/'hold')
 for name,fn in [('empty',source),('network',network)]:
  try:tc.publish(db,source=fn,settle=0)
  except (tc.Problem,OSError) as e:print(name,tc.error_code(e),'last snapshot preserved',h(db)==sig)
  else:raise AssertionError
  assert h(db)==sig
 (t/'hold').rename(src/'item.txt')
 assert tc.publish(db,source=source,settle=0)['counts']['file']==1
 (src/'item.txt').chmod(0)
 (src/'other.txt').write_text('two');sig=h(db)
 try:tc.publish(db,source=source,settle=0)
 except tc.Problem as e:print('permission',e,h(db)==sig);assert h(db)==sig
 else:raise AssertionError
 (src/'item.txt').chmod(0o600)
 assert tc.publish(db,source=source,settle=0)['counts']['file']==2
for replacement in ['rw,nosuid,nodev,noexec','ro,nodev,noexec','ro,nosuid,nodev','ro,nosuid,noexec']:
 try:tc.validate_mount('123 1 0:4 / /mnt/zspace/public '+replacement+' - cifs '+tc.SHARE+' ro')
 except tc.Problem as e:assert str(e)=='unsafe_mount_options'
 else:raise AssertionError
print('mount option downgrades denied: 4')
