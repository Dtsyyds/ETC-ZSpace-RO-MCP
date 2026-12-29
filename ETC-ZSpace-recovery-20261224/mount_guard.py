"""Check the current supervised release only. No traffic interception or credential access."""
import datetime as dt,os,sys,stat,json,subprocess as sp,runpy,time,fcntl
from pathlib import Path
X=Path(__file__).resolve().parent
M=Path('/home/mcp-example/ETC-ZSpace-deploy-next')
sys.path.insert(0,str(M))
import core
def decide(old,o,t):
 # Track one verified child across mount replacement. Never infer a restart
 # from a missing probe, degraded backend, unrelated version or isolated error.
 if o is None:return old,'inactive'
 key=o['process']
 if old.get('process')!=key:
  if o['ready'] and o['pinned']:
   return dict(process=key,mount=o['mount'],armed_at=t,last_attempt=old.get('last_attempt',0)),'observed'
  return old,'degraded'
 if not o['ready']:
  return dict(old,candidate=None,since=None),'degraded'
 if old['mount']==o['mount'] or old['mount'][1:]==o['mount'][1:]:
  return dict(old,candidate=None,since=None),'healthy' if o['pinned'] else 'check_proc_binding'
 if not o['pinned']:return dict(old,candidate=None,since=None),'check_proc_binding'
 if old.get('candidate')!=o['mount']:
  return dict(old,candidate=o['mount'],since=t),'confirm_new_mount'
 if t-old['since']<90:return old,'confirm_new_mount'
 if old.get('attempted') or t-old.get('last_attempt',0)<3600:return old,'retry_blocked'
 return dict(old,attempted=True,last_attempt=t),'rebind'
def observe():
 s=json.loads(sp.check_output([M/'mcp','status'],timeout=12))
 if not (s.get('state',{}).get('current')=='1.7.1' and not s['state']['pending'] and s.get('version')=='1.7.1' and s.get('active') and s.get('managed')):return None
 a=runpy.run_path(str(X/'diagnose'))['diagnosis'](True)
 if a.get('version')!='1.7.1' or s['clients']!=[a.get('client')] or s['tree']['query']!=a.get('tree',{}).get('query') or a['state']['pending']:return None
 pid=s['tree']['query'][0];birth=Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()[19]
 q=a.get('process_verification',{})
 pinned=all(q.get(n,{}).get('same_inode') and q[n].get('opath') for n in ('mountinfo','fdinfo'))
 errors=a['errors']
 if errors:print('checks',','.join(errors),flush=True)
 valid=not errors and a['sync']['healthy'] and a['sync']['phase']=='waiting' and a['projects_checked']>0
 mid=[]
 if valid:
  st=os.stat('/mnt/zspace/public',follow_symlinks=False)
  mid=[a['mount']['id'],st.st_dev,st.st_ino]
  if core.mount()['id']!=mid[0]:valid=False
 return dict(process=[pid,birth,s['supervisor'],s['client']],mount=mid,ready=valid,pinned=pinned)
def main():
 os.umask(0o077)
 assert os.getuid()==1000
 core.private(X);core.private(M)
 folder=core.private(X/'monitor')
 with (folder/'guard.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  state=folder/'mount.json'
  prior=core.read(state,{})
  obs=observe()
  revised,action=decide(prior,obs,time.time())
  if revised!=prior:core.save(state,revised)
  print(dt.datetime.now().astimezone().isoformat(timespec='seconds'),action,flush=True)
  if action!='rebind' or not obs:return
  # Require full per-version and single-instance validation before
  # replacing a client. Only use the supervisor's in-memory session.
  sp.run(['sha256sum','--quiet','-c','MANIFEST.sha256'],cwd=M,check=True,timeout=10,capture_output=True)
  p=core.preflight('1.7.1',False,True)
  if p['count']!=31 or p['mount']['id']!=obs['mount'][0] or observe()!=obs:raise RuntimeError
  a=json.loads(sp.check_output([M/'mcp','restart'],timeout=210,stderr=sp.DEVNULL))
  if not a.get('ok') or a['version']!='1.7.1':raise RuntimeError
  print('authorized_supervisor_rebound')
if __name__=='__main__':
 try:main()
 except Exception as exc:
  print('inspection_failed',type(exc).__name__)
  sys.exit(1)
