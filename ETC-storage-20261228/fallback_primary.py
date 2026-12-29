"""Contingency only, single original SSD writer. No production version action.
A 1.7.0 local receiver with the same last receipt waits for an explicitly revalidated
future migration. It cannot run a NAS scan or discover a new receipt by itself.
"""
from pathlib import Path
import sys, os, time, json
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
import manage as m
from publisher import read,write_json,digest,private,require,lock,flushdir,recover,time_now,GIB
import core
PRIMARY='1.7.1'
REPLICA='1.7.0'
def verify_code():
 m.checkcode()
 for version,p in m.V.items():
  c=core.load(version,False)
  require(c['root']==p and len(c['tools'])==31,'unexpected_release')
 import subprocess
 state=json.loads(subprocess.check_output([m.MG/'mcp','status'],stderr=subprocess.DEVNULL,timeout=25))
 require(state.get('state',{}).get('current')==PRIMARY and not state['state'].get('pending') and state.get('version')==PRIMARY,'not_current_release')
def precheck():
 both=m.rollback_report()
 # A separate budget for ONE writer, never a waiver for dual writers. The inactive
 # version's local receiver must keep its exact, hash-protected override and matching receipt.
 out=dict(checked=both['checked'],mode='single_original_ssd_writer',original_dual=both,blockers=[b for b in both['blockers'] if b!='need_more_ssd_space'])
 try:
  verify_code()
  a,b=[read(m.OPS/(v+'-last.json')) for v in (PRIMARY,REPLICA)]
  require(a.get('issued') and a['issued']==b.get('issued') and a['snapshot']==b['snapshot'],'standby_receipt_not_frozen')
  require({k:x['sha']for k,x in a['materialized'].items()}=={k:x['sha']for k,x in b['materialized'].items()},'replica_hash_set')
  out.update(issued=a['issued'],snapshot=a['snapshot'])
  for v,root in m.V.items():
   require(not list((root/'tmp').glob('raid-publish-*')),'transactions_present')
   require(m.inspect(v),'unit_not_managed')
   require(m.user('show',m.unit(v),'-p','NeedDaemonReload','--value')=='no','unit_needs_reload')
   if both['units'][v].get('state')=='active':
    op=read(m.OPS/(v+'-operation.json'))
    pid=m.user('show',m.unit(v),'-p','MainPID','--value')
    require(pid.isdecimal() and int(pid)>0 and pid==str(op['pid']) and op.get('role')==('writer' if v==PRIMARY else 'replica'),'unconfirmed_process')
  d=m.V[PRIMARY]
  require(not (d/'state/content.building').exists(),'local_build_in_progress')
  base=both['units'][PRIMARY]['original_writer_min_bytes']
  work=private(d/'state/content.sqlite3','file').st_size
  free=both['units'][PRIMARY]['free']
  out.update(original_floor=base,one_staging_db=work,reserve=GIB,required_free=base+work+GIB,free=free)
  if free<=out['required_free']:out['blockers'].append('need_more_ssd_space_single')
 except Exception as e:
  msg=str(e)
  out['blockers'].append(msg if type(e)==RuntimeError and msg.replace('_','').isalnum() and len(msg)<=64 else 'prerequisite_'+type(e).__name__)
 out['ready']=not out['blockers']
 return out
def deep_verify():
 from verify_sets import validate
 for v,d in m.V.items():
  validate(d,read(m.OPS/(v+'-last.json')))
def apply():
 report=precheck()
 require(report['ready'],'single_not_ready')
 # The shared idle window may be shorter than a full SHA/SQLite pass.
 # Freeze only the original writer during validation. Querying is independent.
 def same():
  now=precheck()
  require(now['ready'] and now.get('issued')==report['issued'],'conditions_changed')
 same()
 for v in m.V:m.safe_to_stop(v)
 v=PRIMARY
 u=m.unit(v)
 d=m.V[v]
 p=m.path(v)
 old=p.read_bytes()
 require(old==m.src(v).read_bytes(),'wrong_dropin')
 original=report['original_dual']['units'][v]['state']
 removed=False
 try:
  m.user('stop',u)
  require(m.user('show',u,'-p','ActiveState','--value') in ('inactive','failed'),'writer_stop')
  with lock(d/'state/worker.lock'):
   recover(d)
   same()
   deep_verify()
   same()
   require(p.read_bytes()==old and m.inspect(REPLICA),'unit_changed')
   p.unlink();removed=True;flushdir(p.parent)
   m.user('daemon-reload')
   require(not m.inspect(v) and m.inspect(REPLICA),'single_restore_failed')
  m.user('start',u)
 except Exception:
  state=m.user('show',u,'-p','ActiveState','--value')
  if state in ('inactive','failed'):
   if removed and not os.path.lexists(p):
    with p.open('xb')as f:f.write(old);f.flush();os.fsync(f.fileno())
    flushdir(p.parent)
    m.user('daemon-reload')
   if original=='active' and m.inspect(v):m.user('start',u,strict=False)
  # Do not signal a process with uncertain start status.
  raise
 write_json(m.OPS/'single-selected.json',dict(at=time_now(),unit=u,previous=report['issued'],replica='last_verified_only'))
 print('Original SSD writer selected. Verify its next full cycle. 1.7.0 remains frozen.')
if __name__=='__main__':
 os.umask(0o077)
 with lock(m.OPS/'admin.lock',create=True):
  if sys.argv[1:]==['--check']:
   a=precheck()
   print(json.dumps(a,ensure_ascii=False,indent=2))
   if not a['ready']:raise SystemExit(3)
  elif sys.argv[1:]==['--apply']:apply()
  else:raise SystemExit('use --check or --apply')
