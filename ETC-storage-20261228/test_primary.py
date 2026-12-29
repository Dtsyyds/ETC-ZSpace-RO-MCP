"""Isolated only. No unit calls. A protected mock and real temp SQLite files."""
import tempfile,os,sys,json,sqlite3,shutil,contextlib
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
import fallback_primary as f
import manage as m
from publisher import digest,write_json,read,ident,time_now,FIXED,GIB
import core
def one(kind):
 with tempfile.TemporaryDirectory(prefix='single-storage-test-',dir='/dev/shm')as t:
  q=Path(t)
  u=q/'units';src=q/'source'
  for folder in [u,src,q/'pre']:folder.mkdir(mode=0o700)
  versions={x:q/x for x in [f.PRIMARY,f.REPLICA]}
  names={m.unit(v):v for v in versions}
  units={u:'active'for u in names}
  calls=[];faults=[]
  def fake(op,*args,strict=True):
   if op=='show':
    u=args[0];v=names[u];key=args[2]
    return {'ActiveState':units[u],'DropInPaths':str(m.path(v)) if m.path(v).exists() else '','NeedDaemonReload':'no','MainPID':'41' if v==f.PRIMARY else '42'}[key]
   calls.append(op)
   if op=='daemon-reload':
    if kind=='reload_fault'and not faults:faults.append(1);raise RuntimeError('reload_fault')
    return ''
   assert op in ('stop','start')and args==(m.unit(f.PRIMARY),)
   if op=='start'and kind=='start_fault'and not faults:faults.append(1);raise RuntimeError('start_fault')
   units[args[0]]='inactive' if op=='stop'else 'active'
   return ''
  def size(_):return type('Disk',(),dict(free=(GIB if kind=='no_space'else test_budget)))()
  def full():
   if kind=='checksum':raise RuntimeError('checksum')
   if kind=='racing':
    for v in versions:
     p=q/(v+'-last.json')
     a=read(p);a['issued']='p2'
     write_json(p,a)
   if kind=='normal':
    from verify_sets import validate
    for k,d in versions.items():validate(d,read(q/(k+'-last.json')))
  with patch.multiple(m,OPS=q,V=versions,UNITS=u,SPECS=src,user=fake),patch.object(core,'mount',return_value={'id':'24'if kind=='remount'else'23'}),patch.object(f,'verify_code',return_value=True),patch.object(f,'deep_verify',full):
   refs=[]
   for v,p in versions.items():
    for n in ['tmp','state','index','checkpoints','sensors']:(p/n).mkdir(parents=True,mode=0o700)
    name=m.unit(v)
    (u/name).write_bytes(b'initial');(q/'pre'/name).write_bytes(b'initial')
    for y in [m.path(v),m.src(v)]:
     assert y.is_relative_to(q)
     y.parent.mkdir();y.write_bytes(b'new')
    items={};(p/'state/worker.lock').touch(mode=0o600)
    for y in FIXED:
     target=p/'state'/y
     r=dict(snapshot='test1',mount_id='23',phase='completed')
     if y.endswith('sqlite3'):
      with contextlib.closing(sqlite3.connect(target))as c:
       c.execute('create table info(value text)');c.execute('insert into info values(?)',(json.dumps(r),));c.commit()
     else:write_json(target,r)
     items['state/'+y]=dict(sha=digest(target),inode=ident(target))
     refs.append((target,digest(target)))
    a=dict(mid='23',snapshot='test1',issued='p1',materialized=items,sensors=0,batches=0)
    if v==f.REPLICA and kind=='other_snapshot':a['issued']='p2'
    if v==f.REPLICA and kind=='other_digest':items['state/job.json']['sha']='different'
    write_json(q/(v+'-last.json'),a)
    op=dict(phase='waiting',role='writer' if v==f.PRIMARY else 'replica',pid=41 if v==f.PRIMARY else 42)
    if kind=='wrong_worker':op['pid']=9001
    if kind=='busy':op['phase']='indexing'
    write_json(q/(v+'-operation.json'),op)
   if kind=='staging':(versions[f.PRIMARY]/'tmp/raid-publish-test').mkdir()
   if kind=='modified':m.path(f.REPLICA).write_text('edited')
   if kind=='db_touched':os.utime(versions[f.PRIMARY]/'state/catalog.sqlite3',(0,0))
   if kind=='unsealed':(versions[f.PRIMARY]/'state/content.building').touch()
   # Derive the synthetic available space from the actual disposable SQLite byte sizes.
   budgets=f.precheck()
   test_budget=(budgets.get('required_free',0)+budgets['original_dual'].get('required_free',0))//2
   outcome='ok'
   with patch.object(shutil,'disk_usage',size) if kind in ('no_space','single_only')else contextlib.nullcontext():
    prev=f.precheck()
    if kind=='single_only':assert prev['ready'] and not prev['original_dual']['ready'],prev
    try:
     with contextlib.redirect_stdout(__import__("io").StringIO()):f.apply()
    except RuntimeError as x:outcome=str(x)
   success=kind in ('normal','single_only')
   assert (outcome=='ok')==success,(kind,outcome,prev)
   if kind in ('checksum','racing'):assert calls==['stop','start'],calls
   elif not success and kind not in ('reload_fault','start_fault'):assert not calls,(kind,calls)
   if kind in ('reload_fault','start_fault'):assert len(faults)==1 and outcome==kind
   assert m.path(f.REPLICA).exists()and m.path(f.PRIMARY).exists()!=success
   assert all(v=='active'for v in units.values())
   assert all(digest(x)==h for x,h in refs)
   return dict(case=kind,outcome=outcome,calls=calls,both_unchanged_databases=True,standby_unchanged=True)
os.umask(0o077)
cases='normal single_only checksum racing busy other_snapshot other_digest no_space remount staging modified db_touched unsealed wrong_worker reload_fault start_fault'.split()
res=[one(k)for k in cases]
print('passed',len(res))
