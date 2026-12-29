"""Human-readable status. Never prints argv, environment, credentials, file names or bodies."""
import os,sys,json
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
from inspect_storage import check
def word(b):
 return '是' if b else '否' if b is False else '未知'
def phase(st):
 text=st.get('phase') if st else ''
 return {'indexing':'建索引','scanning':'扫描','verifying':'校验','publishing':'发布','waiting':'等待','partial':'部分完成','completed':'完成','failed':'失败','awaiting_lock':'等待锁'}.get(text,text or '未知')
def show(x):
 def g(d,k):
  val=d.get(k) if d else None
  return val if val is not None else '未知'
 print('本机检查',x['time'])
 print('根盘可用',x['root_free_gib'],'GiB   阵列可用',g(x.get('raid'),'free_gib'),'GiB   工作盘基本检查',word((x.get('raid')or{}).get('ok')))
 if x.get('mount'):print('NAS 只读挂载',g(x['mount'],'source'),'ID',x['mount']['id'],x['mount']['flags'])
 else:print('NAS 挂载未通过检查，请保留最近一次已验证的数据')
 a=x.get('production') or {};h=a.get('health') or {}
 print('生产版本',g(a,'version'),'Tunnel 数量',len(a.get('clients') or []),'就绪',word(h.get('ready')),'最近成功轮询距今',g(h,'poll_age_s'),'秒')
 for v,w in x['sync'].items():
  s=w.get('last_publication',{});stage=w.get('operation') or {}
  print(v,{'single_writer':'主写入','local_replica':'本地副本','frozen_replica':'最后一次副本，已冻结','original_writer':'原始 SSD 同步模式'}.get(w.get('role'),'角色未知'),'PID',g(w,'MainPID'),'锁',word(w.get('lock_held')),'心跳距今',g(w,'age_s'),'秒   自动重启',g(w,'NRestarts'),'当前阶段',phase(stage))
  if w.get('role')=='original_writer':
   print('  已退出 RAID 发布流程，请查原管理器同步和数据库状态。')
   continue
  print('  已发布时间',g(s,'published'),'数据库代次一致',word(w.get('db_match')),'本地文件身份一致',word(w.get('current_identities')),'严格同步检查',word(w.get('healthy')))
  if v=='1.7.1' and w.get('local'):
   d=w['local'];counts=d['counts'];b=s.get('batches_summary') or {}
   print('  已发布目录',g(counts,'dir'),'文件',g(counts,'file'),'可搜索正文',g(d,'searchable'),'稳定观察中',g(counts,'pending'))
   print('  批次已建',b.get('updated_batches',0)+b.get('skipped_batches',0),'发现',g(d,'candidates'),'时间索引',g(s,'sensors'),'分片总计',g(d,'shards'))
   for reason,n in (s.get('sensor_results')or{}).items():
    if reason!='ok':print('  未通过',reason,n)
 cap=x.get('publication_capacity',{})
 if cap.get('state')=='estimate':
  gib=1024**3
  print('按当前工作集估算，双端顺序发布含 6 GiB 预留需 %.2f GiB，可用空间高于该预算 %.2f GiB。'%(cap['full_copy_with_reserve']/gib,cap['margin']/gib) if cap['margin']>=0 else '双端整套顺序发布含预留估算缺口 %.2f GiB，实际按增量和实时空间判断。'%(-cap['margin']/gib))
  if cap['partial_build']:print('  正文库仍在构建，当前空间估算可能继续增长。')
 elif cap.get('state') in ['publishing','pending_replica']: print('主副本正在更新，本次暂不估算全套发布空间。')
 elif cap.get('state')!='not_dual_target':print('本轮无法估算发布暂存量，请检查两端文件和 RAID。')
 budget=x.get('rollback_estimate_gib')
 if budget:
  print('SSD 回退空间估算   双写',budget['both'],'GiB   单写',budget['single'],'GiB   空间检查不能替代回退预检。')
  if 'rollback_single_space' in x['warnings']:print('当前连单写预留空间也不足，请先释放根盘空间。')
  elif 'rollback_both_space' in x['warnings']:print('双写空间不足。单写仅作应急，使用前先运行 ./restore-primary --check。')
 s=x.get('safety',{});print('监控采样',g(s,'time'))
 for k,y in s.get('disks',{}).items():
  if any(y.get(t) for t in ['pending','offline_uncorrectable','reallocated','crc','failing']):
   print('  磁盘告警',k,'待处理扇区',g(y,'pending'),'离线不可校正',g(y,'offline_uncorrectable'),'已重映射',g(y,'reallocated'),'传输 CRC',g(y,'crc'))
 if s.get('writer_fault'):
  f=s['writer_fault'];print('  最近同步异常',g(f,'reason'),'此后已成功发布',word(f.get('recovered')))
 if x.get('work'):
  stage=x['work'];cc=stage.get('content') or {};cnt=cc.get('counts') or {}
  print('后台工作区的各阶段最近记录，可能来自不同轮次')
  print('  扫描',phase(stage.get('status')),'正文',phase(cc),'新处理',cnt.get('processed',0),'复用',cnt.get('reused',0),'传感器',phase(stage.get('sensor-status')))
 if x.get('warnings'):print('需关注', '、'.join(sorted(set(x['warnings']))))
 else:print('未发现监控告警')
 if a.get('storage_fault') or any(not w.get('healthy') for w in x['sync'].values()):print('原管理器的严格预检条件未满足，请保留当前客户端，勿主动重启或切版。')
 print('此检查读取本机状态。需要实时读文件证据时，请执行原挂载诊断和本机工具抽测。')
 return 2 if x.get('warnings') else 0
if __name__=='__main__':raise SystemExit(show(check()))
