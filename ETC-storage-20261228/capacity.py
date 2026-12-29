"""Read-only operator estimates. Does not participate in release eligibility.
Only stat metadata on controlled local paths. No mounts, scans or NAS bodies.
"""
import os,stat,shutil
from publisher import V,OPS,LIVE,BACK,RAID,HOME,FIXED,GIB,allowed,private,ident,read,guard,require,time_now

def project(available,working,old,block=4096):
    # Full sequential replacement, rounded up for allocation. Compute both
    # stage peaks independently; do not assume space released by a smaller generation.
    if (len(old)!=2 or min(working,block,*old)<=0 or available<0):
        raise ValueError('invalid_sizes')
    growth=[max(working-x,0) for x in old]
    peak=working+growth[0]
    need=peak+6*GIB
    margin=available-need
    return dict(free=available,existing=old,observed_work=working,peak_new_bytes=peak,
                full_copy_with_reserve=need,margin=margin,
                projected_net_growth=sum(growth),projected_post_copy_free=available-sum(growth),
                level='risk' if margin<=0 else 'tight' if margin<2*GIB else 'within_estimate')
def totals(folder,unit):
    size=0;count=0
    for subdir in ('state','sensors','checkpoints','index'):
        parent=folder/subdir
        private(parent)
        for p in parent.iterdir():
            k=subdir+'/'+p.name
            if not allowed(k):continue
            st=private(p,'file')
            size+=((st.st_size+unit-1)//unit)*unit;count+=1
    committed=private(folder/'state/content.sqlite3','file').st_size
    build=folder/'state/content.building'
    progress=private(build,'file').st_size if os.path.lexists(build) else 0
    size+=max(0,((progress+unit-1)//unit-(committed+unit-1)//unit))*unit
    return size,count,committed,progress
def measure():
    guard()
    for version,folder in V.items():
        unit='etc-zspace-next-sync-'+version.replace('.','-')+'.service.d'
        if not (HOME/'.config/systemd/user'/unit/'80-raid-20261228.conf').is_file():
            return dict(time=time_now(),state='not_dual_target')
        if read(OPS/(version+'-operation.json'))['phase']=='publishing' or any((folder/'tmp').glob('raid-publish-*')):
            return dict(time=time_now(),state='publishing')
    size=os.statvfs(OPS).f_frsize
    labels=[read(OPS/(v+'-last.json')) for v in V]
    if labels[0]['issued']!=labels[1]['issued']:
        return dict(time=time_now(),state='pending_replica')
    # Credit only the allocated bytes of the formerly published files; do not
    # assume old files outside the manifest will be removed on either side.
    original=[]
    for root,record in zip(V.values(),labels):
        subtotal=0
        for k,item in record['materialized'].items():
            require(allowed(k) and ident(root/k)==item['inode'],'receipt_changed')
            st=private(root/k,'file')
            subtotal+=min((st.st_size+size-1)//size*size,st.st_blocks*512)
        original.append(subtotal)
    work,count,text,progress=totals(RAID,size)
    for version,record in zip(V,labels):
        require(read(OPS/(version+'-last.json'))['issued']==record['issued'],'changed_during_estimate')
    r=project(shutil.disk_usage(OPS).free,work,original,size)
    r.update(time=time_now(),state='estimate',files=count,snapshot=labels[0]['snapshot'],
             source_content=text,partial_build=progress,block_bytes=size)
    return r
def collect():
    try:r=measure()
    except Exception:return {'state':'unavailable'},['space_estimate_unavailable']
    warnings=[]
    if r.get('level') in ('tight','risk'):warnings.append('publication_budget_'+r['level'])
    return r,warnings
