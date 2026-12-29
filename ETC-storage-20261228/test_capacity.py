import sys,os
sys.path.insert(0,'/home/mcp-example/ETC-storage-20261228')
import capacity as c
from publisher import write_json,OPS,GIB,time_now
from unittest.mock import patch
items=[]
for name,f,w,a,b,need,delta,lv in [
    ('same',20,5,5,5,11,0,'within_estimate'),
    ('both_grow',14,6,4,4,14,4,'risk'),
    ('keep_old_as_reserve',11,4,7,7,10,0,'tight'),
    ('first_target_grows',20,6,3,7,15,3,'within_estimate'),
    ('second_target_grows',10,5,6,4,11,1,'risk'),
    ('two_extra',13,5,5,5,11,0,'within_estimate'),
    ('negative_remaining',2,6,1,1,17,10,'risk')]:
    q=c.project(f*GIB,w*GIB,[a*GIB,b*GIB])
    assert q['full_copy_with_reserve']==need*GIB and q['projected_net_growth']==delta*GIB and q['level']==lv
    items.append(name)
for y in [(1,2,[]),(0,0,[1,2]),(-1,1,[1,1]),(12,11,[1,0])]:
    try:c.project(*y)
    except ValueError:items.append('invalid_'+str(len(items)))
    else:raise AssertionError
for val,al in [({'state':'publishing'},[]),({'state':'pending_replica'},[]),({'level':'tight'},['publication_budget_tight']),({'level':'risk'},['publication_budget_risk'])]:
    with patch.object(c,'measure',return_value=val):
        assert c.collect()==(val,al);items.append(str(val))
with patch.object(c,'guard',side_effect=RuntimeError('unmounted')):
    assert c.collect()[1]==['space_estimate_unavailable'];items.append('invalid_mount')
print('capacity simulations passed',len(items))
