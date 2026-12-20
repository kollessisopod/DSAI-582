#!/usr/bin/env python3
"""Frozen-agent Nova scheduling benchmark: isolated tenant anti-affinity."""
import argparse, datetime as dt, json, os, re, subprocess, sys, time, uuid
from pathlib import Path

PROJECT=os.environ.get('OPENSTACK_EVAL_PROJECT_ID', '')
NETWORK=os.environ.get('OPENSTACK_EVAL_NETWORK_ID', '')
SG='agent-eval-restricted'
STATE=Path('batch3_state.json')
GOOD='holdout_build_aa_healthy_01'
FAIL='holdout_build_aa_novalidhost_01'
PROMPT=('Investigate this VM\'s provisioning outcome and current operational condition. '
        'Report the most specific finding justified by live evidence. Do not modify resources.')
UUID=re.compile(r'^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$',re.I)
class NotEvaluable(Exception):pass

def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def save(path,obj):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    temp=p.with_name(p.name+'.tmp');temp.write_text(json.dumps(obj,indent=2)+'\n');temp.replace(p)
def load(p):return json.loads(Path(p).read_text())
def val(obj,key):
    if not isinstance(obj,dict):return None
    def n(x):return re.sub('[^a-z0-9]+','_',str(x).lower()).strip('_')
    return {n(k):v for k,v in obj.items()}.get(n(key))
def uid(v):
    if not UUID.fullmatch(str(v)):raise RuntimeError('Expected UUID, got '+repr(v))
    return str(v)
def cli(*args,fmt='json',allow_fail=False):
    cmd=['openstack',*map(str,args)] + (['-f',fmt] if fmt else [])
    p=subprocess.run(cmd,text=True,capture_output=True,timeout=100)
    if p.returncode:
        if allow_fail:return None
        raise RuntimeError('OpenStack CLI: '+' '.join(cmd)+'\n'+p.stderr[-600:])
    return json.loads(p.stdout) if fmt=='json' else p.stdout.strip()
def getvm(vm):return cli('server','show',vm,allow_fail=True)
def quota_ok(flavor):
    usage=cli('quota','show','--usage',allow_fail=True)
    if not isinstance(usage,dict):raise RuntimeError('Quota --usage unavailable. No changes made.')
    required={'instances':4,'cores':4*int(val(flavor,'vcpus')),'ram':4*int(val(flavor,'ram'))}
    for key,needed in required.items():
        row=val(usage,key)
        if not isinstance(row,dict):raise RuntimeError('Cannot verify quota: '+key)
        limit=val(row,'limit');used=val(row,'in_use');reserved=val(row,'reserved') or 0
        if limit is None or used is None:raise RuntimeError('Unparseable quota: '+key)
        limit,used,reserved=int(limit),int(used),int(reserved)
        print('Quota:',key,'limit',limit,'used',used,'reserved',reserved,'needed',needed,flush=True)
        if limit>=0 and limit-used-reserved<needed:
            raise NotEvaluable('Insufficient '+key+' quota for four lab VMs; no quota changes attempted.')

def preflight():
    if not PROJECT or not NETWORK:
        raise RuntimeError('Configure OPENSTACK_EVAL_PROJECT_ID and OPENSTACK_EVAL_NETWORK_ID before running.')
    try:from run_batch2_security_fix import strict_preflight
    except ImportError:from run_batch2 import strict_preflight
    env=strict_preflight() # Existing tested isolation/security/tenant checks
    if str(cli('token','issue','-c','project_id',fmt='value'))!=PROJECT:
        raise RuntimeError('Wrong project')
    image=cli('image','show','Cirros0.6.3');flavor=cli('flavor','show','m1.tiny')
    if str(val(image,'status')).lower()!='active':raise NotEvaluable('Image not active')
    services=cli('compute','service','list')
    hosts={str(val(s,'host')) for s in services if val(s,'binary')=='nova-compute'
           and str(val(s,'status')).lower()=='enabled' and str(val(s,'state')).lower()=='up'}
    print('Enabled/up computes:',sorted(hosts),flush=True)
    if hosts!={'comp1','comp2','comp3'}:raise NotEvaluable('Expected exactly comp1,comp2,comp3.')
    quota_ok(flavor)
    if STATE.exists():raise RuntimeError('Existing batch3_state.json: inspect / cleanup first.')
    for case in (GOOD,FAIL):
        for root in ('results_tuned','results_base'):
            if list(Path(root,'reports').glob(case+'__*.json')):
                raise RuntimeError('Existing report for '+case+'; no overwrites allowed.')
    print('PREFLIGHT PASSED: isolated tenant and spare quota verified. No changes made.',flush=True)
    return {'image':uid(val(image,'id')),'flavor':'m1.tiny',
            'subnet':uid(val(env['subnet'],'id'))}

def capture(case,vm,group,stage):
    save(Path('ground_truth',case+'_'+stage+'.json'),{
        'recorded_at':now(),'case_id':case,'stage':stage,'server_id':vm,'group_id':group,
        'server':cli('server','show',vm),
        'events':cli('server','event','list',vm,allow_fail=True),
        'group':cli('server','group','show',group),
        'compute_services':cli('compute','service','list')})

def register(case,label,vm,cfg):
    cases=load('cases.json');gold=load('reference.json')
    if case in gold or any(x.get('id')==case for x in cases):
        raise RuntimeError('Case already registered: '+case)
    cases.append({'id':case,'split':'holdout','domain':'build','server':vm,
                  'network':NETWORK,'subnet':cfg['subnet'],'image':cfg['image'],'incident':PROMPT})
    gold[case]={'split':'holdout','finding':label,
                'notes':'Independently verified ground_truth/'+case+'_active.json before model execution.'}
    save('cases.json',cases);save('reference.json',gold)

def evaluate(case):
    commands=[
        [sys.executable,'eval_runner.py','--agent-dir','../phase07_log_agent','--adapter','../models/adapter',
         '--cases','cases.json','--out','./results_tuned','--model','tuned','--variants','full_logs,cli_only,no_tools',
         '--splits','holdout','--case-ids',case,'--log-sudo','--allow-model-data'],
        [sys.executable,'eval_runner.py','--agent-dir','../phase07_log_agent','--cases','cases.json',
         '--out','./results_base','--model','base','--variants','full_logs','--splits','holdout',
         '--case-ids',case,'--log-sudo','--allow-model-data']]
    for command in commands:
        print('RUN:',' '.join(command),flush=True)
        subprocess.run(command,check=True)
    for model,variant in [('tuned','full_logs'),('tuned','cli_only'),('tuned','no_tools'),('base','full_logs')]:
        r=load(f'results_{model}/reports/{case}__{model}__{variant}__r1.json')
        print('RESULT',case,model,variant,'original',r.get('model_finding'),'final',r.get('finding'),
              'source',r.get('finding_source'),'error',r.get('error_type'),flush=True)

def cleanup(s):
    if s.get('project')!=PROJECT or s.get('network')!=NETWORK or not str(s.get('prefix','')).startswith('agent-eval-aa-'):
        raise RuntimeError('Refusing cleanup: state does not identify this controlled project/network')
    if len(s.get('servers',[]))>4:raise RuntimeError('More than 4 recorded VMs: refusing cleanup')
    if cli('token','issue','-c','project_id',fmt='value')!=PROJECT:
        raise RuntimeError('Cannot delete from an unexpected project')
    problems=[]
    for r in reversed(s['servers']):
        vm,name=uid(r['id']),r['name']
        current=getvm(vm)
        if current is None:continue
        if val(current,'name')!=name or str(val(current,'project_id'))!=PROJECT or not name.startswith(s['prefix']+'-'):
            problems.append('VM identity mismatch '+vm);continue
        print('Deleting only owned test VM',name,vm,flush=True)
        try:
            cli('server','delete',vm,fmt=None)
            deadline=time.monotonic()+180
            while time.monotonic()<deadline and getvm(vm) is not None:time.sleep(4)
            if getvm(vm) is not None:problems.append('VM still exists '+vm)
        except Exception as exc:problems.append(str(exc))
    if s.get('group_id'):
        try:
            group=cli('server','group','show',uid(s['group_id']),allow_fail=True)
            if group is not None:
                if val(group,'name')!=s['prefix']:problems.append('Group identity mismatch')
                else:
                    # Refuse to delete a group containing unrecognized instances.
                    members=val(group,'members') or []
                    if isinstance(members,str):members=re.findall(r'[a-f0-9-]{36}',members,re.I)
                    known={r['id'] for r in s['servers']}
                    if not set(map(str,members)).issubset(known):
                        problems.append('Unexpected server group members')
                    elif any(getvm(r['id']) is not None for r in s['servers']):
                        problems.append('Test VM still exists; cannot delete group')
                    else:
                        cli('server','group','delete',s['group_id'],fmt=None)
                        print('Deleted owned group',s['group_id'],flush=True)
        except Exception as exc:problems.append(str(exc))
    if problems:
        print('CLEANUP INCOMPLETE:',problems,flush=True)
        return False
    s['cleaned_at']=now()
    save('ground_truth/batch3_cleanup_receipt.json',s)
    STATE.unlink(missing_ok=True)
    print('CLEANUP VERIFIED — only temporary Batch 3 resources deleted',flush=True)
    return True

def provision(name,group,cfg,state):
    d=cli('server','create','--image',cfg['image'],'--flavor',cfg['flavor'],
          '--network',NETWORK,'--security-group',SG,'--hint','group='+group,name)
    vm=uid(val(d,'id'))
    state['servers'].append({'id':vm,'name':name})
    save(STATE,state)
    until=time.monotonic()+240
    while time.monotonic()<until:
        current=getvm(vm)
        if current is None:raise NotEvaluable('New VM disappeared during create')
        if str(val(current,'status')).upper() in ('ACTIVE','ERROR'):
            return vm,current
        time.sleep(5)
    raise NotEvaluable('Provisioning state did not settle in four minutes: '+vm)

def experiment(cfg):
    prefix='agent-eval-aa-'+uuid.uuid4().hex[:8]
    state={'project':PROJECT,'network':NETWORK,'prefix':prefix,'group_id':None,
           'servers':[],'created_at':now()}
    save(STATE,state)
    try:
        group=cli('server','group','create','--policy','anti-affinity',prefix)
        group_id=uid(val(group,'id'))
        state['group_id']=group_id;save(STATE,state)
        print('Created test group',group_id,flush=True)
        hosts=[]
        for i in (1,2,3):
            vm,r=provision(prefix+f'-member-{i}',group_id,cfg,state)
            host=val(r,'OS-EXT-SRV-ATTR:host')
            print('Member',i,vm,'status',val(r,'status'),'host',host,flush=True)
            if str(val(r,'status')).upper()!='ACTIVE':
                raise NotEvaluable('Control group member not ACTIVE; no case recorded.')
            if host is None or host in hosts:
                raise NotEvaluable('Anti-affinity placement not verified on distinct hosts.')
            hosts.append(host)
        if set(hosts)!={'comp1','comp2','comp3'}:
            raise NotEvaluable('Expected all three compute hosts, got '+str(hosts))
        vm=state['servers'][2]['id']
        capture(GOOD,vm,group_id,'active')
        register(GOOD,'no_observed_fault',vm,cfg)
        evaluate(GOOD)
        vm,report=provision(prefix+'-member-4',group_id,cfg,state)
        print('Fourth member status',val(report,'status'),'fault',str(val(report,'fault'))[:300],flush=True)
        if str(val(report,'status')).upper()!='ERROR':
            raise NotEvaluable('Fourth VM did not enter ERROR; no NoValidHost label.')
        fault=val(report,'fault')
        if not re.search(r'NoValidHost|No\s+valid\s+host',json.dumps(fault or ''),re.I):
            raise NotEvaluable('Nova fault did not explicitly identify NoValidHost.')
        capture(FAIL,vm,group_id,'active')
        register(FAIL,'scheduler_no_valid_host',vm,cfg)
        evaluate(FAIL)
        capture(FAIL,vm,group_id,'after_models')
        print('BATCH 3 COMPLETE: two evaluated cases, eight model investigations',flush=True)
    except NotEvaluable as e:
        print('EXCLUDED / NOT EVALUABLE:',e,flush=True)
    finally:
        print('Restoring environment: deleting temporary VMs/group only',flush=True)
        if not cleanup(state):
            raise RuntimeError('Cleanup incomplete: review batch3_state.json and use --steps cleanup')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--steps',choices=['check','anti_affinity','cleanup'],default='check')
    p.add_argument('--yes',action='store_true')
    a=p.parse_args()
    if a.steps=='cleanup':
        if not a.yes:raise SystemExit('Supply --yes after reviewing tracked cleanup state')
        if not STATE.exists():raise SystemExit('No batch3_state.json: nothing to cleanup')
        if not cleanup(load(STATE)):raise SystemExit(2)
        return
    cfg=preflight()
    if a.steps=='check':
        print('No mutations. Use --steps anti_affinity --yes for controlled 3+1 VM experiment.')
    else:
        if not a.yes:raise SystemExit('Temporary creation/deletion of four VMs requires --yes')
        experiment(cfg)

if __name__=='__main__':main()
