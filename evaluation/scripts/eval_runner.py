#!/usr/bin/env python3
"""Frozen Phase 7.3 evaluation harness. No infrastructure mutations.

Loads each model once per invocation, reuses it across read-only cases,
records predictions and tool traces without exposing hidden gold labels.
"""
import argparse
import datetime as dt
import hashlib
import importlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import time
import traceback
import uuid

# Phase 7.3 source fingerprints from the exact provided release archive.
# Updating the agent requires a new evaluation protocol and a fresh holdout.
FROZEN_SOURCE = {
    'live_agent.py': '6e73cb0a05e4b6b68c08f9b07b19680ae78fe40b71a290c03ea3dee6f83ca366',
    'kolla_log_probe.py': '64dfb9b5e026b6284bfefe13547c323491e6c293bc0f262ab607644676057c44',
    'kolla_logs.py': '2d426fcf4e32ca30e5379280b041a2492302e46a3cb59d7f41d1578fa46b7ee0',
}


def sha256(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block)
    return h.hexdigest()


def read_json(p):
    with open(p,encoding='utf-8') as f: return json.load(f)


def dump_json(p,data):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n',encoding='utf-8');tmp.replace(p)


def load_agent(src):
    sys.path.insert(0,str(src.resolve()))
    return importlib.import_module('live_agent')


def validate_case(case,agent):
    key=str(case.get('id',''))
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{1,60}',key):raise ValueError('case.id must be a safe unique short ID')
    if case.get('split') not in ('development','holdout','calibration'):
        raise ValueError(key+': split must be development/holdout/calibration')
    if case.get('domain') not in agent.ROUTES:raise ValueError(key+': unsupported domain')
    for k in ('server','network','subnet','image','volume'):
        if k in case and case[k] is not None:
            try:uuid.UUID(case[k])
            except (TypeError,ValueError):raise ValueError(key+': invalid UUID in '+k)
    prompt=case.get('incident')
    if not isinstance(prompt,str) or not prompt.strip() or len(prompt)>10000:
        raise ValueError(key+': incident must be a nonempty text <= 10000 characters')
    if any(k in case for k in ('expected_finding','ground_truth','label','correct_answer','expected_recommendation')):
        raise ValueError(key+': keep gold labels in separate reference.json, never in cases.json')
    if not case.get('server') and case['domain'] in ('lifecycle','build','rpc','network','security'):
        raise ValueError(key+': server UUID required for this benchmark')
    return key


def base_model(agent):
    import torch
    from transformers import AutoTokenizer,AutoModelForCausalLM,BitsAndBytesConfig
    if not torch.cuda.is_available():raise RuntimeError('CUDA required for model comparison')
    dtype=torch.bfloat16 if torch.cuda.get_device_capability(0)[0]>=8 else torch.float16
    q=BitsAndBytesConfig(load_in_4bit=True,bnb_4bit_quant_type='nf4',bnb_4bit_use_double_quant=True,bnb_4bit_compute_dtype=dtype)
    class Base:
        def __init__(self):
            self.torch=torch
            self.tokenizer=AutoTokenizer.from_pretrained(agent.MODEL,revision=agent.REVISION)
            self.model=AutoModelForCausalLM.from_pretrained(agent.MODEL,revision=agent.REVISION,quantization_config=q,device_map={'':0},dtype=dtype).eval()
        def choose(self,messages,letters):
            ids=[self.tokenizer.encode(letter,add_special_tokens=False) for letter in letters]
            if any(len(i)!=1 for i in ids):raise ValueError('Bad option tokenization')
            txt=self.tokenizer.apply_chat_template(messages,tokenize=False,add_generation_prompt=True)
            x=self.tokenizer(txt,return_tensors='pt',add_special_tokens=False).to('cuda:0')
            with torch.inference_mode(): scores=self.model(**x,use_cache=False,logits_to_keep=1).logits[0,-1].float()
            return letters[int(scores[[i[0] for i in ids]].argmax().item())]
    return Base()


def no_tool_evaluation(agent,model,case):
    import string
    start=time.monotonic()
    items=list(agent.FINDINGS.items())
    letters=list(string.ascii_uppercase[:len(items)])
    if len(items)>26:raise ValueError('Too many finding labels for letter selection')
    menu='\n'.join(f'{a}. {desc}' for a,(_,desc) in zip(letters,items))
    system=agent.SYSTEM+' You have no access to any tools for this evaluation. Do not imagine any OpenStack state or logs. Select unknown when the operator text does not establish a specific failure.'
    prompt=json.dumps({'initial_logs':case['incident'],'domain':case['domain'],'observed_diagnostics':[]},ensure_ascii=False)
    messages=[{'role':'system','content':system},{'role':'user','content':prompt+'\nTask: Select the most supported finding from operator text alone.\n'+menu+'\nAnswer with one letter.'}]
    letter=model.choose(messages,letters)
    if letter not in letters:raise RuntimeError('Invalid model letter')
    finding=items[letters.index(letter)][0]
    return {'timestamp':agent.now(),'mode':'no_tool_ablation','domain':case['domain'],'scope':{k:case[k] for k in ('server','network','subnet','image','volume') if case.get(k)},'initial_logs':case['incident'],
        'model_finding':finding,'finding':finding,'finding_source':'model_choice_no_tools','evidence_ids':[],'model_evidence_ids':[],
        'recommendation':None,'model_recommendation':None,'records':[],'decisions':[{'stage':'no_tool_finding','letter':letter,'choice':finding}],
        'seconds':round(time.monotonic()-start,3),'limitations':['No tool evidence available; this is an information ablation, not an equivalent-context diagnostic baseline.']}


def cli_and_log_evaluation(agent,model,case,variant,args):
    scope={k:case[k] for k in ('server','network','subnet','image','volume') if case.get(k)}
    cli=agent.CLI(scope,timeout=args.cli_timeout)
    collector=None
    if variant=='full_logs':
        from kolla_logs import KollaLogCollector
        collector=KollaLogCollector(args.log_hosts.split(','),sudo=args.log_sudo,since=None,until=None)
        collector.auto_window=True
    return agent.investigate(cli,model,case['incident'],case['domain'],budget=args.budget,collector=collector,log_services=None)


def environment(agent,src,adapter,model_name,variants):
    python_files=sorted(list(src.glob('*.py')))
    return {'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'agent_model':agent.MODEL,'model_revision':agent.REVISION,'adapter_expected_sha256':agent.ADAPTER_SHA,
            'adapter_actual_sha256':sha256(adapter/'adapter_model.safetensors') if adapter and (adapter/'adapter_model.safetensors').exists() else None,
            'model_mode':model_name,'variants':variants,'python_version':platform.python_version(),
            'python_executable':sys.executable,'openstack_executable':shutil.which('openstack'),
            'source_hashes':{p.name:sha256(p) for p in python_files},
            'gpu_note':'Check nvidia-smi separately and record exact device/driver before submission.',
            'environment_note':'No OpenStack credentials or token values are written to the manifest.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--agent-dir',type=Path,required=True)
    p.add_argument('--cases',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--adapter',type=Path)
    p.add_argument('--model',choices=('tuned','base'),default='tuned')
    p.add_argument('--variants',default='full_logs,cli_only,no_tools',help='Comma-separated: full_logs,cli_only,no_tools')
    p.add_argument('--splits',default='holdout',help='Comma-separated: holdout,development,calibration')
    p.add_argument('--case-ids',default='',help='Optional comma-separated case IDs to run WHILE each fault is active')
    p.add_argument('--log-hosts',default='ctrl1,ctrl2,ctrl3,comp1,comp2,comp3')
    p.add_argument('--log-sudo',action='store_true')
    p.add_argument('--budget',type=int,default=12)
    p.add_argument('--cli-timeout',type=int,default=30)
    p.add_argument('--repeats',type=int,default=1)
    p.add_argument('--allow-model-data',action='store_true',help='Explicitly approve processing scoped OpenStack data by local model')
    p.add_argument('--dry-run',action='store_true',help='Validate cases and inspect planned work; no GPU or OpenStack calls')
    a=p.parse_args()
    for fn, expected_sha in FROZEN_SOURCE.items():
        source=a.agent_dir/fn
        if not source.exists() or sha256(source)!=expected_sha:
            p.error('Frozen Phase 7.3 source mismatch: '+str(source)+'. Do not silently evaluate modified code.')
    agent=load_agent(a.agent_dir)
    cases=read_json(a.cases)
    if not isinstance(cases,list):p.error('--cases must contain a JSON array')
    ids=[validate_case(c,agent) for c in cases]
    if len(ids)!=len(set(ids)):p.error('Case IDs must be unique')
    variants=[s.strip() for s in a.variants.split(',') if s.strip()]
    splits=[s.strip() for s in a.splits.split(',') if s.strip()]
    if not variants or any(v not in ('full_logs','cli_only','no_tools') for v in variants):p.error('Invalid --variants')
    if not splits or any(s not in ('holdout','development','calibration') for s in splits):p.error('Invalid --splits')
    if a.repeats not in (1,2,3):p.error('repeats must be 1..3')
    if a.budget<1 or a.budget>12:p.error('budget must be 1..12')
    only_ids={x.strip() for x in a.case_ids.split(',') if x.strip()}
    if only_ids and not only_ids.issubset(set(ids)):p.error('Unknown --case-ids: '+','.join(sorted(only_ids-set(ids))))
    chosen=[c for c in cases if c['split'] in splits and (not only_ids or c['id'] in only_ids)]
    if not chosen:p.error('No cases match --splits')
    planned=len(chosen)*len(variants)*a.repeats
    print('Plan:',len(chosen),'cases x',len(variants),'variants x',a.repeats,'repeat(s) =',planned,'investigations')
    for c in chosen:print(' ',c['id'],c['split'],c['domain'],{k:c.get(k) for k in ('server','subnet','network') if c.get(k)})
    if a.dry_run:return
    if not a.allow_model_data:p.error('Pass --allow-model-data after reviewing data-access policy')
    if not a.adapter and a.model=='tuned':p.error('--adapter required for tuned model')
    if a.model=='tuned' and sha256(a.adapter/'adapter_model.safetensors')!=agent.ADAPTER_SHA:
        p.error('Adapter does not match the frozen Phase 4 checkpoint')
    if not shutil.which('openstack') and any(v!='no_tools' for v in variants):p.error('openstack executable missing')
    a.out.mkdir(parents=True,exist_ok=True)
    manifest=environment(agent,a.agent_dir,a.adapter,a.model,variants)
    existing=a.out/'run_manifest.json'
    if existing.exists():
        older=read_json(existing)
        for field in ('source_hashes','model_mode','variants','adapter_actual_sha256'):
            if older.get(field)!=manifest.get(field):p.error('Output directory contains a different frozen setup: '+field)
    else:dump_json(existing,manifest)
    start=time.monotonic()
    model=agent.LocalModel(a.adapter) if a.model=='tuned' else base_model(agent)
    load_seconds=round(time.monotonic()-start,3)
    print('Model initialization:',load_seconds,'seconds')
    for c in chosen:
        for variant in variants:
            for repeat in range(1,a.repeats+1):
                name=f"{c['id']}__{a.model}__{variant}__r{repeat}"
                output=a.out/'reports'/f'{name}.json'
                if output.exists():
                    print('Existing:',output,'(skipping)');continue
                print('Running',name,flush=True)
                wall=time.monotonic()
                try:
                    if variant=='no_tools':report=no_tool_evaluation(agent,model,c)
                    else:report=cli_and_log_evaluation(agent,model,c,variant,a)
                    elapsed=round(time.monotonic()-wall,3)
                    report['evaluation']={'case_id':c['id'],'split':c['split'],'variant':variant,
                        'model_mode':a.model,'repeat':repeat,'wall_seconds_excluding_model_load':elapsed,
                        'model_load_seconds_one_time':load_seconds,'evaluation_runner':'eval_runner_v1',
                        'incident_source':'operator-authored blind prompt'}
                    dump_json(output,report)
                    print(' ',report.get('finding'),'/ original:',report.get('model_finding'),'wall:',elapsed,'s',flush=True)
                except Exception as e:
                    elapsed=round(time.monotonic()-wall,3)
                    error={'evaluation':{'case_id':c['id'],'split':c['split'],'variant':variant,'model_mode':a.model,'repeat':repeat,'wall_seconds_excluding_model_load':elapsed},
                           'error_type':type(e).__name__,'error_message':str(e)[:300], 'status':'harness_error'}
                    dump_json(output,error)
                    print('ERROR',name,type(e).__name__,str(e)[:200],file=sys.stderr,flush=True)
    print('Saved to',a.out)
    print('Model load time',load_seconds,'seconds; per-case wall time excludes one-time load.')

if __name__=='__main__':main()
