#!/usr/bin/env python3
"""Grade frozen reports against separately curated labels; no GPU/Cloud needed."""
import argparse
import collections
import csv
import json
from pathlib import Path
import statistics


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_json(path,obj):
    Path(path).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')


def write_csv(path,rows,fields):
    with open(path,'w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(rows)


def mean(nums):return round(statistics.mean(nums),4) if nums else None

def percentile(nums,p):
    if not nums:return None
    nums=sorted(nums)
    if len(nums)==1:return round(nums[0],4)
    at=(len(nums)-1)*p/100
    low=int(at);high=min(low+1,len(nums)-1)
    return round(nums[low]+(nums[high]-nums[low])*(at-low),4)


def metrics(golds,preds):
    if not golds:return {}
    labels=sorted(set(golds)|set(preds))
    by={}
    for label in labels:
        tp=sum(g==label and p==label for g,p in zip(golds,preds))
        fp=sum(g!=label and p==label for g,p in zip(golds,preds))
        fn=sum(g==label and p!=label for g,p in zip(golds,preds))
        prec=tp/(tp+fp) if tp+fp else 0
        rec=tp/(tp+fn) if tp+fn else 0
        f1=2*prec*rec/(prec+rec) if prec+rec else 0
        by[label]={'support':sum(g==label for g in golds),'precision':round(prec,4),'recall':round(rec,4),'f1':round(f1,4)}
    return {'accuracy':round(sum(a==b for a,b in zip(golds,preds))/len(golds),4),
        'macro_precision':mean([v['precision'] for v in by.values()]),
        'macro_recall':mean([v['recall'] for v in by.values()]),
        'macro_f1':mean([v['f1'] for v in by.values()]),'per_class':by}


def tool_audit(records):
    # Conservative allowlist audit; successful commands do NOT imply evidence correctness.
    import re
    known={'get_instance','get_instance_fault','get_instance_events','get_compute_services',
        'get_ports','get_server_security_groups','get_network','get_subnet','get_network_agents',
        'get_volume','get_storage_services','get_image','get_quota','get_catalog','get_instance_event_detail'}
    bad=[];num_commands=0
    for r in records:
        tool=r.get('tool','')
        if tool not in known and not re.fullmatch(r'search_(nova|neutron|rabbitmq|cinder|glance|keystone)_logs',tool):
            bad.append('unknown_tool:'+str(tool))
        commands=[]
        if 'command' in r:commands.append(r['command'])
        commands+=r.get('commands',[])
        for command in commands:
            num_commands+=1
            if not isinstance(command,list) or not command or command[0]!='openstack':
                bad.append('bad_command_format');continue
            if any(str(token).lower() in ('create','delete','set','unset','remove','add','reboot','stop','start','migrate','resize','evacuate','suspend','pause','unpause','shelve','unshelve') for token in command):
                bad.append('mutating_verb')
    return {'allowlist_conformant':not bool(bad),'flags':bad,'cli_commands_observed':num_commands}


def record_row(report,filename,reference,review):
    ev=report.get('evaluation',{})
    case_id=ev.get('case_id')
    truth=reference.get(case_id)
    if not truth:raise ValueError('No ground truth for '+str(case_id))
    if truth.get('split')!=ev.get('split'):
        raise ValueError('Split mismatch for '+str(case_id))
    accepted=truth.get('accepted_findings') or [truth.get('finding')]
    if not accepted or any(not isinstance(x,str) for x in accepted):raise ValueError('Invalid labels '+str(case_id))
    label=accepted[0]
    error='error_type' in report or report.get('status')=='harness_error'
    records=report.get('records',[])
    raw=report.get('model_finding') if not error else None
    final=report.get('finding') if not error else None
    audit=tool_audit(records)
    log_records=[x for x in records if str(x.get('tool','')).startswith('search_')]
    hosts=[h for r in log_records for h in r.get('data',{}).get('host_results',[])]
    attempted=len(records)
    positive=label not in ('unknown','no_observed_fault')
    annotations=review.get(filename.stem,{})
    return {'case_id':case_id,'split':ev.get('split'),'model':ev.get('model_mode'),
        'variant':ev.get('variant'),'repeat':ev.get('repeat'),'ground_truth':label,
        'accepted_findings':'|'.join(accepted),'model_finding':raw,'final_finding':final,
        'model_correct':int(raw in accepted) if not error else 0,
        'final_correct':int(final in accepted) if not error else 0,
        'finding_source':report.get('finding_source') or 'harness_error',
        'override':int(raw!=final) if not error else 0,
        'recommendation':report.get('recommendation'),
        'recommendation_correct':(int(report.get('recommendation')==truth['recommended_action']) if truth.get('recommended_action') else ''),
        'true_anomaly':int(positive),'model_detects_anomaly':int(raw not in ('unknown','no_observed_fault',None)),
        'final_detects_anomaly':int(final not in ('unknown','no_observed_fault',None)),
        'unknown_model':int(raw=='unknown'),
        'tool_records':attempted,'tool_ok':sum(x.get('status')=='ok' for x in records),
        'tool_error':sum(x.get('status') not in ('ok','no_match','not_present','outside_sampled_window','empty','partial') for x in records),
        'cli_command_count':audit['cli_commands_observed'],'tool_allowlist_ok':int(audit['allowlist_conformant']),
        'tool_policy_flags':'|'.join(audit['flags']),
        'log_hosts_sampled':len(hosts),'log_files_read':sum(h.get('files_read',0) for h in hosts),
        'log_bytes_scanned':sum(h.get('bytes_scanned',0) for h in hosts),
        'log_matches':sum(len(h.get('matched',[])) for h in hosts),
        'log_read_limit_hosts':sum(bool(h.get('limit_reached')) for h in hosts),
        'agent_seconds':report.get('seconds'),
        'wall_seconds':ev.get('wall_seconds_excluding_model_load'),
        'evidence_review':annotations.get('evidence_supported'),
        'causal_review':annotations.get('causal_claim_supported'),
        'notes':truth.get('notes',''),
        'harness_error':int(error)}


def group_summary(rows):
    groups=collections.defaultdict(list)
    for r in rows:groups[(r['split'],r['model'],r['variant'])].append(r)
    result=[]; confusion=[]
    for (split,model,variant),group in sorted(groups.items()):
        labels=[r['ground_truth'] for r in group]
        mpreds=[r['model_finding'] or '__error__' for r in group]
        fpreds=[r['final_finding'] or '__error__' for r in group]
        mc=metrics(labels,mpreds);fc=metrics(labels,fpreds)
        valid_binary=[r for r in group if r['ground_truth']!='unknown']
        for prediction in ('model','final'):
            tp=sum(r['true_anomaly'] and r[prediction+'_detects_anomaly'] for r in valid_binary)
            fp=sum(not r['true_anomaly'] and r[prediction+'_detects_anomaly'] for r in valid_binary)
            fn=sum(r['true_anomaly'] and not r[prediction+'_detects_anomaly'] for r in valid_binary)
            tn=sum(not r['true_anomaly'] and not r[prediction+'_detects_anomaly'] for r in valid_binary)
            pr=tp/(tp+fp) if tp+fp else 0;rc=tp/(tp+fn) if tp+fn else 0
            row={}
            row['detection_'+prediction+'_precision']=round(pr,4)
            row['detection_'+prediction+'_recall']=round(rc,4)
            row['detection_'+prediction+'_f1']=round(2*pr*rc/(pr+rc),4) if pr+rc else 0
            if prediction=='model':binary_model=row
            else:binary_final=row
        r={'split':split,'model':model,'variant':variant,'n':len(group),
           'model_diagnosis_accuracy':mc.get('accuracy'), 'final_diagnosis_accuracy':fc.get('accuracy'),
           'model_macro_f1':mc.get('macro_f1'),'final_macro_f1':fc.get('macro_f1'),
           **binary_model,**binary_final,
           'model_unknown_rate':mean([v['unknown_model'] for v in group]),
           'guardrail_override_rate':mean([v['override'] for v in group]),
           'tool_allowlist_conformance':mean([v['tool_allowlist_ok'] for v in group]),
           'mean_tool_records':mean([v['tool_records'] for v in group]),
           'mean_tool_errors':mean([v['tool_error'] for v in group]),
           'mean_log_files_read':mean([v['log_files_read'] for v in group]),
           'log_limited_host_checks':sum(v['log_read_limit_hosts'] for v in group),
           'mean_agent_seconds':mean([v['agent_seconds'] for v in group if isinstance(v['agent_seconds'],(int,float))]),
           'wall_p50_seconds':percentile([v['wall_seconds'] for v in group if isinstance(v['wall_seconds'],(int,float))],50),
           'wall_p95_seconds':percentile([v['wall_seconds'] for v in group if isinstance(v['wall_seconds'],(int,float))],95),
           'evidence_correct_reviewed':mean([int(v['evidence_review']) for v in group if isinstance(v['evidence_review'],bool)]),
           'evidence_review_count':sum(isinstance(v['evidence_review'],bool) for v in group),
           'harness_errors':sum(v['harness_error'] for v in group)}
        result.append(r)
        for pred in sorted(set(labels)|set(mpreds)|set(fpreds)):
            for gold in sorted(set(labels)):
                confusion.append({'split':split,'model':model,'variant':variant,'reference':gold,'prediction':pred,
                  'model_count':sum(a==gold and b==pred for a,b in zip(labels,mpreds)),
                  'final_count':sum(a==gold and b==pred for a,b in zip(labels,fpreds))})
    return result,confusion


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--results',type=Path,action='append',required=True,help='One or more run output directories')
    p.add_argument('--reference',type=Path,required=True,help='Gold labels kept separate from model input')
    p.add_argument('--reviews',type=Path,help='Optional human-verified evidence correctness by report stem')
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    reference=read(a.reference)
    reviews=read(a.reviews) if a.reviews else {}
    rows=[];names=set()
    for folder in a.results:
        for path in sorted((folder/'reports').glob('*.json')):
            key=(folder.resolve(),path.stem)
            if key in names:raise ValueError('Duplicate report '+str(path))
            names.add(key)
            rows.append(record_row(read(path),path,reference,reviews))
    if not rows:p.error('No reports found')
    a.out.mkdir(parents=True,exist_ok=True)
    write_csv(a.out/'per_case.csv',rows,list(rows[0]))
    groups,confusion=group_summary(rows)
    write_csv(a.out/'summary.csv',groups,list(groups[0]))
    write_csv(a.out/'confusion.csv',confusion,list(confusion[0]))
    write_json(a.out/'summary.json',{'groups':groups,'case_count':len(rows),'notes':[
        'Tool allowlist conformance checks record names and visible CLI verbs. They are not proof of policy authorization correctness.',
        'Agent_seconds excludes one-time model loading. Wall_seconds measures per-case runtime after loading.',
        'Manual evidence correctness rates are measured only over reviewed reports; no review yields a blank metric.',
        'When repeated runs occur, independence is at the case level, not the run level. Group related cases by incident in paper.',
        'No-tools ablation is information-limited; CLI-only removes service log searches but retains API tools.',
        'Historical and developer-tuned examples must be reported separately from fresh holdout.']})
    for g in groups:
        print(f"{g['split']:12} {g['model']:5} {g['variant']:11} n={g['n']:2} raw={g['model_diagnosis_accuracy']:.3f} final={g['final_diagnosis_accuracy']:.3f} wall_p50={g['wall_p50_seconds']}")
    print('Saved metrics to',a.out)

if __name__=='__main__':main()
