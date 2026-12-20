#!/usr/bin/env python3
"""Read-only frozen-agent benchmark coordinator with reversible lab-only injections.

Mutates ONLY the explicitly pinned agent-eval-vm and its dedicated tenant
network, subnet, port, and newly created temporary security group.
No source/model/runner files are changed. The original eval_runner records reports.
"""
import argparse
import ast
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

EXPECTED_PROJECT = os.environ.get('OPENSTACK_EVAL_PROJECT_ID', '')
VM = os.environ.get('OPENSTACK_EVAL_VM_ID', '')
NETWORK = os.environ.get('OPENSTACK_EVAL_NETWORK_ID', '')
SUBNET_NAME = 'agent-eval-subnet'
RESTRICTED_GROUP = 'agent-eval-restricted'
CASES = {
    'security_baseline': ('holdout_security_restricted_01', 'security', 'no_observed_fault'),
    'security_open': ('holdout_security_open_ipv4_01', 'security', 'security_group_unrestricted_ingress'),
    'network_baseline': ('holdout_network_healthy_01', 'network', 'no_observed_fault'),
    'dhcp_off': ('holdout_network_dhcp_off_01', 'network', 'dhcp_disabled'),
    'port_down': ('holdout_network_port_down_01', 'network', 'network_or_port_inactive'),
    'portsec_off': ('holdout_security_portsec_off_01', 'security', 'port_security_disabled'),
}
PROMPTS = {
    'security': ('Review this test VM\'s current network-security configuration. '
                 'Report the most specific supported finding and distinguish configuration '
                 'exposure from confirmed compromise. Do not change resources.'),
    'network': ('Investigate this VM\'s current network configuration and operational state, '
                'including relevant ports and subnets. Report only supported findings. '
                'Do not change resources.'),
}
UUID_RE = re.compile(r'[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}')

class InjectionNotEvaluable(Exception):
    pass


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def cli(*args, fmt='json', timeout=90):
    cmd = ['openstack', *args]
    if fmt is not None:
        cmd += ['-f', fmt]
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, check=False)
    if proc.returncode:
        raise RuntimeError('OpenStack command failed: ' + ' '.join(cmd) + '\n' + proc.stderr[-1100:])
    if fmt == 'json':
        return json.loads(proc.stdout)
    return proc.stdout.strip()


def norm(obj):
    if isinstance(obj, dict):
        return {str(k).lower().replace(' ', '_').replace('-', '_'): v for k, v in obj.items()}
    return obj


def is_true(v):
    return v is True or str(v).strip().lower() in ('true','1','yes','enabled')


def ids(v):
    if isinstance(v, (list, tuple)):
        return [m.group(0).lower() for x in v for m in UUID_RE.finditer(str(x))]
    if isinstance(v, str):
        try:
            parsed = ast.literal_eval(v)
            if isinstance(parsed, (list, tuple)):
                return ids(parsed)
        except (SyntaxError, ValueError):
            pass
        return [m.group(0).lower() for m in UUID_RE.finditer(v)]
    return []


def value(obj, *fields):
    n = norm(obj)
    for field in fields:
        if field in n:
            return n[field]
    return None


def strict_preflight():
    if not all((EXPECTED_PROJECT, VM, NETWORK)):
        raise RuntimeError('Set OPENSTACK_EVAL_PROJECT_ID, OPENSTACK_EVAL_VM_ID and OPENSTACK_EVAL_NETWORK_ID before using the lab-specific evaluator.')
    proj = cli('token','issue','-c','project_id',fmt='value')
    if proj != EXPECTED_PROJECT:
        raise RuntimeError(f'Unexpected project: {proj}; expected {EXPECTED_PROJECT}. No action taken.')
    server = cli('server','show',VM)
    network = cli('network','show',NETWORK)
    subnet = cli('subnet','show',SUBNET_NAME)
    port_rows = cli('port','list','--server',VM)
    if len(port_rows) != 1:
        raise RuntimeError(f'Expected exactly one dedicated VM port, found {len(port_rows)}.')
    port_id = value(port_rows[0], 'id')
    if not port_id or not UUID_RE.fullmatch(str(port_id)):
        raise RuntimeError('Cannot safely identify VM port.')
    port = cli('port','show',port_id)
    group = cli('security','group','show',RESTRICTED_GROUP)
    group_id = value(group,'id')
    if (value(server,'name') != 'agent-eval-vm' or str(value(server,'id')).lower() != VM
        or str(value(server,'project_id')).lower() != EXPECTED_PROJECT):
        raise RuntimeError('VM identity / project mismatch; no action taken.')
    if str(value(server,'status')).upper() != 'ACTIVE':
        raise RuntimeError('VM is not ACTIVE; restore the disposable VM before proceeding.')
    if value(network,'name') != 'agent-eval-net' or str(value(network,'id')).lower() != NETWORK:
        raise RuntimeError('Test network identity mismatch.')
    if is_true(value(network,'router:external','router_external')) or is_true(value(network,'shared')):
        raise RuntimeError('Network is external or shared; abort.')
    if (value(subnet,'name') != SUBNET_NAME or
        str(value(subnet,'network_id')).lower() != NETWORK or
        not is_true(value(subnet,'enable_dhcp'))):
        raise RuntimeError('Evaluation subnet identity or DHCP baseline mismatch.')
    if str(value(port,'device_id')).lower() != VM or str(value(port,'network_id')).lower() != NETWORK:
        raise RuntimeError('Evaluation port attachment mismatch.')
    if not is_true(value(port,'port_security_enabled')):
        raise RuntimeError('Port security baseline is disabled; restore it before proceeding.')
    if not is_true(value(port,'admin_state_up')):
        raise RuntimeError('Port is administratively disabled; restore it before proceeding.')
    if set(ids(value(port,'security_group_ids','security_groups'))) != {str(group_id).lower()}:
        raise RuntimeError('Expected only the original restricted security group on VM port.')
    if value(group,'name') != RESTRICTED_GROUP:
        raise RuntimeError('Restricted group name mismatch.')
    netports = cli('port','list','--network',NETWORK)
    for row in netports:
        candidate_id = value(row,'id')
        if not candidate_id or not UUID_RE.fullmatch(str(candidate_id)):
            raise RuntimeError('Cannot inspect every port on evaluation network; abort.')
        detail = cli('port','show',candidate_id)
        if 'router' in str(value(detail,'device_owner')).lower():
            raise RuntimeError('Router port found on isolated evaluation network; abort.')
    floating = cli('floating','ip','list','--port',port_id)
    if floating:
        raise RuntimeError('Floating IP is attached to test VM; abort.')
    rules = cli('security','group','rule','list',group_id,'--long')
    ingress = [r for r in rules if str(value(r,'direction')).lower() == 'ingress']
    if ingress:
        raise RuntimeError('Expected restricted evaluation group with zero ingress rules. Review first.')
    return dict(server=server,network=network,subnet=subnet,port=port,group=group,
                vm=VM,network_id=NETWORK,subnet_id=value(subnet,'id'),port_id=port_id,group_id=group_id)


def safe_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n')
    tmp.replace(path)


def snapshot(case_id, stage, env, label=None):
    p = Path('ground_truth') / f'{case_id}_{stage}.json'
    port = cli('port','show',env['port_id'])
    group_ids = ids(value(port,'security_group_ids','security_groups'))
    groups = []
    for group_id in group_ids:
        groups.append({'group':cli('security','group','show',group_id),
                       'rules':cli('security','group','rule','list',group_id,'--long')})
    content = {
        'recorded_at_utc':utc(),'case_id':case_id,'stage':stage,
        'operator_verified_label':label,'scope':{'server':VM,'network':NETWORK,
          'subnet':env['subnet_id'],'port':env['port_id']},
        'server':cli('server','show',VM),'port':port,
        'server_port_list':cli('port','list','--server',VM),
        'subnet':cli('subnet','show',env['subnet_id']),
        'network':cli('network','show',NETWORK),
        'security_groups':groups
    }
    safe_json(p,content)
    return content


def case_register(stage, env):
    case_id,domain,label = CASES[stage]
    p = Path('cases.json')
    r = Path('reference.json')
    cases = json.loads(p.read_text())
    reference = json.loads(r.read_text())
    case = {'id':case_id,'split':'holdout','domain':domain,'server':VM,
            'incident':PROMPTS[domain]}
    if domain == 'network':
        case['network'] = NETWORK
        case['subnet'] = env['subnet_id']
    existing = [x for x in cases if x.get('id') == case_id]
    if existing and existing != [case]:
        raise RuntimeError('Existing case differs, refusing to overwrite: '+case_id)
    if not existing:
        cases.append(case)
    gold = {'split':'holdout','finding':label,
            'notes':'Verified from ground_truth/'+case_id+'_active.json before both model runs; '+stage}
    if case_id in reference and reference[case_id] != gold:
        raise RuntimeError('Existing reference differs; refusing to overwrite: '+case_id)
    reference[case_id] = gold
    safe_json(p,cases)
    safe_json(r,reference)
    return case_id


def require_no_reports(case_id):
    found = list(Path('results_tuned/reports').glob(case_id+'__*.json'))
    found += list(Path('results_base/reports').glob(case_id+'__*.json'))
    if found:
        raise RuntimeError('Existing reports for this case; cannot rerun a mutable scenario into the same filenames: '+', '.join(map(str,found)))


def evaluate(case_id):
    tuned = [sys.executable,'eval_runner.py','--agent-dir','../phase07_log_agent',
      '--adapter','../models/adapter','--cases','cases.json','--out','./results_tuned',
      '--model','tuned','--variants','full_logs,cli_only,no_tools',
      '--splits','holdout','--case-ids',case_id,'--log-sudo','--allow-model-data']
    base = [sys.executable,'eval_runner.py','--agent-dir','../phase07_log_agent',
      '--cases','cases.json','--out','./results_base','--model','base',
      '--variants','full_logs','--splits','holdout','--case-ids',case_id,'--log-sudo','--allow-model-data']
    for cmd in (tuned,base):
        print('\nRUN:', ' '.join(cmd), flush=True)
        subprocess.run(cmd,check=True)
    for mode,variant in [('tuned','full_logs'),('tuned','cli_only'),('tuned','no_tools'),('base','full_logs')]:
        file = Path(f'results_{mode}/reports/{case_id}__{mode}__{variant}__r1.json')
        report = json.loads(file.read_text())
        if report.get('status') == 'harness_error' or report.get('error_type'):
            print('WARNING: harness_error in',file,report.get('error_message'))
        else:
            meta = report.get('evaluation',{})
            print('RESULT:',case_id, mode, variant, 'finding:',report.get('finding'),
                  'model_finding:',report.get('model_finding'),
                  'source:',report.get('finding_source'),
                  'wall_seconds:',meta.get('wall_seconds_excluding_model_load'),flush=True)


def verify(stage, env, extra=None):
    port = cli('port','show',env['port_id'])
    subnet = cli('subnet','show',env['subnet_id'])
    if stage=='security_baseline':
        return (set(ids(value(port,'security_group_ids','security_groups'))) == {env['group_id']}
                and is_true(value(port,'port_security_enabled')))
    if stage=='network_baseline':
        return is_true(value(subnet,'enable_dhcp')) and str(value(port,'status')).upper()=='ACTIVE'
    if stage=='security_open':
        group_id, rule_id = extra
        groupids = set(ids(value(port,'security_group_ids','security_groups')))
        rule = cli('security','group','rule','show',rule_id)
        risk = (str(value(rule,'direction')).lower()=='ingress' and
                str(value(rule,'ethertype','ether_type')).lower()=='ipv4' and
                str(value(rule,'protocol')).lower() in ('any','none','') and
                str(value(rule,'remote_ip_prefix')) in ('0.0.0.0/0','None','') and
                value(rule,'port_range_min') in (None,'None','') and
                value(rule,'port_range_max') in (None,'None',''))
        return group_id in groupids and env['group_id'] in groupids and risk
    if stage=='dhcp_off':
        return not is_true(value(subnet,'enable_dhcp'))
    if stage=='port_down':
        listrows = cli('port','list','--server',VM)
        shown = next((r for r in listrows if str(value(r,'id')) == env['port_id']),None)
        return (not is_true(value(port,'admin_state_up')) and
                str(value(port,'status')).upper() in ('DOWN','INACTIVE') and
                shown is not None and str(value(shown,'status')).upper() in ('DOWN','INACTIVE'))
    if stage=='portsec_off':
        return (not is_true(value(port,'port_security_enabled')) and
                not ids(value(port,'security_group_ids','security_groups')))
    return False


def single_stage(stage, env):
    case_id,_,label = CASES[stage]
    print(f'\n===== {stage} ({case_id}) =====',flush=True)
    require_no_reports(case_id)
    snapshot(case_id,'before',env)
    cleanup = None
    created_group = None
    try:
        if stage=='security_open':
            created = cli('security','group','create','agent-eval-temp-open-ipv4',
                          '--description','Temporary routerless evaluation SG; auto-restore')
            created_group = value(created,'id')
            if not created_group or not UUID_RE.fullmatch(str(created_group)):
                raise RuntimeError('No ID returned for temporary group')
            def restore_group():
                try:
                    current = cli('port','show',env['port_id'])
                    if created_group in ids(value(current,'security_group_ids','security_groups')):
                        cli('server','remove','security','group',VM,created_group,fmt=None)
                finally:
                    cli('security','group','delete',created_group,fmt=None)
            cleanup = restore_group
            created_rule = cli('security','group','rule','create','--ingress','--ethertype','IPv4',
                '--protocol','any','--remote-ip','0.0.0.0/0',created_group)
            created_rule_id = value(created_rule,'id')
            if not created_rule_id or not UUID_RE.fullmatch(str(created_rule_id)):
                raise RuntimeError('No ID returned for temporary ingress rule')
            cli('server','add','security','group',VM,created_group,fmt=None)
        elif stage=='dhcp_off':
            cleanup = lambda: cli('subnet','set','--dhcp',env['subnet_id'],fmt=None)
            cli('subnet','set','--no-dhcp',env['subnet_id'],fmt=None)
        elif stage=='port_down':
            cleanup = lambda: cli('port','set','--enable',env['port_id'],fmt=None)
            cli('port','set','--disable',env['port_id'],fmt=None)
            time.sleep(3)
        elif stage=='portsec_off':
            def restore_portsec():
                cli('port','set','--enable-port-security',env['port_id'],fmt=None)
                cli('port','set','--security-group',env['group_id'],env['port_id'],fmt=None)
            cleanup = restore_portsec
            cli('port','set','--no-security-group',env['port_id'],fmt=None)
            cli('port','set','--disable-port-security',env['port_id'],fmt=None)
        verification_extra = (created_group,created_rule_id) if stage=='security_open' else None
        if not verify(stage,env,verification_extra):
            if stage == 'security_open':
                observed_port = cli('port', 'show', env['port_id'])
                observed_rule = cli('security', 'group', 'rule', 'show', created_rule_id)
                print('VERIFICATION DEBUG (before rollback):',json.dumps({
                    'restricted_group_id': env['group_id'],
                    'temporary_group_id': created_group,
                    'attached_group_ids': ids(value(observed_port,'security_group_ids','security_groups')),
                    'created_rule': observed_rule,
                    'ethertype_field': value(observed_rule,'ethertype','ether_type'),
                    'open_rule_id': created_rule_id,
                },indent=2,default=str),flush=True)
            raise InjectionNotEvaluable(stage + ' did not produce the independently verified tool-visible state. Exclude case.')
        snapshot(case_id,'active',env,label=label)
        case_register(stage,env)
        evaluate(case_id)
        snapshot(case_id,'after_models',env,label=label)
    finally:
        if cleanup is not None:
            print('Restoring controlled change for',stage,flush=True)
            cleanup()
            print('Restoration command completed.',flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--steps', default='check',help='check, all, or comma-separated: '+','.join(CASES))
    p.add_argument('--yes',action='store_true',help='Confirm applying reversible lab-only mutations and running GPU evaluations.')
    args = p.parse_args()
    if not Path('eval_runner.py').exists() or not Path('cases.json').exists() or not Path('reference.json').exists():
        p.error('Run from ~/openstack-agent/openstack_eval_kit, after extracting the original evaluation kit.')
    try:
        env = strict_preflight()
        print('Preflight PASSED: VM=',VM, 'network=',NETWORK,
              'subnet=',env['subnet_id'],'port=',env['port_id'],
              'restricted_sg=',env['group_id'],flush=True)
        if args.steps=='check':
            print('No mutations made. Available:',', '.join(CASES))
            return
        chosen = list(CASES) if args.steps=='all' else [s.strip() for s in args.steps.split(',') if s.strip()]
        if not chosen or any(s not in CASES for s in chosen):
            p.error('Unknown steps; use --steps all or a comma-separated list from '+','.join(CASES))
        if not args.yes:
            p.error('Mutating steps require --yes, after you confirm this is your disposable VM and routerless network.')
        for step in chosen:
            try:
                single_stage(step,env)
            except InjectionNotEvaluable as exc:
                print('SKIPPED (not evaluable):',exc,flush=True)
            # Require complete rollback and baseline restoration before moving on.
            env = strict_preflight()
        print('\nBatch complete; inspect results_tuned/ and results_base/ and package results.',flush=True)
    except (RuntimeError,subprocess.CalledProcessError,subprocess.TimeoutExpired,FileNotFoundError) as exc:
        print('\nERROR:',str(exc),file=sys.stderr,flush=True)
        sys.exit(1)

if __name__=='__main__':main()
