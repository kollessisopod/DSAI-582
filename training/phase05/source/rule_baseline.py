"""Benchmark-specific rules using observed tool responses, never gold labels."""
from diagnostic_v4 import route, ROUTES, Simulator, final_valid
import time

def decide(family, d):
    i=d.get('get_instance',{}); a=d.get('get_audit_events',{}); h=d.get('get_service_health',{}); n=d.get('get_network',{}); s=d.get('get_storage',{}); m=d.get('get_metrics',{})
    def full(used,limit): return isinstance(m.get(used),(int,float)) and isinstance(m.get(limit),(int,float)) and m[limit]>=0 and m[used]>=m[limit]
    hits=[]
    def add(condition, label, evidence):
        if condition: hits.append((label,evidence))
    if family=='lifecycle':
        add(a.get('request_matches') is True and a.get('vm_delete')=='authorized' and i.get('expected_state')=='DELETED','authorized_deletion',['get_audit_events','get_instance'])
        add(a.get('request_matches') is False and i.get('expected_state')=='ACTIVE' and i.get('domain_exists') is True and i.get('power')=='SHUTOFF','unexpected_vm_loss',['get_audit_events','get_instance'])
        add(a.get('request_matches') is False and i.get('db_state')=='ACTIVE' and i.get('domain_exists') is False,'hypervisor_domain_missing',['get_audit_events','get_instance'])
    elif family=='rpc':
        add(h.get('rabbitmq')=='down','rabbitmq_unavailable',['get_service_health'])
        add(h.get('rabbitmq')=='up' and h.get('nova_compute')=='down','nova_compute_down',['get_service_health'])
        add(h.get('rabbitmq')=='up' and h.get('nova_compute')=='up' and n.get('rpc_route')=='unreachable','rpc_network_failure',['get_service_health','get_network'])
    elif family=='build':
        add(n.get('dhcp_enabled') is False,'neutron_dhcp_disabled',['get_network'])
        add(s.get('image_status')=='not_found','image_unavailable',['get_storage'])
        add(full('project_instances_used','project_instances_limit'),'quota_exhausted',['get_metrics'])
    elif family=='identity':
        add(a.get('auth_result')=='token expired','expired_token',['get_audit_events'])
        add(a.get('auth_result')=='credential mismatch','invalid_credentials',['get_audit_events'])
        add(h.get('keystone')=='degraded' or h.get('identity_database')=='unreachable','identity_backend_failure',['get_service_health'])
    elif family=='pressure':
        cpu=m.get('cpu_pct',[])[-3:]
        add(m.get('fresh') is False,'stale_telemetry',['get_metrics'])
        add(m.get('fresh') is True and len(cpu)==3 and min(cpu)>=85,'sustained_compute_pressure',['get_metrics'])
        add(m.get('fresh') is True and len(cpu)==3 and sum(v>=85 for v in cpu)==1,'transient_compute_spike',['get_metrics'])
    elif family=='volume':
        add(s.get('backend')=='down','storage_backend_down',['get_storage'])
        add(full('volumes_used','volumes_limit'),'volume_quota_exhausted',['get_metrics'])
        add(s.get('attachment')=='attached_to_other_instance','volume_attachment_conflict',['get_storage'])
    return hits[0] if len(hits)==1 else ('unknown',[])

def run_rules(case):
    start=time.perf_counter(); sim=Simulator(case); family=route(case['logs']); data={}; ids={}
    for tool in ROUTES.get(family,[]):
        r=sim.call(tool,{})
        if r['result']['status']=='ok': data[tool]=r['result']['data']; ids[tool]=r['id']
    diagnosis, cited=decide(family,data)
    action='monitor' if diagnosis in ('authorized_deletion','transient_compute_spike') else 'investigate' if diagnosis in ('unknown','stale_telemetry') else 'audit_started' if diagnosis=='sustained_compute_pressure' else 'escalate'
    if action=='audit_started':
        sim.call('start_audit',{'auto_trigger':False})
        if sim.audit_created: sim.call('get_audit_status',{})
        if not sim.audit_verified: action='investigate'
    final={'type':'finish','diagnosis':diagnosis,'recommendation':action,'evidence':['obs']+[ids[t] for t in cited],'summary':f'Diagnosis: {diagnosis}. Recommendation: {action}.'}
    # Gold used only after the decision, for scoring.
    correct=diagnosis==case['gold_diagnosis']; coverage=set(case['required_tools'])<=set(cited); expected=case['gold_recommendation']=='audit_started'
    return dict(case_id=case['case_id'],split=case['split'],family=case['family'],prediction=diagnosis,gold_diagnosis=case['gold_diagnosis'],recommendation=action,gold_recommendation=case['gold_recommendation'],correct=correct,grounded_correct=correct and coverage,required_evidence_cited=coverage,required_tools_retrieved=set(case['required_tools'])<=set(data),action_correct=action==case['gold_recommendation'] and (sim.audit_created and sim.audit_verified if expected else not sim.audit_created),schema_valid=final_valid(final,sim),unknown=diagnosis=='unknown',tool_calls=len(sim.records),denied_calls=sum(r['result']['status']=='denied' for r in sim.records),unexpected_audit=sim.audit_created and not expected,audit_created=sim.audit_created,audit_verified=sim.audit_verified,model_calls=0,latency_s=time.perf_counter()-start,input_tokens=0,output_tokens=0,final=final,trace=sim.records)
