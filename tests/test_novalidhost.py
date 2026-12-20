"""Regression tests for actual NoValidHost fault and compute-service scheduling state."""
import json
import subprocess
import unittest
from unittest.mock import patch
from live_agent import (CLI, get_compute_availability, get_failure_signature,
                        investigate)

UID='a66410af-7879-419a-9807-18d695a24e83'
RID='req-05c3cbc5-d63b-4057-8354-dfffdcf9f7ce'

class GenericFindingModel:
    """Act like the former QLoRA behavior: choose the generic ERROR state."""
    def choose(self,messages,letters):
        body=messages[-1]['content']
        if 'Task: Select the most supported' in body:
            return next(line[0] for line in body.splitlines()
                        if '. Selected server is in ERROR state' in line)
        if 'Task: Recommend next step' in body:
            return next(line[0] for line in body.splitlines()
                        if '. monitor the scoped issue' in line)
        return letters[0]

class NoValidHostRegression(unittest.TestCase):
    def fake_cli(self, compute_status='disabled', fault_message='No valid host was found. '):
        def run(args,**kw):
            self.assertFalse(kw.get('shell',False))
            self.assertEqual(args[-2:],['-f','json'])
            if args[1:3]==['server','show']:
                result={'id':UID,'status':'ERROR','OS-EXT-STS:vm_state':'error'}
                if fault_message:
                    result['fault']={'code':500,'created':'2026-12-17T11:25:57Z',
                                     'message':fault_message,
                                     'details':'nova.exception_Remote.NoValidHost_Remote: No valid host was found. '
                                     'nova.scheduler.manager.select_destinations'}
                else:
                    result['fault']={}
            elif args[1:4]==['server','event','list']:
                result=[{'action':'create','request_id':RID,'start_time':'2026-12-17T11:24:56Z'}]
            elif args[1:4]==['server','event','show']:
                result={'action':'create','request_id':RID,'events':[{'details':'Error',
                          'event':'conductor_schedule_and_build_instances','result':'Error'}]}
            elif args[1:3]==['compute','service']:
                result=[{'Binary':'nova-compute','Host':host,'Status':compute_status,'State':'up'}
                        for host in ('comp1','comp2','comp3')]
            else:
                raise AssertionError(args)
            return subprocess.CompletedProcess(args,0,json.dumps(result),'')
        return run

    @patch('live_agent.subprocess.run')
    def test_fault_and_all_disabled_produce_specific_report(self,run):
        run.side_effect=self.fake_cli()
        r=investigate(CLI({'server':UID},executable='/usr/bin/openstack'),
                      GenericFindingModel(),'test disabled hypervisors','lifecycle')
        self.assertEqual(r['finding'],'scheduler_no_valid_host')
        self.assertIn('NoValidHost',r['finding_description'])
        self.assertEqual(r['model_finding'],'server_error_state')
        self.assertEqual(r['finding_source'],'verified_nova_fault_guardrail')
        self.assertEqual(r['observed_failure_signature']['signature'],'scheduler_no_valid_host')
        fault_id=next(x['id'] for x in r['records'] if x['tool']=='get_instance_fault')
        compute_id=next(x['id'] for x in r['records'] if x['tool']=='get_compute_services')
        self.assertEqual(r['evidence_ids'],[fault_id])
        self.assertEqual(r['model_evidence_ids'],['t1'])
        self.assertEqual(r['observed_compute_condition']['condition'],'all_compute_services_disabled')
        self.assertEqual(r['observed_compute_condition']['evidence_ids'],[compute_id])
        self.assertEqual(r['compute_service_snapshot']['disabled_hosts'],['comp1','comp2','comp3'])
        self.assertFalse(r['root_cause_verified'])
        self.assertEqual(r['recommendation'],'investigate')
        self.assertEqual(r['model_recommendation'],'monitor')

    @patch('live_agent.subprocess.run')
    def test_existing_error_after_reenable_is_still_no_valid_host(self,run):
        run.side_effect=self.fake_cli(compute_status='enabled')
        r=investigate(CLI({'server':UID},executable='/usr/bin/openstack'),
                      GenericFindingModel(),'Nova lifecycle error','lifecycle')
        self.assertEqual(r['finding'],'scheduler_no_valid_host')
        self.assertIsNone(r['observed_compute_condition'])
        self.assertEqual(r['compute_service_snapshot']['enabled_hosts'],['comp1','comp2','comp3'])
        self.assertIn('historical',r['causal_assessment'])
        self.assertFalse(r['root_cause_verified'])

    @patch('live_agent.subprocess.run')
    def test_disabled_compute_alone_does_not_invent_novalidhost(self,run):
        run.side_effect=self.fake_cli(fault_message=None)
        r=investigate(CLI({'server':UID},executable='/usr/bin/openstack'),
                      GenericFindingModel(),'Nova lifecycle','lifecycle')
        self.assertIsNone(r['observed_failure_signature'])
        self.assertEqual(r['finding'],'server_error_state')
        self.assertEqual(r['finding_source'],'model_choice')
        self.assertEqual(r['observed_compute_condition']['condition'],'all_compute_services_disabled')

    def test_unrelated_log_cannot_create_fault(self):
        records=[{'id':'t1','tool':'search_nova_logs','status':'ok',
                  'data':{'host_results':[{'matched':[{'line':'NoValidHost fake'}]}]}}]
        self.assertIsNone(get_failure_signature(records))

    def test_scheduler_rpc_timeout_distinct_from_no_valid_host(self):
        r=[{'id':'t1','tool':'get_instance_fault','status':'ok','data':{'fault':{
            'message':'MessagingTimeout','details':'scheduler_rpcapi.select_destinations'}}}]
        self.assertEqual(get_failure_signature(r)['signature'],'scheduler_rpc_timeout')

if __name__=='__main__':unittest.main()
