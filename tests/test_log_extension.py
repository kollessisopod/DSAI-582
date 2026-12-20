"""Offline safety, log parsing and live-agent integration regression tests."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kolla_log_probe import probe
from kolla_logs import KollaLogCollector
from live_agent import CLI, get_failure_signature, fault_result, event_detail_result, investigate

UID='00000000-0000-4000-8000-000000000001'
RID='req-05c3cbc5-d63b-4057-8354-dfffdcf9f7ce'

class SelectSpecificSignature:
    def choose(self,messages,letters):
        payload=messages[-1]['content']
        if 'Select the most supported observed finding' in payload:
            for line in payload.splitlines():
                if '. Nova conductor timed out awaiting a scheduler RPC reply;' in line:
                    return line[0]
        return letters[0]

class Tests(unittest.TestCase):
    def test_safe_fault_extraction(self):
        raw={'id':UID,'status':'ERROR','fault':{'code':500,'message':'MessagingTimeout',
             'details':'scheduler_rpcapi.select_destinations password=MYSECRET'}}
        result=fault_result(raw)
        self.assertNotIn('MYSECRET',json.dumps(result))
        self.assertIn('[REDACTED]',result['fault']['details'])
        self.assertEqual(result['fault']['message'],'MessagingTimeout')
    def test_event_detail_bounded(self):
        record=event_detail_result({'request_id':RID,'action':'create','events':[{'event':'conductor_schedule_and_build_instances',
            'details':'MessagingTimeout','traceback':'s'*4000,'host':'ctrl2'}]})
        self.assertLessEqual(len(record['events'][0]['traceback']),1100)
        self.assertEqual(record['events'][0]['host'],'ctrl2')
    def test_log_probe_time_window_and_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            service_dir=Path(d)/'nova'
            service_dir.mkdir()
            path=service_dir/'nova-conductor.log'
            path.write_text('2026-10-07 08:43:10 ERROR '+RID+' MessagingTimeout password=SECRET\n'
                            '2026-12-17 10:00:00 ERROR uncorrelated\n')
            with patch('kolla_log_probe.LOG_ROOT', d):
                data=probe('nova','2026-10-07T08:40:00Z','2026-10-07T08:45:00Z',[RID])
            self.assertEqual(len(data['matched']),1)
            self.assertNotIn('SECRET',json.dumps(data))
            self.assertEqual(len(data['generic']),0)
            self.assertEqual(data['files_read'],1)
    def test_missing_and_inaccessible_directories_are_distinct(self):
        with tempfile.TemporaryDirectory() as d:
            with patch('kolla_log_probe.LOG_ROOT', d):
                missing=probe('nova','2026-12-17T08:00:00Z','2026-12-17T09:00:00Z',[])
            self.assertEqual(missing['directory_access'],'not_present')
            self.assertFalse(missing['permission_denied'])
        with patch('kolla_log_probe.os.scandir',side_effect=PermissionError('Access denied')):
            blocked=probe('nova','2026-12-17T08:00:00Z','2026-12-17T09:00:00Z',[])
        self.assertEqual(blocked['directory_access'],'permission_denied')
        self.assertTrue(blocked['permission_denied'])
        self.assertEqual(blocked['files_found'],0)

    @patch('kolla_logs.subprocess.run')
    def test_permission_denied_status_not_misreported(self,run):
        output={'service':'nova','matched':[],'generic':[],'files_found':0,'files_read':0,
                'permission_denied':True,'directory_access':'permission_denied'}
        run.return_value=subprocess.CompletedProcess([],0,json.dumps(output),'')
        result=KollaLogCollector(['ctrl2']).search('nova')
        self.assertEqual(result['host_results'][0]['status'],'permission_denied')

    def test_reject_host_and_unknown_service(self):
        with self.assertRaises(ValueError):KollaLogCollector(['ctrl2; id'])
        with self.assertRaises(ValueError):probe('../etc','2026-12-17T00:00:00Z','2026-12-17T01:00:00Z',[])
    @patch('kolla_logs.subprocess.run')
    def test_remote_ssh_no_local_shell(self,run):
        data={'service':'nova','matched':[],'generic':[],'files_found':1,'files_read':1,'permission_denied':False,'limit_reached':False}
        run.return_value=subprocess.CompletedProcess([],0,json.dumps(data),'')
        c=KollaLogCollector(['ctrl2'],since='2026-12-17T08:00:00Z',until='2026-12-17T09:00:00Z')
        c.set_terms([RID]);result=c.search('nova')
        args,kwargs=run.call_args
        self.assertFalse(kwargs['shell']);self.assertEqual(args[0][0],'ssh')
        self.assertIn('StrictHostKeyChecking=yes',args[0]);self.assertEqual(result['host_results'][0]['status'],'no_match')
    @patch('live_agent.subprocess.run')
    def test_rpc_event_investigation(self,run):
        def fake(args,**kwargs):
            self.assertFalse(kwargs['shell'])
            if args[1:3]==['server','show']:
                payload={'id':UID,'status':'ERROR','OS-EXT-STS:vm_state':'error',
                         'fault':{'code':500,'created':'2026-10-07T08:43:12Z',
                                  'message':'MessagingTimeout','details':'scheduler_rpcapi.select_destinations'} }
            elif args[1:4]==['server','event','list']:
                payload=[{'action':'create','request_id':RID,'start_time':'2026-10-07T08:42:11.000000'}]
            elif args[1:4]==['server','event','show']:
                payload={'action':'create','request_id':RID,'events':[{'details':'MessagingTimeout',
                        'event':'conductor_schedule_and_build_instances','result':'Error','host':'ctrl2'}]}
            else:
                payload=[{'Binary':'nova-scheduler','Host':'ctrl2','Status':'enabled','State':'up'}]
            return subprocess.CompletedProcess(args,0,json.dumps(payload),'')
        run.side_effect=fake
        result=investigate(CLI({'server':UID},executable='/usr/bin/openstack'),SelectSpecificSignature(),
                           'Nova lifecycle failure','lifecycle')
        self.assertEqual(result['finding'],'scheduler_rpc_timeout')
        self.assertEqual(result['observed_failure_signature']['signature'],'scheduler_rpc_timeout')
        self.assertIn('get_instance_event_detail',[r['tool'] for r in result['records']])
        self.assertEqual(result['evidence_ids'],['t2'])
        self.assertFalse(result['root_cause_verified'])

if __name__=='__main__':unittest.main()
