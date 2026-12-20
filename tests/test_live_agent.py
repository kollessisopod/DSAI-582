import json, subprocess, unittest
from unittest.mock import patch
from live_agent import CLI, investigate, route, TOOLS
UID='00000000-0000-4000-8000-000000000001'

class ScriptModel:
    def choose(self,messages,letters):
        # Deterministic test double: choose first tool, choose server ERROR, cite first evidence.
        text=messages[-1]['content']
        if 'Task: Select the most supported' in text:
            return next(line[0] for line in text.splitlines() if '. Selected server is in ERROR state' in line)
        return letters[0]

class Tests(unittest.TestCase):
    def setUp(self):self.cli=CLI({'server':UID},executable='/usr/bin/openstack')
    def fake(self,args,**kw):
        self.assertFalse(kw['shell']);self.assertEqual(args[-2:],['-f','json']);self.assertNotIn('delete',args)
        data={'id':UID,'status':'ERROR','metadata':{'password':'secret'},'OS-EXT-STS:vm_state':'error'} if args[1:3]==['server','show'] else [{'State':'up','Status':'enabled','Binary':'nova-compute'}] if args[1:3]==['compute','service'] else [{'Action':'create','Message':'Error'}]
        return subprocess.CompletedProcess(args,0,json.dumps(data),'')
    @patch('live_agent.subprocess.run')
    def test_read_only_and_filtered(self,run):
        run.side_effect=self.fake; r=self.cli.call('get_instance');self.assertEqual(r['status'],'ok');self.assertNotIn('metadata',r['data']);self.assertEqual(r['data']['os_ext_sts_vm_state'],'error')
        with self.assertRaises(ValueError):self.cli.call('delete_server')
        with self.assertRaises(ValueError):self.cli.call('get_volume')
        self.assertEqual(run.call_count,1)
    @patch('live_agent.subprocess.run')
    def test_no_shell_injection(self,run):
        self.cli.scope['server']='--help; id'
        with self.assertRaises(Exception):self.cli.call('get_instance')
        run.assert_not_called()
    @patch('live_agent.subprocess.run')
    def test_investigation(self,run):
        run.side_effect=self.fake; r=investigate(self.cli,ScriptModel(),'Nova lifecycle error','lifecycle');self.assertEqual(r['finding'],'server_error_state');self.assertEqual(len(r['records']),4);self.assertEqual(len(set(x['tool'] for x in r['records'])),4);self.assertFalse(r['root_cause_verified']);self.assertEqual(r['evidence_ids'],['t1'])
    @patch('live_agent.subprocess.run')
    def test_failure_is_not_health(self,run):
        run.return_value=subprocess.CompletedProcess([],1,'','HTTP 403 secret text');r=investigate(self.cli,ScriptModel(),'Nova lifecycle error','lifecycle');self.assertEqual(r['finding'],'unknown');self.assertTrue(all(x['status']=='permission_denied' for x in r['records']));self.assertNotIn('secret',json.dumps(r))
    @patch('live_agent.subprocess.run')
    def test_timeout(self,run):
        run.side_effect=subprocess.TimeoutExpired([],30);self.assertEqual(self.cli.call('get_instance')['status'],'timeout')
    @patch('live_agent.subprocess.run')
    def test_bad_json(self,run):
        run.return_value=subprocess.CompletedProcess([],0,'bad','');self.assertEqual(self.cli.call('get_instance')['status'],'invalid_cli_json')
    def test_route(self):self.assertEqual(route('ERROR oslo.messaging MessagingTimeout'),'rpc')

if __name__=='__main__':unittest.main()
