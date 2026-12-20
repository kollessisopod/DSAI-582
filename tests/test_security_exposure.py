"""Regression tests for read-only VM Neutron security-group diagnosis."""
import json, subprocess, unittest
from unittest.mock import patch
from live_agent import CLI, investigate, route, _rule_is_unrestricted_ingress

SERVER='10000000-0000-4000-8000-000000000001'
PORT='20000000-0000-4000-8000-000000000002'
GROUP='30000000-0000-4000-8000-000000000003'
RULE='40000000-0000-4000-8000-000000000004'

class ConservativeModel:
    def choose(self,messages,letters):
        prompt=messages[-1]['content']
        if 'Task: Select the most supported' in prompt:
            return next(line[0] for line in prompt.splitlines() if '. Insufficient evidence' in line)
        if 'Task: Recommend next step' in prompt:
            return next(line[0] for line in prompt.splitlines() if '. monitor the scoped issue' in line)
        return letters[0]

class SecurityTests(unittest.TestCase):
    def fake(self,rule=None,port_security=True,wrong_port=False):
        def run(args,**kwargs):
            self.assertFalse(kwargs.get('shell',True));self.assertEqual(args[-2:],['-f','json'])
            self.assertNotIn('create',args);self.assertNotIn('set',args);self.assertNotIn('delete',args)
            sub=args[1:-2]
            if sub[:2]==['server','show']:
                d={'id':SERVER,'status':'ACTIVE'}
            elif sub[:3]==['port','list','--server']:
                self.assertEqual(sub[3],SERVER)
                d=[{'ID':PORT,'Status':'ACTIVE','Device ID':SERVER}]
            elif sub[:2]==['port','show']:
                self.assertEqual(sub[2],PORT)
                d={'id':PORT,'device_id':SERVER if not wrong_port else GROUP,
                   'network_id':'50000000-0000-4000-8000-000000000005',
                   'security_group_ids':[GROUP],'port_security_enabled':port_security}
            elif sub[:3]==['security','group','show']:
                self.assertEqual(sub[3],GROUP)
                d={'id':GROUP,'name':'test-any-any'}
            elif sub[:4]==['security','group','rule','list']:
                self.assertEqual(sub[4],GROUP)
                self.assertIn('--long',sub)
                d=[{'ID':RULE}]
            elif sub[:4]==['security','group','rule','show']:
                self.assertEqual(sub[4],RULE)
                d=rule or {'id':RULE,'security_group_id':GROUP,'direction':'ingress','ethertype':'IPv4',
                           'protocol':None,'remote_ip_prefix':'0.0.0.0/0',
                           'port_range_min':None,'port_range_max':None}
            else:raise AssertionError(args)
            return subprocess.CompletedProcess(args,0,json.dumps(d),'')
        return run

    @patch('live_agent.subprocess.run')
    def test_full_open_ingress_model_omission_corrected(self,subproc):
        subproc.side_effect=self.fake()
        report=investigate(CLI({'server':SERVER},executable='/opt/kolla-venv/bin/openstack'),
                           ConservativeModel(),'Suspected security breach: audit security groups', 'security')
        self.assertEqual(report['model_finding'],'unknown')
        self.assertEqual(report['finding'],'security_group_unrestricted_ingress')
        self.assertEqual(report['finding_source'],'verified_neutron_rule_guardrail')
        self.assertEqual(report['security_exposure']['high_risk_rules'][0]['rule_id'],RULE)
        tool_record=next(r for r in report['records'] if r['tool']=='get_server_security_groups')
        self.assertEqual(report['evidence_ids'],[tool_record['id']])
        self.assertEqual(tool_record['status'],'ok')
        self.assertTrue(all(x[0]=='openstack' for x in tool_record['commands']))
        self.assertFalse(report['root_cause_verified'])

    @patch('live_agent.subprocess.run')
    def test_egress_any_not_ingress_open(self,subproc):
        subproc.side_effect=self.fake(rule={'id':RULE,'security_group_id':GROUP,'direction':'egress',
                       'ethertype':'IPv4','protocol':None,'remote_ip_prefix':'0.0.0.0/0',
                       'port_range_min':None,'port_range_max':None})
        r=investigate(CLI({'server':SERVER},executable='/usr/bin/openstack'),
                      ConservativeModel(),'security group audit','security')
        self.assertEqual(r['finding'],'unknown')
        self.assertFalse(r['security_exposure']['high_risk_rules'])

    def test_narrow_ingress_not_all_to_all(self):
        for r in ({'direction':'ingress','protocol':'tcp','remote_ip_prefix':'0.0.0.0/0','port_range_min':22,'port_range_max':22},
                  {'direction':'ingress','protocol':None,'remote_ip_prefix':'192.168.0.0/24'},
                  {'direction':'ingress','protocol':None,'remote_ip_prefix':'0.0.0.0/0','remote_group_id':GROUP}):
            self.assertFalse(_rule_is_unrestricted_ingress(r))
        self.assertTrue(_rule_is_unrestricted_ingress({'direction':'ingress','protocol':None,'remote_ip_prefix':'::/0'}))

    @patch('live_agent.subprocess.run')
    def test_disabled_port_security_detected(self,subproc):
        subproc.side_effect=self.fake(rule={'id':RULE,'security_group_id':GROUP,'direction':'egress',
            'protocol':None,'remote_ip_prefix':'0.0.0.0/0'},port_security=False)
        r=investigate(CLI({'server':SERVER},executable='/usr/bin/openstack'),
                      ConservativeModel(),'security group audit','security')
        self.assertEqual(r['finding'],'port_security_disabled')
        self.assertEqual(r['security_exposure']['port_security_disabled'][0]['port_id'],PORT)

    @patch('live_agent.subprocess.run')
    def test_mismatched_server_port_rejected(self,subproc):
        subproc.side_effect=self.fake(wrong_port=True)
        r=CLI({'server':SERVER},executable='/usr/bin/openstack').call('get_server_security_groups')
        self.assertNotEqual(r['status'],'ok')
        self.assertFalse(r['data']['high_risk_rules'])

    def test_routing(self):
        self.assertEqual(route('There has been a security breach on the VM'), 'security')

if __name__=='__main__':unittest.main()
