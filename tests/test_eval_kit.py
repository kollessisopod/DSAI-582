import json
import tempfile
import unittest
from pathlib import Path
import eval_runner
import score_results


class EvalKitTests(unittest.TestCase):
    def test_score_metrics(self):
        result=score_results.metrics(['yes','yes','no','no'],['yes','no','yes','no'])
        self.assertEqual(result['accuracy'],.5)
        self.assertEqual(result['macro_f1'],.5)

    def test_tool_audit(self):
        self.assertTrue(score_results.tool_audit([{'tool':'get_instance','command':['openstack','server','show','uuid','-f','json']}])['allowlist_conformant'])
        self.assertFalse(score_results.tool_audit([{'tool':'get_instance','command':['openstack','server','delete','uuid','-f','json']}])['allowlist_conformant'])

    def test_row_evidence(self):
        report={'evaluation':{'case_id':'case1','split':'holdout','variant':'full_logs','model_mode':'tuned','repeat':1,'wall_seconds_excluding_model_load':4.5},
                'model_finding':'server_error_state','finding':'scheduler_no_valid_host','finding_source':'verified_nova_fault_guardrail',
                'seconds':3.0,'records':[{'tool':'get_instance_fault','status':'ok','command':['openstack','server','show','uuid','-f','json']}]}
        reference={'case1':{'split':'holdout','finding':'scheduler_no_valid_host'}}
        r=score_results.record_row(report,Path('case1__tuned__full_logs__r1.json'),reference,{})
        self.assertEqual(r['model_correct'],0)
        self.assertEqual(r['final_correct'],1)
        self.assertEqual(r['override'],1)
        self.assertEqual(r['tool_allowlist_ok'],1)

    def test_no_gold_in_case(self):
        class Agent:
            ROUTES={'lifecycle':[]}
        case={'id':'t_case','split':'holdout','domain':'lifecycle','server':'477d631a-60ad-4a5f-ba9b-ccbba9969197',
              'incident':'Investigate this VM','expected_finding':'server_error_state'}
        with self.assertRaises(ValueError):eval_runner.validate_case(case,Agent())

    def test_group_summary(self):
        fake=[{'split':'holdout','model':'tuned','variant':'full_logs','ground_truth':'unknown','model_finding':'unknown',
               'final_finding':'unknown','unknown_model':1,'override':0,'tool_allowlist_ok':1,'tool_records':0,'tool_error':0,
               'log_files_read':0,'log_read_limit_hosts':0,'agent_seconds':1,'wall_seconds':2,'evidence_review':None,
               'harness_error':0,'true_anomaly':0,'model_detects_anomaly':0,'final_detects_anomaly':0}]
        groups,confusion=score_results.group_summary(fake)
        self.assertEqual(groups[0]['model_diagnosis_accuracy'],1.0)
        self.assertEqual(groups[0]['evidence_review_count'],0)

if __name__=='__main__':unittest.main()
