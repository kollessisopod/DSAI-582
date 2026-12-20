import unittest
from unittest.mock import patch
import run_batch3 as b
class TestBatch3(unittest.TestCase):
    def test_invalid_uuid(self):
        with self.assertRaises(RuntimeError):b.uid('not-uuid')
    def test_nova_field_conversion(self):
        self.assertEqual(b.val({'OS-EXT-SRV-ATTR:host':'comp1'},'OS-EXT-SRV-ATTR:host'),'comp1')
    def test_blind_prompt(self):
        self.assertNotIn('NoValidHost',b.PROMPT)
        self.assertNotIn('anti-affinity',b.PROMPT)
    def test_quota_shortage(self):
        q={'instances':{'limit':4,'in_use':3},'cores':{'limit':100,'in_use':0},'ram':{'limit':10000,'in_use':0}}
        with patch.object(b,'cli',return_value=q):
            with self.assertRaises(b.NotEvaluable):b.quota_ok({'VCPUs':1,'RAM':512})
    def test_quota_headroom(self):
        q={'instances':{'limit':20,'in_use':3},'cores':{'limit':100,'in_use':0},'ram':{'limit':10000,'in_use':0}}
        with patch.object(b,'cli',return_value=q):b.quota_ok({'VCPUs':1,'RAM':512})
if __name__=='__main__':unittest.main()
