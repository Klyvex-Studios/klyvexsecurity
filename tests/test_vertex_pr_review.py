"""No network/credentials. Security and budget unit tests for the review adapter."""
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'vertex_pr_review.py'
spec = importlib.util.spec_from_file_location('vertex_pr_review', SCRIPT)
import sys
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

class ReviewTests(unittest.TestCase):
    def test_secret_files_never_sent(self):
        files = [
            {'filename': '.env.production', 'patch': '+MY_KEY=opaque-secret'},
            {'filename': 'src/app.py', 'patch': '+def run(): pass'},
        ]
        package = module.package_diff(files)
        self.assertNotIn('opaque-secret', package.text)
        self.assertIn('src/app.py', package.text)
        self.assertEqual(len(package.omitted), 1)
        self.assertTrue(package.truncated)

    def test_redacts_secret_bearing_lines_in_normal_code(self):
        p = module.strip_private_material('auth/session.py', '+API_KEY = "thisisarealishlookingsecret"\n+ok = True\n+sk-' + 'x'*26)
        self.assertNotIn('realishlookingsecret', p)
        self.assertNotIn('sk-' + 'x'*26, p)
        self.assertIn('ok = True', p)

    def test_large_patch_truncated_and_never_called_full(self):
        sample = module.package_diff([{'filename': 'codeguard/long.py', 'patch': ('+normal = 1\n')*2000}])
        self.assertTrue(sample.truncated)
        self.assertLess(len(sample.text), 10300)
        self.assertTrue(sample.high_risk)

    def test_nontext_binary_is_not_represented_as_complete(self):
        sample = module.package_diff([{'filename': 'image.png', 'patch': None}])
        self.assertEqual(sample.text, '')
        self.assertTrue(sample.truncated)

    def test_rejects_fabricated_model_paths(self):
        answer = {'risk': 'high', 'summary': 'Bad', 'findings': [
            {'severity': 'high', 'file': '../.env', 'evidence': 'x', 'recommendation': 'y'}]}
        with self.assertRaises(ValueError):
            module.parse_review(json.dumps(answer), ('codeguard/core.py',))

    def test_rejects_unstructured_model_output(self):
        for data in ('This code is safe', '{', json.dumps({'risk': 'none', 'findings': []})):
            with self.assertRaises(ValueError):
                module.parse_review(data, ('x.py',))

    def test_valid_model_output_cannot_mark_approval(self):
        answer = {'risk': 'medium', 'summary': 'A missing guard', 'findings': [
            {'severity': 'medium', 'file': 'codeguard/core.py', 'evidence': 'Null input lacks guard',
             'recommendation': 'Add a test and explicit check'}]}
        result = module.parse_review(json.dumps(answer), ('codeguard/core.py',))
        self.assertEqual(result['findings'][0]['file'], 'codeguard/core.py')
        fake_pr = {'base': {'ref': 'main'}}
        text = module.render('a'*40, fake_pr, module.package_diff([{'filename':'codeguard/core.py','patch':'+pass'}]),
                  [('gemini-3-flash-preview', result)], [0.02], False)
        self.assertIn('NOT a GitHub approval', text)
        self.assertIn(module.marker('a'*40), text)

    def test_budget_estimate_pro_more_expensive(self):
        f = module.estimated_max_cost(50000, module.FLASH, 2400)
        p = module.estimated_max_cost(50000, module.PRO, 3000)
        self.assertGreater(p, f)
        self.assertLess(f + p, 0.25)

    def test_exact_head_dedup(self):
        pr = {'number':22, 'state':'open',
              'head':{'sha':'a'*40,'repo':{'full_name':'Org/Repo'}}}
        prior = [{'body': module.marker('a'*40) + '\nReview evidence'}]
        with patch.object(module, 'api', side_effect=[pr, prior]):
            out, comments = module.choose_pr('Org/Repo', 22, scheduled=False)
        self.assertEqual(out['number'], 22)
        self.assertIn(module.marker('a'*40), comments[0]['body'])

    def test_dry_run_never_contacts_vertex_or_posts_comment(self):
        pr = {'number': 22, 'state':'open', 'head':{'sha':'a'*40,'repo':{'full_name':'Org/Repo'}},
              'base':{'ref':'main','sha':'b'*40}}
        files = [{'filename':'codeguard/core.py', 'patch':'+def patched():\n+    return True'}]
        with patch.dict(os.environ, {'GITHUB_REPOSITORY':'Org/Repo','GITHUB_TOKEN':'fake',
                                    'REVIEW_MODE':'manual','PR_NUMBER':'22', 'DRY_RUN':'true'}):
            with patch.object(module, 'choose_pr', return_value=(pr, [])):
                with patch.object(module, 'api', return_value=files) as gh:
                    with patch.object(module, 'vertex_request') as vertex:
                        module.run()
        vertex.assert_not_called()
        self.assertFalse(any(c.args[0] == 'POST' for c in gh.call_args_list))

if __name__ == '__main__':
    unittest.main()
