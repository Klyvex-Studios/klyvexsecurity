"""Offline tests for no-spend reviewer preflight and bounded diff coverage."""
import os
import sys
from pathlib import Path
from unittest.mock import patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vertex_pr_review as module


class ReviewPreflightTests(unittest.TestCase):
    def test_trusted_main_can_fully_review_a_15k_code_patch(self):
        patch_text = '+safe_call()\n' * 1250
        self.assertGreater(len(patch_text), 10000)
        self.assertLess(len(patch_text), module.MAX_FILE_CHARS)
        sample = module.package_diff([{'filename': 'scripts/new_check.py',
                                       'patch': patch_text}])
        self.assertFalse(sample.truncated)
        self.assertEqual(sample.omitted, ())
        self.assertIn(patch_text.rstrip('\n'), sample.text)

    def test_partial_or_unaffordable_pro_never_calls_paid_vertex(self):
        from types import SimpleNamespace
        pr = {'number': 22, 'state': 'open', 'draft': False, 'mergeable': True,
              'head': {'sha': 'a' * 40, 'repo': {'full_name': 'Org/Repo'}},
              'base': {'ref': 'main', 'sha': 'b' * 40}, 'changed_files': 1}
        gate = SimpleNamespace(check_pr=lambda *a: pr, check_ci=lambda *a: ('ci',))
        for reason, diff, cost, error in (
            ('partial', '+ok\n' * 7000, 0.05, 'Incomplete PR diff coverage'),
            ('budget', '+ok', 0.35, 'Potential required Gemini Pro exceeds budget'),
        ):
            with self.subTest(reason=reason):
                def gh(method, path, payload=None):
                    if method == 'GET' and '/files?' in path:
                        return [{'filename': 'scripts/review.py', 'patch': diff}]
                    raise AssertionError('Unexpected GitHub write or read: ' + path)
                with patch.dict(os.environ, {
                    'GITHUB_REPOSITORY': 'Org/Repo', 'PR_NUMBER': '22',
                    'REVIEW_MODE': 'manual', 'GITHUB_REF': 'refs/heads/main',
                    'GITHUB_EVENT_NAME': 'workflow_dispatch',
                    'DRY_RUN': 'false', 'FORCE_REREVIEW': 'true',
                    'MAX_ESTIMATED_USD': '0.30'}):
                    with patch.dict(sys.modules, {'gemini_merge_gate': gate}):
                        with patch.object(module, 'choose_pr', return_value=(pr, [])):
                            with patch.object(module, 'api', side_effect=gh):
                                with patch.object(module, 'estimated_max_cost', return_value=cost):
                                    with patch.object(module, 'vertex_request') as paid:
                                        with self.assertRaisesRegex(RuntimeError, error):
                                            module.run()
                                        paid.assert_not_called()



    def test_single_pro_release_review_without_flash(self):
        from types import SimpleNamespace
        pr = {'number': 22, 'state': 'open', 'draft': False, 'mergeable': True,
              'head': {'sha': 'a' * 40, 'repo': {'full_name': 'Org/Repo'}},
              'base': {'ref': 'main', 'sha': 'b' * 40}, 'changed_files': 1}
        gate = SimpleNamespace(check_pr=lambda *a: pr,
                               check_ci=lambda *a: ('ci-passed',),
                               finalize=lambda *a: 'reviewed')
        events = []
        def gh(method, path, payload=None):
            events.append(('GH', method, path))
            if method == 'GET' and '/files?' in path:
                return [{'filename':'scripts/guard.py','patch':'+pass'}]
            if method == 'GET' and path.endswith('/pulls/22'):
                return pr
            if method == 'POST':
                return {}
            raise AssertionError(path)
        def paid(model, context, tokens, paths):
            events.append(('MODEL', model))
            return ({'risk':'low','summary':'ok','findings':[]}, 0.015)
        with patch.dict(os.environ, {'GITHUB_REPOSITORY':'Org/Repo',
                'PR_NUMBER':'22','REVIEW_MODE':'manual','DRY_RUN':'false',
                'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch',
                'MAX_ESTIMATED_USD':'0.30','FORCE_REREVIEW':'true'}):
            with patch.dict(sys.modules, {'gemini_merge_gate':gate}):
                with patch.object(module, 'choose_pr', return_value=(pr, [])):
                    with patch.object(module, 'api', side_effect=gh):
                        with patch.object(module, 'vertex_request', side_effect=paid):
                            module.run()
        models = [e[1] for e in events if e[0] == 'MODEL']
        self.assertEqual(models, [module.PRO])
        self.assertLess(next(i for i,e in enumerate(events)
                             if e[0]=='GH' and e[1]=='POST' and '/statuses/' in e[2]),
                        next(i for i,e in enumerate(events) if e[0]=='MODEL'))


    def test_complete_nine_file_diff_under_trusted_main_limits(self):
        # Exercise the actual nine-path PR shape that exceeded the old limits.
        sizes = [1294, 4679, 1798, 8343, 21201, 923, 14520, 19080, 5089]
        fixtures = [{'filename': f'scripts/review_case_{i}.py',
                     'patch': '+x = 1\n' * (n // 7)}
                    for i, n in enumerate(sizes)]
        packed = module.package_diff(fixtures)
        self.assertEqual(len(packed.paths), 9)
        self.assertFalse(packed.truncated)
        self.assertEqual(packed.omitted, ())
        self.assertLess(module.estimated_max_cost(
            len(packed.text) + len(module.SYSTEM_PROMPT) + 500,
            module.PRO, 13000), 0.25)


if __name__ == "__main__":
    unittest.main()
