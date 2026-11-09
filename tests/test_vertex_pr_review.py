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
        self.assertLess(len(sample.text), module.MAX_FILE_CHARS + 300)
        self.assertTrue(sample.high_risk)

    def test_trusted_main_can_fully_review_a_15k_code_patch(self):
        patch_text = '+safe_call()\n' * 1250
        self.assertGreater(len(patch_text), 10000)
        self.assertLess(len(patch_text), module.MAX_FILE_CHARS)
        sample = module.package_diff([{'filename': 'scripts/new_check.py',
                                       'patch': patch_text}])
        self.assertFalse(sample.truncated)
        self.assertEqual(sample.omitted, ())
        self.assertIn(patch_text.rstrip('\n'), sample.text)

    def test_big_nine_file_diff_fits_without_truncation(self):
        # Approximate PR #136's actual diff: nine paths and 76,927 characters.
        sizes = [1294, 4679, 1798, 8343, 21201, 923, 14520, 19080, 5089]
        fixtures = [{'filename': ('scripts/' if i == 4 else 'tests/') + f'case{i}.py',
                     'patch': '+x = 1\\n' * (size // 7)}
                    for i, size in enumerate(sizes)]
        packaged = module.package_diff(fixtures)
        self.assertEqual(len(packaged.paths), 9)
        self.assertFalse(packaged.truncated)
        self.assertEqual(packaged.omitted, ())
        self.assertLess(module.estimated_max_cost(len(packaged.text) + 2000,
                         module.PRO, 13000), 0.25)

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
        fake_pr = {'base': {'ref': 'main', 'sha': 'b' * 40}}
        text = module.render('a'*40, fake_pr, module.package_diff([{'filename':'codeguard/core.py','patch':'+pass'}]),
                  [('gemini-3-flash-preview', result)], [0.02], False)
        self.assertIn('NOT a GitHub approval', text)
        self.assertIn(module.marker('a'*40), text)
        self.assertIn('**Base commit:** `' + 'b' * 40 + '`', text)

    def test_structured_review_schema_and_budget(self):
        schema = module.REVIEW_SCHEMA
        self.assertEqual(schema['type'], 'OBJECT')
        self.assertEqual(set(schema['required']), {'risk', 'summary', 'findings'})
        self.assertEqual(schema['properties']['findings']['maxItems'], 6)
        self.assertLess(
            module.estimated_max_cost(50000, module.FLASH, 8192) +
            module.estimated_max_cost(50000, module.PRO, 8192),
            0.25,
        )

    def test_live_vertex_timeout_budget_is_longer_than_prior_failure(self):
        self.assertEqual(module.VERTEX_REQUEST_TIMEOUT_SECONDS, 300)
        # Workflow timeout separately exceeds two sequential 300s model calls.
        # No retry is allowed after a possibly billable request timed out.

    def test_live_vertex_timeout_never_retries_or_leaks_credentials(self):
        from types import ModuleType, SimpleNamespace
        fake_google = ModuleType('google')
        fake_auth = ModuleType('google.auth')
        fake_transport = ModuleType('google.auth.transport')
        fake_requests = ModuleType('google.auth.transport.requests')
        fake_requests.Request = lambda: object()
        fake_auth.default = lambda **kw: (SimpleNamespace(
            token='sensitive-access-credential', refresh=lambda request: None), None)
        fake_auth.transport = fake_transport
        fake_transport.requests = fake_requests
        fake_google.auth = fake_auth
        seen = []
        def timeout_call(req, timeout):
            seen.append(timeout)
            raise TimeoutError('socket timeout')
        with patch.dict(os.environ, {'KLYVEX_GCP_PROJECT_ID': 'joint-inspection-510310'}):
            with patch.dict(sys.modules, {'google': fake_google, 'google.auth': fake_auth,
                                          'google.auth.transport': fake_transport,
                                          'google.auth.transport.requests': fake_requests}):
                with patch.object(module.urllib.request, 'urlopen', side_effect=timeout_call):
                    with self.assertRaisesRegex(RuntimeError, 'automatic retry prohibited') as cm:
                        module.vertex_request(module.PRO, 'safe PR context', 8192, ('codeguard/scan.py',))
        self.assertEqual(seen, [300], 'Must not automatically repeat a potentially billable call')
        self.assertIn(module.PRO, str(cm.exception))
        self.assertNotIn('sensitive-access-credential', str(cm.exception))

    def test_pro_thinking_output_budget_and_admission_limit(self):
        # This representative PR review fits within the default $0.25
        # estimated admission even with a 14,336-token Pro response budget.
        # Real usage may differ; it is not a hard billing cap.
        flash_tokens, pro_tokens = 8192, 14336
        self.assertGreater(pro_tokens, 7861 + 317)
        expected = module.estimated_max_cost(15000, module.FLASH, flash_tokens) + (
            module.estimated_max_cost(15000, module.PRO, pro_tokens))
        self.assertLess(expected, 0.25)

    def test_vertex_response_valid_stop_json(self):
        answer = {'risk': 'low', 'summary': 'Inspected', 'findings': []}
        data = {
            'candidates': [{'finishReason': 'STOP', 'content': {'parts': [
                {'text': 'internal thoughts must be ignored', 'thought': True},
                {'text': json.dumps(answer)},
            ]}}],
            'usageMetadata': {'thoughtsTokenCount': 1000},
        }
        self.assertEqual(module.decode_vertex_response(data, ('codeguard/core.py',)), answer)

    def test_vertex_max_tokens_never_authorizes_approval(self):
        for text in ('{"risk":"low",', '{"risk":"low","summary":"fine","findings":[]}'):
            data = {'candidates': [{'finishReason': 'MAX_TOKENS',
                    'content': {'parts': [{'text': text}]}}],
                    'usageMetadata': {'thoughtsTokenCount': 2400, 'candidatesTokenCount': 20}}
            with self.assertRaisesRegex(RuntimeError, 'finish_reason=MAX_TOKENS') as cm:
                module.decode_vertex_response(data, ('codeguard/core.py',))
            self.assertNotIn(text, str(cm.exception))
            self.assertIn('thoughts_tokens=2400', str(cm.exception))

    def test_vertex_json_failures_do_not_log_model_content(self):
        secret = 'do-not-log-private-candidate-payload'
        for data in (
            {'candidates': [{'finishReason': 'STOP', 'content': {
                'parts': [{'text': secret}]}}]},
            {'candidates': [{'finishReason': 'STOP', 'content': {
                'parts': [{'text': secret, 'thought': True}]}}]},
            {'candidates': []},
        ):
            with self.assertRaises(RuntimeError) as cm:
                module.decode_vertex_response(data, ('codeguard/core.py',))
            self.assertNotIn(secret, str(cm.exception))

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

    def test_cost_claim_is_fail_closed_across_base_changes(self):
        # A claim on the same PR/head still blocks when the base changed.
        sha = 'a' * 40
        history = [{'context': module.COST_GUARD_CONTEXT,
                    'description': 'PR #22 base ' + 'b' * 40 + '; cost-guard ONLY'}]
        with patch.object(module, 'api', return_value=history) as gh:
            self.assertTrue(module.inference_attempted('Org/Repo', 22, sha))
        self.assertIn('/statuses?', gh.call_args.args[1])

    def test_status_history_incomplete_fails_closed(self):
        with patch.object(module, 'api', return_value=[{'context': 'other'}] * 100):
            with self.assertRaisesRegex(RuntimeError, 'history too large'):
                module.inference_attempted('Org/Repo', 22, 'a' * 40)

    def test_existing_comment_does_not_trigger_repeat_paid_review_even_if_automerge_on(self):
        pr = {'number':22, 'state':'open',
              'head':{'sha':'a'*40,'repo':{'full_name':'Org/Repo'}},
              'base':{'ref':'main','sha':'b'*40}}
        with patch.dict(os.environ, {'GITHUB_REPOSITORY':'Org/Repo', 'PR_NUMBER':'22',
                                     'REVIEW_MODE':'manual','DRY_RUN':'false',
                                     'KLYVEX_VERTEX_AUTOMERGE_ENABLED':'true',
                                     'FORCE_REREVIEW':'false'}):
            with patch.object(module, 'choose_pr', return_value=(
                pr, [{'body': module.marker('a'*40)}])):
                with patch.object(module, 'api') as gh, patch.object(module, 'vertex_request') as vertex:
                    module.run()
        vertex.assert_not_called()
        gh.assert_not_called()

    def test_existing_cost_claim_never_authorizes_merge_or_reinference(self):
        pr = {'number':22, 'state':'open',
              'head':{'sha':'a'*40,'repo':{'full_name':'Org/Repo'}},
              'base':{'ref':'main','sha':'c'*40}}
        with patch.dict(os.environ, {'GITHUB_REPOSITORY':'Org/Repo', 'PR_NUMBER':'22',
                                     'REVIEW_MODE':'manual','DRY_RUN':'false',
                                     'KLYVEX_VERTEX_AUTOMERGE_ENABLED':'true',
                                     'FORCE_REREVIEW':'false'}):
            with patch.object(module, 'choose_pr', return_value=(pr, [])):
                with patch.object(module, 'inference_attempted', return_value=True):
                    with patch.object(module, 'api') as gh, patch.object(module, 'vertex_request') as vertex:
                        module.run()
        vertex.assert_not_called()
        gh.assert_not_called()

    def test_scheduled_selection_skips_cost_claim_without_paying(self):
        pr = {'number': 22, 'state':'open',
              'head':{'sha':'a'*40,'repo':{'full_name':'Org/Repo'}}}
        def gh(method, path, payload=None):
            if path.endswith('pulls?state=open&per_page=100&page=1'):
                return [pr]
            if '/comments?' in path:
                return []
            raise AssertionError(path)
        with patch.object(module, 'api', side_effect=gh):
            with patch.object(module, 'inference_attempted', return_value=True):
                self.assertEqual(module.choose_pr('Org/Repo', 0, scheduled=True), (None, []))

    def test_scheduled_selector_skips_draft_children_and_foreign_heads(self):
        def pr(number, *, draft=False, base='main', owner='Org/Repo'):
            return {'number': number, 'draft': draft,
                    'base': {'ref': base},
                    'head': {'sha': format(number, '040x'),
                             'repo': {'full_name': owner}}}
        queue = [pr(22), pr(23, draft=True, base='parent-22'),
                 pr(24, base='parent-23'), pr(25, draft=True),
                 pr(26, owner='other/repo'), pr(130)]
        visited = []
        def gh(method, path, payload=None):
            if path.endswith('pulls?state=open&per_page=100&page=1'):
                return list(reversed(queue))
            if '/comments?' in path:
                number = int(path.split('/issues/')[1].split('/')[0])
                visited.append(number)
                return ([{'body': module.marker(format(22, '040x'))}]
                        if number == 22 else [])
            raise AssertionError(path)
        with patch.object(module, 'api', side_effect=gh):
            with patch.object(module, 'inference_attempted', return_value=False) as cost:
                selected, prior = module.choose_pr('Org/Repo', 0, scheduled=True)
        self.assertEqual(selected['number'], 130)
        self.assertEqual(prior, [])
        self.assertEqual(visited, [22, 130])
        cost.assert_called_once_with('Org/Repo', 130, format(130, '040x'))

    def test_scheduled_selector_returns_none_when_only_drafts_or_stack_children(self):
        queue = [{'number': n, 'draft': draft, 'base': {'ref': base},
                  'head': {'sha': format(n, '040x'),
                           'repo': {'full_name': 'Org/Repo'}}}
                 for n, draft, base in ((23, True, 'main'),
                                        (24, False, 'phase-parent'),
                                        (25, True, 'phase-parent'))]
        with patch.object(module, 'api', return_value=queue):
            with patch.object(module, 'comments') as comments:
                with patch.object(module, 'inference_attempted') as cost:
                    self.assertEqual(module.choose_pr('Org/Repo', 0, scheduled=True),
                                     (None, []))
        comments.assert_not_called()
        cost.assert_not_called()

    def test_force_rereview_rejected_from_schedule(self):
        pr = {'number':22,'state':'open',
              'head':{'sha':'a'*40,'repo':{'full_name':'Org/Repo'}},
              'base':{'ref':'main','sha':'b'*40}}
        with patch.dict(os.environ, {'GITHUB_REPOSITORY':'Org/Repo', 'PR_NUMBER':'22',
                                     'REVIEW_MODE':'scheduled','FORCE_REREVIEW':'true'}):
            with patch.object(module, 'choose_pr', return_value=(pr, [])):
                with patch.object(module, 'vertex_request') as vertex:
                    with self.assertRaisesRegex(RuntimeError, 'trusted-main manual'):
                        module.run()
        vertex.assert_not_called()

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

    def test_cost_claim_written_before_any_paid_request(self):
        from types import SimpleNamespace
        pr = {'number':22, 'state':'open', 'draft':False, 'mergeable':True,
              'head':{'sha':'a'*40, 'repo':{'full_name':'Org/Repo'}},
              'base':{'ref':'main','sha':'b'*40}, 'changed_files':1}
        events = []
        file = {'filename':'codeguard/core.py', 'patch':'+return True'}
        def gh(method, path, payload=None):
            events.append((method, path))
            if '/statuses?' in path:
                return []
            if '/files?' in path:
                return [file]
            if path.endswith('/pulls/22'):
                return pr
            if method == 'POST' and ('/statuses/' in path or '/comments' in path):
                return {}
            raise AssertionError((method, path))
        gate = SimpleNamespace(check_pr=lambda *a: pr,
                               check_ci=lambda *a: ('ci-verified',),
                               finalize=lambda *a: 'approved-not-merged')
        def fake_vertex(*args):
            events.append(('PAID', 'vertex_request'))
            return ({'risk':'low', 'summary':'fine', 'findings':[]}, 0.01)
        with patch.dict(os.environ, {'GITHUB_REPOSITORY':'Org/Repo', 'PR_NUMBER':'22',
                                     'REVIEW_MODE':'manual','GITHUB_REF':'refs/heads/main',
                                     'GITHUB_EVENT_NAME':'workflow_dispatch',
                                     'DRY_RUN':'false','FORCE_REREVIEW':'true',
                                     'KLYVEX_VERTEX_AUTOMERGE_ENABLED':'true'}):
            with patch.dict(sys.modules, {'gemini_merge_gate': gate}):
                with patch.object(module, 'choose_pr', return_value=(pr, [])):
                    with patch.object(module, 'api', side_effect=gh):
                        with patch.object(module, 'vertex_request', side_effect=fake_vertex):
                            module.run()
        claim_index = next(i for i, (method, path) in enumerate(events)
                           if method == 'POST' and '/statuses/' in path)
        vertex_index = next(i for i, (method, path) in enumerate(events)
                            if method == 'PAID')
        self.assertLess(claim_index, vertex_index)
        self.assertEqual(sum(method == 'PAID' for method, _ in events), 1)
        # A comment marker is only emitted after the gate has finalized.
        # A failing finalizer must not poison the selector's dedup history.

    def test_failed_finalization_never_publishes_advisory_marker(self):
        from types import SimpleNamespace
        pr = {'number': 22, 'state': 'open', 'draft': False, 'mergeable': True,
              'head': {'sha': 'a' * 40, 'repo': {'full_name': 'Org/Repo'}},
              'base': {'ref': 'main', 'sha': 'b' * 40}, 'changed_files': 1}
        writes = []
        def gh(method, path, payload=None):
            if method == 'POST':
                writes.append(path)
                return {}
            if '/files?' in path:
                return [{'filename': 'codeguard/core.py', 'patch': '+return True'}]
            if path.endswith('/pulls/22'):
                return pr
            if '/statuses?' in path:
                return []
            raise AssertionError(path)
        gate = SimpleNamespace(check_pr=lambda *a: pr,
                               check_ci=lambda *a: ('ci-verified',),
                               finalize=lambda *a: (_ for _ in ()).throw(
                                   RuntimeError('security gate rejected')))
        with patch.dict(os.environ, {'GITHUB_REPOSITORY': 'Org/Repo',
                                     'PR_NUMBER': '22', 'REVIEW_MODE': 'manual',
                                     'DRY_RUN': 'false', 'FORCE_REREVIEW': 'true',
                                     'GITHUB_EVENT_NAME': 'workflow_dispatch',
                                     'GITHUB_REF': 'refs/heads/main'}):
            with patch.dict(sys.modules, {'gemini_merge_gate': gate}):
                with patch.object(module, 'choose_pr', return_value=(pr, [])):
                    with patch.object(module, 'api', side_effect=gh):
                        with patch.object(module, 'vertex_request', return_value=(
                                {'risk': 'low', 'summary': 'checked', 'findings': []}, 0.01)):
                            with self.assertRaisesRegex(RuntimeError, 'security gate rejected'):
                                module.run()
        self.assertTrue(any('/statuses/' in path for path in writes))
        self.assertFalse(any('/comments' in path for path in writes))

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
