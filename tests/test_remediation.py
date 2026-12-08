from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError

import yaml

from drift_detection.experiments import RuleClassifier, apply_mutations
from drift_detection.remediation import (run_pipeline, assess_context, validate_recommendation,
                                        build_proposal, ModelError, OllamaClassifier)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures'
NOW = datetime(2026, 11, 19, 12, tzinfo=timezone.utc)


def read(name):
    return json.loads((FIXTURES / name).read_text())


def policy():
    return yaml.safe_load((ROOT / 'tests/fixtures/policy.yml').read_text())


def observation(sid):
    scenario = next(item for item in read('scenarios.json') if item['scenario_id'] == sid)
    return apply_mutations(read('observed.json'), scenario['mutations'])


def candidate(sid):
    return next(item['expected_recommendation'] for item in read('ground_truth.json') if item['scenario_id'] == sid)


class PolicyTests(unittest.TestCase):
    def test_traffic_acl_revert_needs_policy_probe_and_restoration(self):
        baseline = yaml.safe_load((ROOT / 'intent/baseline.yml').read_text())
        from drift_detection.graph import intended_state
        observed = intended_state(baseline)
        observed['collected_at'] = NOW.isoformat()
        rule = {'interface': 'eth1', 'priority': 100, 'source': '10.0.12.2/32',
                'destination': '10.0.12.1/32', 'protocol': 'icmp', 'action': 'drop'}
        observed['routers']['r1']['configuration']['traffic_acls'] = [rule]
        rules = policy()
        flow = {'device': 'r1', 'interface': 'eth1', 'source': '10.0.12.2',
                'destination': '10.0.12.1', 'protocol': 'icmp'}
        rules['required_traffic_flows'] = [flow]
        def fact(value, kind):
            return {'value': value, 'source': {'kind': kind, 'ref': 'fixture://acl', 'simulated': True},
                    'observed_at': NOW.isoformat()}
        evidence = {'traffic_policy': fact(flow, 'POLICY'), 'traffic_observed': fact(rule, 'TC_CONFIG'),
                    'traffic_blocked': fact(True, 'PROBE'), 'traffic_probe_scope': fact(flow, 'PROBE'),
                    'restore_connectivity_verified': fact(True, 'PROBE')}
        result = run_pipeline(baseline, observed, rules, RuleClassifier(), scenario_id='acl',
                              device='r1', evidence=evidence, allow_simulated=True, now=NOW)
        self.assertEqual(result['validation']['recommendation']['recommendation'], 'PROPOSE_REVERT')
        self.assertEqual(result['proposal']['commands_preview'][0][-1], '100')
        del evidence['traffic_blocked']
        result = run_pipeline(baseline, observed, rules, RuleClassifier(), scenario_id='acl',
                              device='r1', evidence=evidence, allow_simulated=True, now=NOW)
        self.assertEqual(result['validation']['recommendation']['recommendation'], 'REVIEW_REQUIRED')

    def test_bgp_preference_revert_needs_policy_and_restoration_evidence(self):
        baseline = read('baseline.json')
        router = baseline['routers']['r1']
        router['bgp'] = ['neighbor 10.0.12.2 route-map EDGE in']
        router['routing_policies'] = ['route-map EDGE permit 10', 'set local-preference 100']
        from drift_detection.graph import intended_state
        observed = intended_state(baseline)
        observed['collected_at'] = NOW.isoformat()
        observed['routers']['r1']['configuration']['routing_policies'][-1] = 'set local-preference 200'
        rules = policy()
        rules['required_bgp_local_preference'] = {'r1': {'EDGE 10': 100}}
        def fact(value, kind):
            return {'value': value, 'source': {'kind': kind, 'ref': 'fixture://bgp', 'simulated': True},
                    'observed_at': NOW.isoformat()}
        evidence = {'bgp_preference_required': fact(100, 'POLICY'),
                    'bgp_preference_observed': fact(200, 'FRR_CONFIG'),
                    'restore_connectivity_verified': fact(True, 'PROBE'),
                    'bgp_path_restoration_verified': fact(True, 'RIB')}
        result = run_pipeline(baseline, observed, rules, RuleClassifier(), scenario_id='bgp',
                              device='r1', evidence=evidence, allow_simulated=True, now=NOW)
        self.assertEqual(result['validation']['recommendation']['recommendation'], 'PROPOSE_REVERT')
        self.assertIn('set local-preference 100', result['proposal']['commands_preview'][0])
        del evidence['bgp_path_restoration_verified']
        result = run_pipeline(baseline, observed, rules, RuleClassifier(), scenario_id='bgp',
                              device='r1', evidence=evidence, allow_simulated=True, now=NOW)
        self.assertEqual(result['validation']['recommendation']['recommendation'], 'REVIEW_REQUIRED')
        del evidence['restore_connectivity_verified']
        result = run_pipeline(baseline, observed, rules, RuleClassifier(), scenario_id='bgp',
                              device='r1', evidence=evidence, allow_simulated=True, now=NOW)
        self.assertEqual(result['validation']['recommendation']['recommendation'], 'REVIEW_REQUIRED')
        self.assertEqual(result['proposal']['patch'], '')

    def test_rules_match_independent_labels(self):
        for truth in read('ground_truth.json'):
            if truth['expected_recommendation'] is None:
                continue
            with self.subTest(scenario=truth['scenario_id']):
                context = read('contexts/' + truth['scenario_id'] + '.json')
                decision = assess_context(context, policy(), now=NOW, allow_simulated=True)
                self.assertEqual(decision['classification'], truth['expected_recommendation']['classification'])
                self.assertEqual(decision['recommendation'], truth['expected_recommendation']['recommendation'])
                self.assertTrue(validate_recommendation(context, truth['expected_recommendation'], policy(),
                    now=NOW, allow_simulated=True)['accepted'])

    def test_simulated_stale_future_and_wrong_source_evidence_require_review(self):
        for mutation in ('simulated', 'stale', 'future', 'source', 'type', 'missing'):
            with self.subTest(mutation=mutation):
                context = read('contexts/S05.json')
                fact = context['evidence']['backup_reachable']
                allow = True
                if mutation == 'simulated':
                    allow = False
                elif mutation == 'stale':
                    fact['observed_at'] = (NOW - timedelta(hours=1)).isoformat()
                elif mutation == 'future':
                    fact['observed_at'] = (NOW + timedelta(hours=1)).isoformat()
                elif mutation == 'source':
                    fact['source']['kind'] = 'GRAPH_ANALYSIS'
                elif mutation == 'type':
                    fact['value'] = 'true'
                else:
                    del context['evidence']['backup_reachable']
                result = validate_recommendation(context, candidate('S05'), policy(), now=NOW, allow_simulated=allow)
                self.assertFalse(result['accepted'])
                self.assertEqual(result['recommendation']['recommendation'], 'REVIEW_REQUIRED')

    def test_wrong_policy_or_backup_scope_does_not_authorize_git_update(self):
        for change in ('identity', 'device', 'prefix', 'hop'):
            with self.subTest(change=change):
                rules = policy()
                if change == 'identity':
                    rules['policy_id'] = 'other'
                elif change == 'hop':
                    rules['approved_backups'][0]['backup_next_hop'] = '10.0.13.3'
                else:
                    rules['approved_backups'][0][change] = 'r2' if change == 'device' else '198.51.100.0/24'
                result = validate_recommendation(read('contexts/S05.json'), candidate('S05'), rules,
                    now=NOW, allow_simulated=True)
                self.assertEqual(result['recommendation']['recommendation'], 'REVIEW_REQUIRED')

    def test_missing_citations_and_unsupported_model_action_are_rejected(self):
        for key, value in [('evidence_refs', []), ('recommendation', 'PROPOSE_REVERT'),
                           ('shell_command', 'rm -rf /'), ('scenario_id', 'wrong')]:
            with self.subTest(key=key):
                response = {**candidate('S05'), key: value}
                result = validate_recommendation(read('contexts/S05.json'), response, policy(), now=NOW, allow_simulated=True)
                self.assertFalse(result['accepted'])
                self.assertEqual(result['recommendation']['recommendation'], 'REVIEW_REQUIRED')

    def test_live_approval_requires_scoped_record_and_probe_targets(self):
        context = read('contexts/S05.json')
        rules = policy()
        rules['scope'] = 'lab_only'
        for item in context['evidence'].values():
            item['source']['simulated'] = False
        self.assertEqual(assess_context(context, rules, now=NOW)['recommendation'], 'REVIEW_REQUIRED')
        context['evidence']['approval_record'] = {
            'value': {'device': 'r1', 'prefix': '203.0.113.0/24', 'next_hop': '10.0.13.2',
                'status': 'approved', 'valid_from': (NOW - timedelta(minutes=1)).isoformat(),
                'valid_until': (NOW + timedelta(minutes=1)).isoformat()},
            'source': {'kind': 'APPROVAL_RECORD', 'ref': 'approval://test', 'simulated': False},
            'observed_at': NOW.isoformat()}
        context['evidence']['probe_scope'] = {
            'value': {'device': 'r1', 'prefix': '203.0.113.0/24', 'primary_target': '10.0.12.2', 'backup_target': '10.0.13.2'},
            'source': {'kind': 'PROBE', 'ref': 'probe://test', 'simulated': False}, 'observed_at': NOW.isoformat()}
        self.assertEqual(assess_context(context, rules, now=NOW)['recommendation'], 'PROPOSE_GIT_UPDATE')
        context['evidence']['approval_record']['value']['valid_until'] = (NOW - timedelta(seconds=1)).isoformat()
        self.assertEqual(assess_context(context, rules, now=NOW)['recommendation'], 'REVIEW_REQUIRED')

    def test_unsupported_attribute_requires_review(self):
        context = read('contexts/S03.json')
        context['drift_report']['drift'][0]['attribute'] = 'addresses'
        decision = assess_context(context, policy(), now=NOW, allow_simulated=True)
        self.assertEqual(decision['recommendation'], 'REVIEW_REQUIRED')


class OllamaTests(unittest.TestCase):
    def test_invalid_model_response_still_records_token_usage(self):
        client = OllamaClassifier()
        response = {'done': True, 'message': {'content': 'invalid JSON'},
                    'prompt_eval_count': 100, 'eval_count': 20}
        with patch.object(client, '_request', return_value=response):
            with self.assertRaises(ModelError) as raised:
                client.classify(read('contexts/S05.json'), policy())
        self.assertEqual(raised.exception.audit['tokens'], {'input': 100, 'output': 20})

    def test_adapter_posts_structured_json_and_retains_raw_output(self):
        context = read('contexts/S05.json')
        reply = {'done': True, 'message': {'content': json.dumps(candidate('S05'))},
                 'prompt_eval_count': 20, 'eval_count': 10}
        response = io.BytesIO(json.dumps(reply).encode())
        with patch('drift_detection.remediation.urlopen', return_value=response) as transport:
            result = OllamaClassifier().classify(context, policy())
        request = transport.call_args.args[0]
        payload = json.loads(request.data)
        self.assertEqual(request.full_url, 'http://127.0.0.1:11434/api/chat')
        self.assertIs(payload['stream'], False)
        self.assertIn('classification', payload['format']['properties'])
        self.assertEqual(payload['format']['properties']['scenario_id']['const'], context['scenario_id'])
        self.assertEqual(payload['format']['properties']['drift_id']['const'], context['drift_id'])
        self.assertEqual(payload['format']['properties']['evidence_refs']['items']['enum'],
                         sorted(context['evidence']))
        self.assertNotIn('$defs', payload['format'])
        self.assertNotIn('tools', payload)
        self.assertEqual(payload['options']['temperature'], 0)
        self.assertEqual(result['tokens'], {'input': 20, 'output': 10})
        self.assertEqual(result['response'], reply)
        self.assertGreaterEqual(result['recommendation']['decision_time_ms'], 0)

    def test_invalid_incomplete_forged_and_timeout_outputs_fail_closed(self):
        variants = [
            {'done': True, 'message': {'content': 'not JSON'}},
            {'done': False, 'message': {'content': json.dumps(candidate('S05'))}},
            {'done': True, 'done_reason': 'length', 'message': {'content': json.dumps(candidate('S05'))}},
            {'done': True, 'message': {'content': json.dumps({**candidate('S05'), 'evidence_refs': ['invented']})}},
            {'done': True, 'message': {'content': json.dumps(candidate('S05'))}, 'eval_count': -1},
        ]
        for response in variants:
            with self.subTest(response=response):
                client = OllamaClassifier()
                with patch.object(client, '_request', return_value=response):
                    with self.assertRaises(ModelError) as raised:
                        client.classify(read('contexts/S05.json'), policy())
                self.assertIn('response', raised.exception.audit)
        client = OllamaClassifier()
        with patch.object(client, '_request', side_effect=URLError('offline')):
            with self.assertRaises(ModelError):
                client.classify(read('contexts/S05.json'), policy())

    def test_preflight_checks_installed_model(self):
        client = OllamaClassifier()
        with patch.object(client, '_request', return_value={'models': []}):
            with self.assertRaises(ModelError):
                client.preflight()
        with patch.object(client, '_request', side_effect=[{'models': [{'name': 'mistral:7b', 'digest': 'sha256:test'}]}, {'version': 'test-version'}]):
            metadata = client.preflight()
            self.assertEqual(metadata['digest'], 'sha256:test')
            self.assertEqual(metadata['ollama_version'], 'test-version')


class PipelineTests(unittest.TestCase):
    def test_unchanged_configuration_does_not_call_model(self):
        class UnexpectedCall:
            def classify(self, context, policy):
                raise AssertionError('model must not be called without drift')
        result = run_pipeline(read('baseline.json'), read('observed.json'), policy(), UnexpectedCall(),
            scenario_id='unchanged', device='r1', evidence={}, allow_simulated=True, now=NOW)
        self.assertEqual(result['status'], 'NO_DRIFT')
        self.assertEqual(result['proposal']['action'], 'NO_ACTION')
        self.assertTrue(result['model']['skipped'])

    def run_case(self, sid, classifier=None):
        return run_pipeline(read('baseline.json'), observation(sid), policy(), classifier or RuleClassifier(),
            scenario_id=sid, device='r1', evidence=read('contexts/' + sid + '.json')['evidence'],
            baseline_text=json.dumps(read('baseline.json'), indent=2) + '\n',
            baseline_path='baseline.json', allow_simulated=True, now=NOW)

    def test_emergency_git_patch_applies_to_exact_source(self):
        result = self.run_case('S05')
        self.assertEqual(result['proposal']['patch_format'], 'git_unified_diff')
        self.assertEqual(result['proposal']['commands_preview'], [])
        updated = result['proposal']['updated_baseline']
        self.assertEqual(updated['routers']['r1']['static_routes'][0]['next_hop'], '10.0.13.2')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'baseline.json').write_text(json.dumps(read('baseline.json'), indent=2) + '\n')
            (path / 'change.patch').write_text(result['proposal']['patch'])
            checked = subprocess.run(['git', 'apply', '--check', str(path / 'change.patch')],
                cwd=path, text=True, capture_output=True)
            self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_mtu_revert_uses_fixed_argv_and_no_execution(self):
        result = self.run_case('S03')
        self.assertEqual(result['proposal']['commands_preview'], [['ip', 'link', 'set', 'dev', 'eth1', 'mtu', '9500']])
        self.assertEqual(result['proposal']['target_configuration']['interfaces']['eth1']['mtu'], 9500)
        self.assertEqual(result['mode'], 'dry_run')
        self.assertIsNone(result['reconciliation_time_ms'])

    def test_unknown_and_unsafe_recommendations_emit_no_patch(self):
        for sid in ('S04', 'S06', 'S07'):
            with self.subTest(sid=sid):
                result = self.run_case(sid)
                self.assertEqual(result['proposal']['patch'], '')
                self.assertEqual(result['proposal']['commands_preview'], [])

    def test_model_failure_is_logged_and_becomes_review(self):
        class Broken:
            def classify(self, context, rules):
                raise ModelError('timeout', {'backend': 'ollama', 'response': None})
        result = self.run_case('S05', Broken())
        self.assertEqual(result['error'], 'timeout')
        self.assertEqual(result['validation']['recommendation']['classification'], 'UNCERTAIN')
        self.assertEqual(result['proposal']['patch'], '')

    def test_proposal_rejects_snapshot_context_mismatch(self):
        result = self.run_case('S05')
        with self.assertRaisesRegex(ValueError, 'snapshot'):
            build_proposal(result['context'], result['validation'], read('baseline.json'), observation('S03'))

    def test_git_patch_rejects_changed_source_and_path_traversal(self):
        result = self.run_case('S05')
        for source, path in [('routers: {}\n', 'baseline.yml'),
                             (json.dumps(read('baseline.json')), '../outside.yml')]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                build_proposal(result['context'], result['validation'], read('baseline.json'), observation('S05'),
                    baseline_text=source, baseline_path=path)

    def test_context_has_no_ground_truth_labels(self):
        result = self.run_case('S05')
        self.assertNotIn('expected_recommendation', result['context'])
        self.assertNotIn('classification', result['context'])
        self.assertIn('network_relationships', result['context']['evidence'])

if __name__ == '__main__':
    unittest.main()
