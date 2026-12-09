from copy import deepcopy
import io
import json
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from drift_detection.cli import main
from drift_detection.collector import DockerExecRunner
from drift_detection.graph import intended_state
from drift_detection.decision import RuleClassifier
from drift_detection.evaluation.fixture_replay import replay_fixtures, replay_decisions
from drift_detection.evaluation.metrics import summarize
from drift_detection.lab.batch import run_lab_batch
from drift_detection.lab.bgp_path import _bgp_snapshot_summary, _selected_bgp_peer
from drift_detection.lab.smoke import run_smoke
from drift_detection.lab.temporary_route import run_with_temporary_route
from drift_detection.decision.engine import ModelError

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures'


def read(name):
    return json.loads((FIXTURES / name).read_text())


def policy():
    return yaml.safe_load((ROOT / 'tests/fixtures/policy.yml').read_text())


class ReplayTests(unittest.TestCase):
    def test_decision_only_replay_keeps_ground_truth_out_of_classifier(self):
        class RecordingClassifier(RuleClassifier):
            def classify(self, context, rules):
                self.assert_no_truth(context)
                return super().classify(context, rules)

            def assert_no_truth(self, context):
                if 'expected_recommendation' in json.dumps(context) or 'ground_truth' in json.dumps(context):
                    raise AssertionError('ground truth leaked into classifier')

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'decisions'
            summary = replay_decisions(FIXTURES, policy(), RecordingClassifier(), output, repetitions=1)
            self.assertEqual(summary['mode'], 'decision_only')
            self.assertEqual(summary['metrics']['raw']['support'], 6)
            self.assertEqual(summary['metrics']['validated']['support'], 6)
            self.assertEqual(summary['error_count'], 0)
            self.assertEqual(summary['incomplete_scenarios'], 0)
            self.assertEqual(len(output.joinpath('runs.jsonl').read_text().splitlines()), 6)
            self.assertEqual(len(output.joinpath('results.csv').read_text().splitlines()), 7)

    def test_lab_inventory_contains_ground_truth_and_four_change_types(self):
        data = json.loads((ROOT / 'research/scenarios/lab-scenarios.json').read_text())
        self.assertEqual({row['scenario_id'] for row in data}, {f'S{i:02}' for i in range(40)})
        self.assertTrue(all(set(row['ground_truth']) == {'configuration_drift', 'classification', 'recommendation'} for row in data))
        self.assertTrue({'replace_static_route', 'set_bgp_preference', 'set_mtu', 'replace_bgp_acl'}
                        <= {row['operation'] for row in data})

    def test_classifier_invocation_does_not_depend_on_ground_truth(self):
        class RecordingClassifier(RuleClassifier):
            def __init__(self):
                self.calls = []

            def classify(self, context, policy):
                self.calls.append(context['scenario_id'])
                return super().classify(context, policy)

        with tempfile.TemporaryDirectory() as directory:
            fixtures = Path(directory) / 'fixtures'
            shutil.copytree(FIXTURES, fixtures)
            truth_path = fixtures / 'ground_truth.json'
            truth = json.loads(truth_path.read_text())
            next(row for row in truth if row['scenario_id'] == 'S05')['expected_recommendation'] = None
            truth_path.write_text(json.dumps(truth))
            classifier = RecordingClassifier()
            replay_fixtures(fixtures, policy(), classifier, Path(directory) / 'results', repetitions=1)
            self.assertIn('S05', classifier.calls)

    def test_bgp_snapshot_does_not_invent_validity(self):
        summary = _bgp_snapshot_summary({'routes': {'192.0.2.0/24': [{'peerId': '10.0.0.1', 'locPrf': 200}]}})
        self.assertIsNone(summary['paths'][0]['valid'])
        self.assertIsNone(summary['paths'][0]['bestpath'])
        self.assertEqual(_bgp_snapshot_summary({})['status'], 'unknown')
        self.assertEqual(_selected_bgp_peer({'paths': [{'valid': True, 'bestpath': {'overall': True},
                                                        'peer': {'peerId': '10.0.0.2'}}]}), '10.0.0.2')
        self.assertIsNone(_selected_bgp_peer({'paths': [{'bestpath': {'overall': True}, 'peer': {'peerId': '10.0.0.2'}}]}))

    def test_repeated_replay_writes_rows_and_labels_simulation(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'results'
            result = replay_fixtures(FIXTURES, policy(), RuleClassifier(), output, repetitions=2)
            self.assertIs(result['simulated'], True)
            self.assertEqual(result['scenario_count'], 8)
            runs = [json.loads(line) for line in (output / 'runs.jsonl').read_text().splitlines()]
            self.assertEqual(len(runs), 16)
            self.assertTrue(all(item['row']['report_matches_truth'] for item in runs))
            self.assertEqual(result['metrics']['text_diff']['fp'], 2)
            self.assertEqual(result['metrics']['graph_rules']['runs'], 16)
            self.assertEqual(len((output / 'results.csv').read_text().splitlines()), 49)
            with self.assertRaises(FileExistsError):
                replay_fixtures(FIXTURES, policy(), RuleClassifier(), output)

    def test_zero_denominators_are_not_success(self):
        rows = [{'method': 'test', 'expected_drift': False, 'detected': False,
                 'expected_action': None, 'error': None}]
        metrics = summarize(rows)['test']
        self.assertIsNone(metrics['precision'])
        self.assertIsNone(metrics['recall'])
        self.assertIsNone(metrics['f1'])

    def test_classification_macro_f1_reports_support_and_missing_prediction(self):
        rows = [
            {'method': 'graph_rules', 'expected_drift': True, 'detected': True,
             'expected_action': 'PROPOSE_REVERT', 'expected_classification': 'POLICY_VIOLATION',
             'action': 'PROPOSE_REVERT', 'classification': 'POLICY_VIOLATION', 'report_matches_truth': True, 'error': None},
            {'method': 'graph_rules', 'expected_drift': True, 'detected': True,
             'expected_action': 'REVIEW_REQUIRED', 'expected_classification': 'UNCERTAIN',
             'action': 'REVIEW_REQUIRED', 'classification': None, 'report_matches_truth': True, 'error': None},
        ]
        metrics = summarize(rows)['graph_rules']
        self.assertEqual(metrics['decision_support'], 2)
        self.assertEqual(metrics['classification_macro_f1'], 0.5)

    def test_cli_analyze_and_mutation_opt_in(self):
        with patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(main(['analyze', '--baseline', str(FIXTURES / 'baseline.json'),
                                   '--observed', str(FIXTURES / 'observed.json')]), 0)
        with tempfile.TemporaryDirectory() as directory, patch('sys.stderr', new_callable=io.StringIO) as stderr:
            self.assertEqual(main(['smoke', '--output', str(Path(directory) / 'run')]), 2)
            self.assertIn('--apply-scenario', stderr.getvalue())
            self.assertFalse((Path(directory) / 'run').exists())

    def test_cli_analyze_accepts_acl_flows_and_rejects_invalid_input(self):
        with tempfile.TemporaryDirectory() as directory:
            flows = Path(directory) / 'flows.json'
            flows.write_text(json.dumps([{'device': 'r1', 'acl': 'missing', 'source': '10.0.0.1'}]))
            with patch('sys.stdout', new_callable=io.StringIO) as output:
                self.assertEqual(main(['analyze', '--baseline', str(FIXTURES / 'baseline.json'),
                    '--observed', str(FIXTURES / 'observed.json'), '--acl-test-flows', str(flows)]), 0)
                self.assertEqual(json.loads(output.getvalue())['acl_test_flows'][0]['observed']['result'], 'unknown')
            flows.write_text('{}')
            with patch('sys.stderr', new_callable=io.StringIO):
                self.assertEqual(main(['analyze', '--baseline', str(FIXTURES / 'baseline.json'),
                    '--observed', str(FIXTURES / 'observed.json'), '--acl-test-flows', str(flows)]), 2)


class FakeLab:
    def __init__(self, baseline):
        self.state = intended_state(baseline)
        self.mutations = []
        self.fail_inject = False
        self.fail_cleanup = False
        self.reject_ownership = False
        self.clsact = False
        self.neighbor_learned = True

    def verify_lab(self, routers, lab_name):
        if self.reject_ownership:
            raise ValueError('wrong container owner')
        return [{'name': 'clab-' + lab_name + '-' + router, 'image': 'fixture'} for router in routers]

    def run(self, router, command):
        config = self.state['routers'][router]['configuration']
        if command[:4] == ['ip', 'link', 'set', 'dev']:
            config['interfaces'][command[4]]['mtu'] = int(command[6])
            self.mutations.append(command)
            if self.fail_inject and int(command[6]) == 9000:
                raise subprocess.TimeoutExpired('ip', 45)
            return ''
        if command[0] == 'ping':
            self.neighbor_learned = True
            if router == 'r2' and self.state['routers']['r1']['configuration'].get('traffic_acls'):
                return '3 packets transmitted, 0 received, 100% packet loss\n'
            return '3 packets transmitted, 3 received, 0% packet loss\n'
        if command[:3] == ['ip', 'neigh', 'flush']:
            self.neighbor_learned = False
            return ''
        if command[:3] == ['ip', 'neigh', 'show']:
            return command[-1] + ' lladdr 02:00:00:00:00:01 REACHABLE\n' if self.neighbor_learned else ''
        if command[:4] == ['tc', '-j', 'filter', 'show']:
            rows = []
            for rule in config.get('traffic_acls', []):
                rows.append({'protocol': 'ip', 'pref': rule['priority'], 'kind': 'flower', 'chain': 0,
                    'options': {'keys': {'eth_type': 'ipv4', 'ip_proto': 'icmp',
                                         'src_ip': rule['source'], 'dst_ip': rule['destination']},
                                'actions': [{'kind': 'gact', 'control_action': {'type': 'drop'}}]}})
            return json.dumps(rows)
        if command[:4] == ['tc', '-j', 'qdisc', 'show']:
            return json.dumps([{'kind': 'clsact'}] if self.clsact else [{'kind': 'noqueue'}])
        if command[:3] == ['tc', 'qdisc', 'add']:
            self.clsact = True
            if self.fail_inject:
                raise subprocess.TimeoutExpired('tc', 45)
            return ''
        if command[:3] == ['tc', 'qdisc', 'del']:
            self.clsact = False
            config['traffic_acls'] = []
            return ''
        if command[:3] == ['tc', 'filter', 'add']:
            config['traffic_acls'] = [{'interface': command[4], 'priority': int(command[9]),
                'source': command[12], 'destination': command[14], 'protocol': 'icmp', 'action': 'drop'}]
            return ''
        if len(command) == 9 and command[4].startswith('route-map '):
            policies = config['routing_policies']
            policies[:] = [command[6] if line.startswith('set local-preference ') else line for line in policies]
            self.mutations.append(command)
            if self.fail_inject and command[6] == 'set local-preference 200':
                raise subprocess.TimeoutExpired('vtysh', 45)
            return ''
        if len(command) == 9 and command[4].startswith('no access-list '):
            old, new = command[4][3:], command[6]
            config['access_lists'] = [item for item in config['access_lists'] if item != old]
            config['access_lists'].append(new)
            self.mutations.append(command)
            return ''
        if len(command) == 9 and (command[4].startswith('ip route ') or command[4].startswith('no ip route ')):
            for line in (command[4], command[6]):
                self.run(router, ['vtysh', '-c', 'configure terminal', '-c', line, '-c', 'end'])
            return ''
        if command[-1] == 'end':
            line = command[4]
            self.mutations.append(line)
            removing = line.startswith('no ')
            if removing and self.fail_cleanup:
                raise RuntimeError('cleanup blocked')
            parts = line.removeprefix('no ').split()
            route = {'prefix': parts[2], 'next_hop': parts[3], 'distance': int(parts[4])}
            if removing:
                config['static_routes'] = [item for item in config['static_routes'] if item != route]
            else:
                if route not in config['static_routes']:
                    config['static_routes'].append(route)
                if self.fail_inject:
                    raise subprocess.TimeoutExpired('vtysh', 45)
            return ''
        if command[-1] == 'show interface json':
            return json.dumps({name: {'administrativeStatus': 'up' if data['admin_up'] else 'down',
                'operationalStatus': 'up', 'mtu': data['mtu'],
                'ipAddresses': [{'address': address} for address in data['addresses']]}
                for name, data in config['interfaces'].items()})
        if command[-1] == 'show ip route json':
            return '{}'
        if command[-1] == 'show bgp ipv4 unicast json':
            return '{}'
        if command[-1] == 'clear bgp ipv4 unicast * soft in':
            return ''
        if command[-1] == 'show running-config':
            ospf = config['ospf']
            lines = [f"ip route {route['prefix']} {route['next_hop']} {route['distance']}" for route in config['static_routes']]
            lines += config.get('access_lists', [])
            policies = config.get('routing_policies', [])
            route_map = next((item for item in policies if item.startswith('route-map ')), None)
            lines += ([route_map, *(' ' + item for item in policies if item != route_map)]
                      if route_map else policies)
            bgp = config.get('bgp', [])
            bgp_header = next((item for item in bgp if item.startswith('router bgp ')), None)
            lines += ([bgp_header, *(' ' + item for item in bgp if item != bgp_header)]
                      if bgp_header else bgp)
            lines += ['router ospf', ' ospf router-id ' + ospf['router_id']]
            lines += [' passive-interface ' + name for name in ospf['passive_interfaces']]
            lines += [' network ' + item['prefix'] + ' area ' + item['area'] for item in ospf['networks']]
            return '\n'.join(lines)
        raise AssertionError(command)


class SmokeModel:
    def preflight(self):
        return {'model': 'test-double', 'digest': 'fixture'}

    def classify(self, context, policy):
        decision = {key: context[key] for key in ('schema_version', 'scenario_id', 'drift_id', 'device', 'policy_id')}
        decision.update(classification='POLICY_VIOLATION', recommendation='PROPOSE_REVERT',
            reason='Static route is outside intent; restoration verified.',
            evidence_refs=list(context['evidence']), decision_time_ms=None)
        return {'backend': 'test-double', 'recommendation': decision}


class UncertainModel(SmokeModel):
    def classify(self, context, policy):
        result = super().classify(context, policy)
        result['recommendation'].update(classification='UNCERTAIN', recommendation='REVIEW_REQUIRED',
                                        reason='ACL policy evidence is unavailable.', evidence_refs=[])
        return result


class SmokeTests(unittest.TestCase):
    def setUp(self):
        self.baseline_text = (ROOT / 'intent/ring-6-baseline.yml').read_text()
        self.baseline = yaml.safe_load(self.baseline_text)
        self.rules = yaml.safe_load((ROOT / 'research/policies/policy-ring-6.yml').read_text())
        self.scenario = json.loads((ROOT / 'research/scenarios/smoke/static-route-add.json').read_text())
        self.lab = FakeLab(self.baseline)

    def test_two_full_runs_restore_exact_configuration(self):
        initial = deepcopy(self.lab.state)
        with tempfile.TemporaryDirectory() as directory:
            manifest = run_smoke(self.baseline, self.baseline_text, self.rules, self.scenario,
                self.lab, SmokeModel(), Path(directory) / 'run')
            self.assertTrue(manifest['passed'])
            self.assertTrue(manifest['consistent'])
            self.assertEqual(len(self.lab.mutations), 4)
            self.assertTrue(all(row['restored'] for row in manifest['runs']))
            self.assertEqual(manifest['packet_loss_summary'], {
                phase: {'samples': 2, 'transmitted': 6, 'received': 6,
                        'packet_loss_percent': 0.0}
                for phase in ('before', 'injected', 'restored')
            })
            run_dir = Path(directory) / 'run' / 'run-1'
            decision = json.loads((run_dir / 'decision.json').read_text())
            observed = json.loads((run_dir / 'observed.json').read_text())
            probe = json.loads((run_dir / 'probe-restored.json').read_text())
            self.assertEqual(decision['context']['evidence']['actual_next_hop']['observed_at'], observed['collected_at'])
            self.assertEqual(decision['context']['evidence']['restore_connectivity_verified']['observed_at'], probe['observed_at'])
        self.assertEqual(self.lab.state, initial)

    def test_no_change_produces_no_drift_without_modifying_lab_or_calling_model(self):
        scenario = json.loads((ROOT / 'research/scenarios/smoke/no-change.json').read_text())
        initial = deepcopy(self.lab.state)
        with tempfile.TemporaryDirectory() as directory:
            result = run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                               self.lab, None, Path(directory) / 'run')
            self.assertTrue(result['passed'])
            self.assertTrue(all(row['recommendation'] == 'NO_ACTION' for row in result['runs']))
            self.assertEqual(self.lab.mutations, [])
        self.assertEqual(self.lab.state, initial)

    def test_full_batch_rejects_incomplete_inventory_before_lab_access(self):
        scenarios = json.loads((ROOT / 'research/scenarios/lab-scenarios.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'exactly S00 through S39'):
                run_lab_batch(scenarios[:-1], [], None, Path(directory) / 'run')
            self.assertFalse((Path(directory) / 'run').exists())

    def test_batch_records_all_methods_without_treating_wrong_decision_as_execution_error(self):
        scenarios = json.loads((ROOT / 'research/scenarios/lab-scenarios.json').read_text())
        topology = {'baseline': self.baseline, 'baseline_text': self.baseline_text,
                    'baseline_path': 'intent/ring-6-baseline.yml', 'runner': self.lab, 'policy': self.rules}
        other = {**topology, 'policy': {**self.rules, 'lab_name': 'other-lab'}}
        def fake_run(*args, **kwargs):
            return {'passed': False, 'runs': [{'repetition': 1, 'restored': True,
                'injection_verified': True, 'detected': True, 'classification': 'UNCERTAIN',
                'recommendation': 'REVIEW_REQUIRED', 'baselines': {
                    'text_diff': {'detected': True, 'action': 'PROPOSE_REVERT'},
                    'blind_gitops': {'detected': True, 'action': 'PROPOSE_REVERT'}}}]}
        with tempfile.TemporaryDirectory() as directory, \
                patch('drift_detection.lab.smoke.run_smoke', side_effect=fake_run), \
                patch('drift_detection.lab.temporary_route.run_with_temporary_route', side_effect=fake_run):
            result = run_lab_batch(scenarios, [topology, other], SmokeModel(), Path(directory) / 'run', repetitions=1)
            self.assertEqual(result['status'], 'completed')
            self.assertEqual(len(result['runs']), 80)
            self.assertEqual(len((Path(directory) / 'run' / 'results.csv').read_text().splitlines()), 241)

    def test_frr_acl_replacement_restores_baseline(self):
        scenario = {'scenario_id': 'S34', 'operation': 'replace_bgp_acl', 'device': 'r1',
                    'acl_name': 'BGP-LOOPBACK-ACL', 'action': 'deny',
                    'prefix': '10.255.0.0/24', 'probe_target': '10.0.12.2'}
        initial = deepcopy(self.lab.state)
        with tempfile.TemporaryDirectory() as directory:
            result = run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                               self.lab, UncertainModel(), Path(directory) / 'run')
            self.assertTrue(result['passed'])
            self.assertTrue(all(row['restored'] for row in result['runs']))
        self.assertEqual(self.lab.state, initial)

    def test_replace_and_remove_baseline_route_restore_it(self):
        baseline = deepcopy(self.baseline)
        baseline['routers']['r1']['static_routes'] = [
            {'prefix': '203.0.113.0/24', 'next_hop': '10.0.12.2', 'distance': 1}]
        for operation in ('replace_static_route', 'remove_static_route'):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                lab = FakeLab(baseline)
                scenario = {'scenario_id': 'route-case', 'device': 'r1', 'operation': operation,
                            'prefix': '203.0.113.0/24', 'probe_target': '10.0.12.2',
                            'next_hop': '10.0.61.1', 'distance': 1}
                result = run_smoke(baseline, yaml.safe_dump(baseline), self.rules, scenario,
                                   lab, SmokeModel(), Path(directory) / 'run', repetitions=1)
                self.assertTrue(result['passed'])
                self.assertEqual(lab.state['routers']['r1']['configuration']['static_routes'],
                                 baseline['routers']['r1']['static_routes'])

    def test_temporary_route_setup_is_removed_after_case(self):
        scenario = {'scenario_id': 'route-case', 'device': 'r1', 'operation': 'replace_static_route',
                    'prefix': '203.0.113.0/24', 'probe_target': '10.0.12.2',
                    'next_hop': '10.0.61.1', 'distance': 1,
                    'baseline_route': {'prefix': '203.0.113.0/24', 'next_hop': '10.0.12.2', 'distance': 1}}
        initial = deepcopy(self.lab.state)
        with tempfile.TemporaryDirectory() as directory:
            result = run_with_temporary_route(self.baseline, self.rules, scenario, self.lab, SmokeModel(),
                                              Path(directory) / 'run', repetitions=1)
            self.assertTrue(result['passed'])
            self.assertTrue(json.loads((Path(directory) / 'run' / 'setup.json').read_text())['restored'])
        self.assertEqual(self.lab.state, initial)

    def test_mapped_scenarios_run_and_restore_in_both_lab_topologies(self):
        scenarios = json.loads((ROOT / 'research/scenarios/lab-scenarios.json').read_text())
        for baseline_file, policy_file in [('intent/ring-6-baseline.yml', 'research/policies/policy-ring-6.yml'),
                                           ('intent/ring-6-plus-r1-r4-baseline.yml', 'research/policies/policy-ring-6-plus-r1-r4.yml')]:
            text = (ROOT / baseline_file).read_text()
            baseline = yaml.safe_load(text)
            policy = yaml.safe_load((ROOT / policy_file).read_text())
            for scenario in scenarios:
                with self.subTest(topology=baseline_file, scenario=scenario['scenario_id']):
                    lab = FakeLab(baseline)
                    with tempfile.TemporaryDirectory() as directory:
                        model = UncertainModel() if scenario['operation'] == 'replace_bgp_acl' else SmokeModel()
                        if 'baseline_route' in scenario:
                            result = run_with_temporary_route(baseline, policy, scenario, lab, model,
                                                              Path(directory) / 'run', repetitions=1)
                        else:
                            result = run_smoke(baseline, text, policy, scenario, lab, model,
                                               Path(directory) / 'run', repetitions=1)
                        self.assertTrue(result['runs'][0]['restored'])
                        if scenario['scenario_id'] == 'S05':
                            self.assertFalse(result['runs'][0]['ground_truth_match'])
                            self.assertEqual(result['runs'][0]['recommendation'], 'REVIEW_REQUIRED')
                        else:
                            self.assertTrue(result['runs'][0]['ground_truth_match'])

    def test_mtu_smoke_restores_and_verifies_two_runs(self):
        initial = deepcopy(self.lab.state)
        scenario = json.loads((ROOT / 'research/scenarios/smoke/mtu-lower.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            result = run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                               self.lab, SmokeModel(), Path(directory) / 'run')
            self.assertTrue(result['passed'])
            self.assertTrue(all(row['restored'] for row in result['runs']))
        self.assertEqual(self.lab.state, initial)

    def test_lab_rules_classifier_accepts_current_probe_evidence(self):
        scenario = json.loads((ROOT / 'research/scenarios/smoke/mtu-lower.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            result = run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                               self.lab, RuleClassifier(), Path(directory) / 'run', repetitions=1)
            self.assertTrue(result['passed'])
            self.assertEqual(result['runs'][0]['recommendation'], 'PROPOSE_REVERT')

    def test_mtu_partial_injection_is_restored(self):
        self.lab.fail_inject = True
        initial = deepcopy(self.lab.state)
        scenario = json.loads((ROOT / 'research/scenarios/smoke/mtu-lower.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'run'
            with self.assertRaises(subprocess.TimeoutExpired):
                run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                          self.lab, SmokeModel(), output)
            self.assertTrue(json.loads((output / 'manifest.json').read_text())['runs'][0]['restored'])
        self.assertEqual(self.lab.state, initial)

    def test_bgp_smoke_restores_and_verifies_two_runs(self):
        initial = deepcopy(self.lab.state)
        scenario = json.loads((ROOT / 'research/scenarios/smoke/bgp-preference-change.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            result = run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                               self.lab, SmokeModel(), Path(directory) / 'run')
            self.assertTrue(result['passed'])
        self.assertEqual(self.lab.state, initial)

    def test_bgp_partial_injection_is_restored(self):
        self.lab.fail_inject = True
        initial = deepcopy(self.lab.state)
        scenario = json.loads((ROOT / 'research/scenarios/smoke/bgp-preference-change.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'run'
            with self.assertRaises(subprocess.TimeoutExpired):
                run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                          self.lab, SmokeModel(), output)
            self.assertTrue(json.loads((output / 'manifest.json').read_text())['runs'][0]['restored'])
        self.assertEqual(self.lab.state, initial)

    def test_traffic_acl_smoke_and_failed_qdisc_restore(self):
        scenario = json.loads((ROOT / 'research/scenarios/smoke/traffic-acl-drop.json').read_text())
        for fail in (False, True):
            lab = FakeLab(self.baseline)
            lab.fail_inject = fail
            initial = deepcopy(lab.state)
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / 'run'
                if fail:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                                  lab, SmokeModel(), output)
                    self.assertTrue(json.loads((output / 'manifest.json').read_text())['runs'][0]['restored'])
                else:
                    manifest = run_smoke(self.baseline, self.baseline_text, self.rules, scenario,
                                         lab, SmokeModel(), output)
                    self.assertTrue(manifest['passed'])
                self.assertFalse(lab.clsact)
                self.assertEqual(lab.state, initial)

    def test_partially_applied_injection_is_restored_after_timeout(self):
        self.lab.fail_inject = True
        initial = deepcopy(self.lab.state)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'run'
            with self.assertRaises(subprocess.TimeoutExpired):
                run_smoke(self.baseline, self.baseline_text, self.rules, self.scenario,
                    self.lab, SmokeModel(), output)
            manifest = json.loads((output / 'manifest.json').read_text())
            self.assertTrue(manifest['runs'][0]['restored'])
            self.assertIn('injection_error', manifest['runs'][0])
            self.assertFalse(manifest['passed'])
            self.assertEqual(manifest['packet_loss_summary']['before']['packet_loss_percent'], 0.0)
            self.assertEqual(manifest['packet_loss_summary']['injected']['samples'], 0)
            self.assertEqual(manifest['packet_loss_summary']['restored']['packet_loss_percent'], 0.0)
        self.assertEqual(self.lab.state, initial)

    def test_cleanup_failure_is_visible_with_recovery_artifact(self):
        self.lab.fail_cleanup = True
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'run'
            with self.assertRaisesRegex(RuntimeError, 'cleanup blocked'):
                run_smoke(self.baseline, self.baseline_text, self.rules, self.scenario,
                    self.lab, SmokeModel(), output)
            manifest = json.loads((output / 'manifest.json').read_text())
            self.assertFalse(manifest['runs'][0]['restored'])
            recovery = json.loads((output / 'run-1/recovery.json').read_text())
            self.assertIn('no ip route', recovery['commands'][0][4])

    def test_dirty_lab_or_wrong_owner_is_never_mutated(self):
        for problem in ('drift', 'ownership'):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as directory:
                lab = FakeLab(self.baseline)
                if problem == 'drift':
                    lab.state['routers']['r1']['configuration']['interfaces']['eth1']['mtu'] = 9000
                else:
                    lab.reject_ownership = True
                with self.assertRaises(ValueError):
                    run_smoke(self.baseline, self.baseline_text, self.rules, self.scenario,
                        lab, SmokeModel(), Path(directory) / 'run')
                self.assertEqual(lab.mutations, [])

    def test_model_preflight_failure_does_not_mutate_lab(self):
        model = SmokeModel()
        with tempfile.TemporaryDirectory() as directory, patch.object(model, 'preflight', side_effect=ModelError('offline')):
            with self.assertRaises(ModelError):
                run_smoke(self.baseline, self.baseline_text, self.rules, self.scenario,
                    self.lab, model, Path(directory) / 'run')
        self.assertEqual(self.lab.mutations, [])


class DockerOwnershipTests(unittest.TestCase):
    def test_container_ownership_and_running_state_are_enforced(self):
        runner = DockerExecRunner()
        valid = {'Name': '/clab-drift-detection-tubes-r1', 'Image': 'sha256:fixture',
            'Config': {'Image': 'frr:fixture', 'Labels': {'containerlab': 'drift-detection-tubes'}},
            'State': {'Running': True}}
        with patch('drift_detection.collector.subprocess.run',
                   return_value=SimpleNamespace(stdout=json.dumps([valid]))) as invoke:
            self.assertEqual(runner.verify_lab(['r1'], 'drift-detection-tubes')[0]['image_id'], 'sha256:fixture')
            self.assertEqual(invoke.call_args.args[0][-2:], ['inspect', 'clab-drift-detection-tubes-r1'])
        for kind in ('name', 'owner', 'stopped'):
            with self.subTest(kind=kind):
                invalid = deepcopy(valid)
                if kind == 'name':
                    invalid['Name'] = '/unrelated-container'
                elif kind == 'owner':
                    invalid['Config']['Labels']['containerlab'] = 'another-lab'
                else:
                    invalid['State']['Running'] = False
                with patch('drift_detection.collector.subprocess.run',
                           return_value=SimpleNamespace(stdout=json.dumps([invalid]))):
                    with self.assertRaises(ValueError):
                        runner.verify_lab(['r1'], 'drift-detection-tubes')

if __name__ == '__main__':
    unittest.main()
