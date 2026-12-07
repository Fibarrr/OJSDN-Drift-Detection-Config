from copy import deepcopy
import io
import json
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
from drift_detection.experiments import RuleClassifier, replay_fixtures, summarize, run_smoke
from drift_detection.remediation import ModelError

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures'


def read(name):
    return json.loads((FIXTURES / name).read_text())


def policy():
    return yaml.safe_load((ROOT / 'tests/fixtures/policy.yml').read_text())


class ReplayTests(unittest.TestCase):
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

    def test_cli_analyze_and_mutation_opt_in(self):
        with patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(main(['analyze', '--baseline', str(FIXTURES / 'baseline.json'),
                                   '--observed', str(FIXTURES / 'observed.json')]), 0)
        with tempfile.TemporaryDirectory() as directory, patch('sys.stderr', new_callable=io.StringIO) as stderr:
            self.assertEqual(main(['smoke', '--output', str(Path(directory) / 'run')]), 2)
            self.assertIn('--apply-scenario', stderr.getvalue())
            self.assertFalse((Path(directory) / 'run').exists())


class FakeLab:
    def __init__(self, baseline):
        self.state = intended_state(baseline)
        self.mutations = []
        self.fail_inject = False
        self.fail_cleanup = False
        self.reject_ownership = False

    def verify_lab(self, routers, lab_name):
        if self.reject_ownership:
            raise ValueError('wrong container owner')
        return [{'name': 'clab-' + lab_name + '-' + router, 'image': 'fixture'} for router in routers]

    def run(self, router, command):
        config = self.state['routers'][router]['configuration']
        if command[0] == 'ping':
            return '3 packets transmitted, 3 received, 0% packet loss\n'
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


class SmokeTests(unittest.TestCase):
    def setUp(self):
        self.baseline_text = (ROOT / 'intent/baseline.yml').read_text()
        self.baseline = yaml.safe_load(self.baseline_text)
        self.rules = yaml.safe_load((ROOT / 'experiments/policy.yml').read_text())
        self.scenario = json.loads((ROOT / 'experiments/static-route-add.json').read_text())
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
        self.assertEqual(self.lab.state, initial)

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
