import json
import os
import unittest
from unittest.mock import patch

from drift_detection.collector import DockerExecRunner, collect_router, collect_live_state


class DockerExecRunnerTests(unittest.TestCase):
    def test_parallel_collection_is_ordered_and_propagates_failures(self):
        with patch('drift_detection.collector.collect_router', side_effect=lambda router, runner, acls: {'router': router}):
            state = collect_live_state(['r2', 'r1'], object(), collected_at='2026-01-01T00:00:00Z')
        self.assertEqual(list(state['routers']), ['r1', 'r2'])
        def collect(router, runner, acls):
            if router == 'r2':
                raise ValueError('failed to collect r2')
            return {'router': router}
        with patch('drift_detection.collector.collect_router', side_effect=collect):
            with self.assertRaisesRegex(ValueError, 'failed to collect r2'):
                collect_live_state(['r2', 'r1'], object())

    def test_collect_traffic_acl_and_reject_unsupported(self):
        class Runner:
            def __init__(self, payload):
                self.payload = payload

            def run(self, router, command):
                if command[-1] == 'show interface json':
                    return json.dumps({'eth1': {'administrativeStatus': 'up', 'operationalStatus': 'up', 'mtu': 1500}})
                if command[-1] == 'show ip route json':
                    return '{}'
                if command[0] == 'tc':
                    return json.dumps(self.payload)
                return ''

        item = {'protocol': 'ip', 'pref': 100, 'kind': 'flower', 'chain': 0,
                'options': {'keys': {'eth_type': 'ipv4', 'ip_proto': 'icmp',
                                     'src_ip': '10.0.0.2', 'dst_ip': '10.0.0.1'},
                            'actions': [{'kind': 'gact', 'control_action': {'type': 'drop'}}]}}
        data = collect_router('r1', Runner([{'kind': 'flower', 'pref': 100}, item]), ['eth1'])
        self.assertEqual(data['configuration']['traffic_acls'][0]['source'], '10.0.0.2/32')
        item['options']['actions'][0]['control_action']['type'] = 'pass'
        self.assertEqual(collect_router('r1', Runner([item]), ['eth1'])['configuration']['traffic_acls'][0]['action'], 'pass')
        with self.assertRaisesRegex(ValueError, 'incomplete traffic ACL'):
            collect_router('r1', Runner([{'kind': 'flower', 'pref': 100}]), ['eth1'])
        item['options']['keys']['ip_proto'] = 'tcp'
        with self.assertRaisesRegex(ValueError, 'unsupported traffic ACL'):
            collect_router('r1', Runner([item]), ['eth1'])

    def test_only_unconfigured_transient_containerlab_pseudo_interface_is_ignored(self):
        class Runner:
            def __init__(self, config="", pseudo=True):
                self.config, self.pseudo = config, pseudo

            def run(self, router, command):
                if command[-1] == "show interface json":
                    return json.dumps({"clab-123abc": {"pseudoInterface": self.pseudo,
                                                       "administrativeStatus": "down"}})
                if command[-1] == "show ip route json":
                    return "{}"
                return self.config

        self.assertEqual(collect_router("r1", Runner())["configuration"]["interfaces"], {})
        for runner in (Runner(config="interface clab-123abc\n"), Runner(pseudo=False)):
            with self.subTest(runner=runner), self.assertRaisesRegex(ValueError, "missing operational"):
                collect_router("r1", runner)

    def test_windows_routes_docker_commands_to_project_wsl_distro(self):
        with patch("drift_detection.collector.platform.system", return_value="Windows"), \
                patch.dict(os.environ, {}, clear=True):
            self.assertEqual(DockerExecRunner()._base_command(), [
                "wsl.exe", "-d", "Ubuntu-22.04", "--", "docker"
            ])

    def test_wsl_distro_can_be_overridden_by_argument_or_environment(self):
        with patch("drift_detection.collector.platform.system", return_value="Windows"), \
                patch.dict(os.environ, {"DRIFT_WSL_DISTRO": "Ubuntu"}):
            self.assertEqual(DockerExecRunner()._base_command()[2], "Ubuntu")
            self.assertEqual(DockerExecRunner(wsl_distro="LabLinux")._base_command()[2], "LabLinux")

    def test_linux_uses_local_docker_binary(self):
        with patch("drift_detection.collector.platform.system", return_value="Linux"), \
                patch.dict(os.environ, {"DRIFT_DOCKER_BIN": "/usr/bin/docker"}):
            self.assertEqual(DockerExecRunner()._base_command(), ["/usr/bin/docker"])


if __name__ == "__main__":
    unittest.main()
