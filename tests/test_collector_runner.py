import os
import unittest
from unittest.mock import patch

from drift_detection.collector import DockerExecRunner


class DockerExecRunnerTests(unittest.TestCase):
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
