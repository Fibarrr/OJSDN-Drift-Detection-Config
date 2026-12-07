"""Read live configuration and operational state from FRR containers."""

from __future__ import annotations

import os
import platform
import subprocess
from datetime import datetime, timezone
from typing import Any, Protocol

from .parsers import (
    extract_json,
    normalize_interfaces,
    normalize_operational_routes,
    parse_running_config,
)


class CommandRunner(Protocol):
    def run(self, router: str, command: list[str]) -> str: ...


class DockerExecRunner:
    """Run vtysh in a named FRR container, using the project's WSL engine on Windows."""

    def __init__(self, container_prefix: str = "clab-drift-detection-tubes",
                 wsl_distro: str | None = None) -> None:
        self.container_prefix = container_prefix
        self.wsl_distro = (wsl_distro or os.environ.get("DRIFT_WSL_DISTRO")
                           or "Ubuntu-22.04")

    def _base_command(self) -> list[str]:
        if platform.system() == "Windows":
            return ["wsl.exe", "-d", self.wsl_distro, "--", "docker"]
        return [os.environ.get("DRIFT_DOCKER_BIN", "docker")]

    def run(self, router: str, command: list[str]) -> str:
        container = f"{self.container_prefix}-{router}"
        completed = subprocess.run(
            self._base_command() + ["exec", container, *command],
            check=True,
            capture_output=True,
            text=True,
            timeout=45,
        )
        return completed.stdout

    def verify_lab(self, routers: list[str], lab_name: str) -> list[dict[str, Any]]:
        """Require running Containerlab nodes with the expected ownership label."""
        if self.container_prefix != f"clab-{lab_name}":
            raise ValueError("container prefix differs from policy lab name")
        names = [f"{self.container_prefix}-{router}" for router in sorted(routers)]
        result = subprocess.run(self._base_command() + ["inspect", *names],
            check=True, capture_output=True, text=True, timeout=15)
        import json
        containers = json.loads(result.stdout)
        if len(containers) != len(names):
            raise ValueError("container inventory is incomplete")
        metadata = []
        for name, item in zip(names, containers):
            if item.get("Name", "").lstrip("/") != name:
                raise ValueError("container identity mismatch")
            if item["Config"].get("Labels", {}).get("containerlab") != lab_name:
                raise ValueError(f"{name} is not owned by the expected Containerlab testbed")
            if not item["State"]["Running"]:
                raise ValueError(f"{name} is not running")
            metadata.append({"name": name, "image": item["Config"]["Image"], "image_id": item["Image"]})
        return metadata


def collect_router(router: str, runner: CommandRunner) -> dict[str, Any]:
    interface_payload = extract_json(
        runner.run(router, ["vtysh", "-c", "show interface json"])
    )
    route_payload = extract_json(
        runner.run(router, ["vtysh", "-c", "show ip route json"])
    )
    running_config = runner.run(router, ["vtysh", "-c", "show running-config"])
    parsed_config = parse_running_config(running_config)
    interfaces = normalize_interfaces(interface_payload)

    return {
        "configuration": {
            "interfaces": {
                name: {
                    "addresses": data["addresses"],
                    "admin_up": data["admin_up"],
                    "mtu": data["mtu"],
                }
                for name, data in interfaces.items()
            },
            "static_routes": parsed_config["static_routes"],
            "ospf": parsed_config["ospf"],
            "bgp": parsed_config["bgp"],
            "access_lists": parsed_config["access_lists"],
            "routing_policies": parsed_config["routing_policies"],
        },
        "operational": {
            "interface_status": {
                name: {"oper_up": data["oper_up"]}
                for name, data in interfaces.items()
            },
            "routing_table": normalize_operational_routes(route_payload),
        },
    }


def collect_live_state(
    routers: list[str],
    runner: CommandRunner | None = None,
    collected_at: str | None = None,
) -> dict[str, Any]:
    """Collect a deterministic router map plus a separately timestamped sample."""
    runner = runner or DockerExecRunner()
    return {
        "schema_version": 1,
        "collected_at": collected_at
        or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "routers": {
            router: collect_router(router, runner) for router in sorted(routers)
        },
    }
