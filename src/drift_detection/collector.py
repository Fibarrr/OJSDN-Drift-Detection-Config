"""Read live configuration and operational state from FRR containers."""

from __future__ import annotations

import os
import ipaddress
import json
import platform
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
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


def collect_router(router: str, runner: CommandRunner, acl_interfaces: list[str] | None = None) -> dict[str, Any]:
    interface_payload = extract_json(
        runner.run(router, ["vtysh", "-c", "show interface json"])
    )
    route_payload = extract_json(
        runner.run(router, ["vtysh", "-c", "show ip route json"])
    )
    running_config = runner.run(router, ["vtysh", "-c", "show running-config"])
    parsed_config = parse_running_config(running_config)
    # FRR can retain a transient Containerlab veth name as an unconfigured
    # pseudo-interface after the kernel interface is renamed. It is not a
    # configuration or operational interface; do not hide other incomplete data.
    configured_interfaces = set(re.findall(r"(?m)^interface\s+(\S+)", running_config))
    interface_payload = {
        name: raw for name, raw in interface_payload.items()
        if not (re.fullmatch(r"clab-[0-9a-f]+", name)
                and raw.get("pseudoInterface") is True
                and raw.get("index") is None and not raw.get("ipAddresses")
                and name not in configured_interfaces)
    }
    interfaces = normalize_interfaces(interface_payload)

    result = {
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
    if acl_interfaces is not None:
        rules = []
        for interface in acl_interfaces:
            if interface not in interfaces or interface == "lo":
                raise ValueError(f"unknown traffic ACL interface: {router}/{interface}")
            payload = extract_json(runner.run(router, ["tc", "-j", "filter", "show", "dev", interface, "ingress"]))
            if not isinstance(payload, list):
                raise ValueError("traffic ACL output is not a list")
            if not all(isinstance(item, dict) for item in payload):
                raise ValueError("traffic ACL contains malformed entries")
            for item in payload:
                if item.get("kind") == "flower" and "options" not in item:
                    if not any(other.get('kind') == 'flower' and 'options' in other
                               and other.get('pref') == item.get('pref')
                               and other.get('chain', 0) == item.get('chain', 0) for other in payload):
                        raise ValueError(f"incomplete traffic ACL on {router}/{interface}")
                    continue  # tc emits a classifier header before its rules
                options = item.get("options", {})
                if not isinstance(options, dict):
                    raise ValueError(f"malformed traffic ACL on {router}/{interface}")
                keys, actions = options.get("keys", {}), options.get("actions", [])
                if not isinstance(keys, dict) or not isinstance(actions, list) or not all(isinstance(a, dict) for a in actions):
                    raise ValueError(f"malformed traffic ACL on {router}/{interface}")
                if (item.get("kind") != "flower" or item.get("protocol") != "ip"
                        or item.get("chain", 0) != 0 or set(keys) != {"eth_type", "ip_proto", "src_ip", "dst_ip"}
                        or keys.get("eth_type") != "ipv4" or keys.get("ip_proto") != "icmp"
                        or len(actions) != 1 or actions[0].get("kind") != "gact"
                        or not isinstance(actions[0].get("control_action"), dict)
                        or actions[0].get("control_action", {}).get("type") not in {"drop", "pass"}):
                    raise ValueError(f"unsupported traffic ACL on {router}/{interface}")
                rules.append({"interface": interface, "priority": item["pref"],
                    "source": str(ipaddress.IPv4Network(keys["src_ip"], strict=False)),
                    "destination": str(ipaddress.IPv4Network(keys["dst_ip"], strict=False)),
                    "protocol": "icmp", "action": actions[0]["control_action"]["type"]})
        result["configuration"]["traffic_acls"] = sorted(rules, key=lambda rule: (rule["interface"], rule["priority"]))
    return result


def collect_live_state(
    routers: list[str],
    runner: CommandRunner | None = None,
    collected_at: str | None = None,
    acl_interfaces: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Collect a deterministic router map plus a separately timestamped sample."""
    runner = runner or DockerExecRunner()
    ordered = sorted(routers)
    with ThreadPoolExecutor(max_workers=max(1, min(6, len(ordered)))) as pool:
        pending = {router: pool.submit(collect_router, router, runner, (acl_interfaces or {}).get(router))
                   for router in ordered}
        records = {router: pending[router].result() for router in ordered}
    return {
        "schema_version": 1,
        "collected_at": collected_at
        or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "routers": records,
    }


def monitored_acl_interfaces(baseline: dict[str, Any]) -> dict[str, list[str]]:
    return {router: config["traffic_acl_interfaces"] for router, config in baseline["routers"].items()
            if "traffic_acl_interfaces" in config}
