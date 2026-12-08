"""Small, explicit normalizers for FRR JSON and selected running-config lines."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any


def extract_json(output: str) -> Any:
    """Decode the first JSON value in FRR output, ignoring vtysh warnings."""
    decoder = json.JSONDecoder()
    for index, character in enumerate(output):
        if character in "[{":
            try:
                value, _ = decoder.raw_decode(output[index:])
                return value
            except json.JSONDecodeError:
                continue
    raise ValueError("FRR output did not contain a JSON value")


def normalize_interfaces(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Normalize `show interface json` to stable IPv4/admin/MTU attributes."""
    result: dict[str, dict[str, Any]] = {}
    for name, raw in payload.items():
        addresses = sorted(
            str(item["address"])
            for item in raw.get("ipAddresses", [])
            if ":" not in str(item.get("address", ""))
        )
        admin = raw.get("administrativeStatus")
        flags = set(re.findall(r"[A-Z_]+", str(raw.get("flags", ""))))
        if admin is None:
            if not flags:
                raise ValueError(f"interface {name} is missing administrative status/flags")
            admin = "up" if "UP" in flags else "down"
        oper = raw.get("operationalStatus")
        if oper is None:
            if not flags:
                raise ValueError(f"interface {name} is missing operational status/flags")
            oper = "up" if "LOWER_UP" in flags else "down"
        result[name] = {
            "addresses": addresses,
            "admin_up": str(admin).lower() == "up",
            "oper_up": str(oper).lower() == "up",
            "mtu": int(raw["mtu"]) if raw.get("mtu") is not None else None,
        }
    return dict(sorted(result.items()))


def _normalize_prefix(value: str) -> str:
    return str(ipaddress.ip_network(value, strict=False))


def normalize_operational_routes(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize FRR route JSON without conflating learned routes with intent."""
    routes: list[dict[str, Any]] = []
    for prefix, entries in payload.items():
        for entry in entries if isinstance(entries, list) else []:
            next_hops = []
            for hop in entry.get("nexthops", []):
                address = hop.get("ip")
                next_hops.append(
                    {
                        "ip": str(ipaddress.ip_address(address)) if address else None,
                        "interface": hop.get("interfaceName"),
                    }
                )
            routes.append(
                {
                    "prefix": _normalize_prefix(entry.get("prefix", prefix)),
                    "protocol": str(entry.get("protocol", "unknown")),
                    "selected": bool(entry.get("selected", False)),
                    "installed": bool(entry.get("installed", False)),
                    "next_hops": sorted(
                        next_hops,
                        key=lambda item: (item["ip"] or "", item["interface"] or ""),
                    ),
                }
            )
    return sorted(routes, key=lambda item: (item["prefix"], item["protocol"], item["next_hops"][0]["ip"] if item["next_hops"] else ""))


_STATIC_ROUTE = re.compile(r"^ip route (\S+) (\S+)(?: (\d+))?$")
_OSPF_NETWORK = re.compile(r"^network (\S+(?: \S+)?) area (\S+)$")


def _normalize_ospf_network(value: str) -> str:
    """Accept CIDR or FRR address/wildcard syntax and return canonical CIDR."""
    if "/" in value:
        return _normalize_prefix(value)
    address, wildcard = value.split()
    wildcard_address = ipaddress.IPv4Address(wildcard)
    netmask = ipaddress.IPv4Address(int(wildcard_address) ^ 0xFFFFFFFF)
    return str(ipaddress.IPv4Network(f"{address}/{netmask}", strict=False))


def parse_running_config(text: str) -> dict[str, Any]:
    """Extract static routes, OSPF, BGP, and routing-filter configuration."""
    routes: set[tuple[str, str, int]] = set()
    networks: set[tuple[str, str]] = set()
    passive: set[str] = set()
    bgp: set[str] = set()
    access_lists: set[str] = set()
    routing_policies: set[str] = set()
    router_id: str | None = None
    in_ospf = False
    section: str | None = None
    current_interface: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        indented = raw_line[:1].isspace()
        if not line:
            continue
        if line.startswith("!"):
            # FRR uses an indented separator between BGP subsections without
            # ending the surrounding router configuration.
            if indented and section == "bgp":
                continue
            in_ospf = False
            section = None
            current_interface = None
            continue
        if line == "exit-address-family":
            if section == "bgp":
                bgp.add(line)
            continue
        if line in {"exit", "end", "exit-vrf"}:
            in_ospf = False
            section = None
            current_interface = None
            continue
        if line.startswith("router "):
            in_ospf = line == "router ospf"
            current_interface = None
            section = "ospf" if in_ospf else ("bgp" if line.startswith("router bgp ") else None)
            if section == "bgp":
                bgp.add(line)
            continue
        if line.startswith("interface "):
            in_ospf = False
            section = None
            current_interface = line.split(maxsplit=1)[1]
            continue
        if section == "bgp" and not indented:
            section = None
        if section == "routing_policy" and not indented:
            section = None
        if line.startswith("route-map "):
            in_ospf = False
            current_interface = None
            section = "routing_policy"
            routing_policies.add(line)
            continue
        if line.startswith(("ip access-list ", "ipv6 access-list ")):
            raise ValueError(f"unsupported ACL block syntax: {line}")
        if line.startswith(("access-list ",
                            "ip prefix-list ", "ipv6 prefix-list ", "ip as-path access-list ")):
            access_lists.add(line)
            continue
        if section == "bgp":
            bgp.add(line)
            continue
        if section == "routing_policy":
            routing_policies.add(line)
            continue
        if line.startswith("ip route "):
            match = _STATIC_ROUTE.match(line)
            if not match:
                raise ValueError(f"unsupported static route syntax: {line}")
            prefix, next_hop, distance = match.groups()
            routes.add((_normalize_prefix(prefix), str(ipaddress.ip_address(next_hop)), int(distance or 1)))
            continue
        if not in_ospf:
            if current_interface and line == "ip ospf passive":
                passive.add(current_interface)
            continue
        if line.startswith("ospf router-id "):
            router_id = str(ipaddress.ip_address(line.split()[-1]))
        elif line.startswith("passive-interface "):
            passive.add(line.split()[-1])
        else:
            match = _OSPF_NETWORK.match(line)
            if match:
                network_text, area = match.groups()
                network = _normalize_ospf_network(network_text)
                networks.add((network, str(ipaddress.IPv4Address(int(area) if area.isdecimal() else area))))

    return {
        "static_routes": [
            {"prefix": prefix, "next_hop": next_hop, "distance": distance}
            for prefix, next_hop, distance in sorted(routes)
        ],
        "ospf": {
            "router_id": router_id,
            "networks": [{"prefix": prefix, "area": area} for prefix, area in sorted(networks)],
            "passive_interfaces": sorted(passive),
        },
        "bgp": sorted(bgp),
        "access_lists": sorted(access_lists),
        "routing_policies": sorted(routing_policies),
    }
