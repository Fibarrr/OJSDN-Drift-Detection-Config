"""Build configuration graphs, canonical state, and inferred IPv4 relationships.

Shared subnets and next-hop bindings are configuration inferences. They do not
prove physical links, forwarding paths, or packet reachability.
"""

from __future__ import annotations

import ipaddress
import json
import re
from itertools import combinations
from typing import Any

import networkx as nx

from .contracts import validate_contract


def _addresses(values: list[str]) -> tuple[str, ...]:
    return tuple(sorted(str(ipaddress.ip_interface(value)) for value in values))


def _prefix(value: str) -> str:
    return str(ipaddress.ip_network(value, strict=False))


def _traffic_acl_rules(rules: list[dict[str, Any]]) -> tuple[tuple[Any, ...], ...]:
    priorities = [(rule['interface'], rule['priority']) for rule in rules]
    if len(priorities) != len(set(priorities)):
        raise ValueError('traffic ACL rules must have unique priorities per interface')
    return tuple(sorted((rule['interface'], rule['priority'], _prefix(rule['source']),
                         _prefix(rule['destination']), rule['protocol'], rule['action'])
                        for rule in rules))


def _bgp_lines(lines: list[str]) -> tuple[str, ...]:
    # FRR traditional defaults enable IPv4 unicast for configured peers and
    # omit redundant activate commands in show running-config.
    configured = set(lines)
    address_families = {line for line in configured if line.startswith("address-family ")}
    if ("no bgp default ipv4-unicast" not in configured
            and address_families == {"address-family ipv4 unicast"}):
        peers = {match.group(1) for line in lines
                 if (match := re.fullmatch(r"neighbor (\S+) remote-as \S+", line))}
        configured -= {f"neighbor {peer} activate" for peer in peers
                       if f"no neighbor {peer} activate" not in configured}
    return tuple(sorted(configured))


def _acl_lines(lines: list[str]) -> tuple[str, ...]:
    # For a single unsequenced standard ACL rule FRR assigns sequence 5.
    # Preserve sequence numbers whenever an ACL has multiple rules.
    counts: dict[str, int] = {}
    for line in lines:
        match = re.match(r"^access-list (\S+) ", line)
        if match:
            counts[match.group(1)] = counts.get(match.group(1), 0) + 1
    for line in lines:
        match = re.match(r"^access-list (\S+) ", line)
        if match and counts[match.group(1)] > 1 and not re.match(
                r"^access-list \S+ seq \d+ ", line):
            raise ValueError(f"ACL {match.group(1)} has multiple rules without explicit sequence; order is unknown")
    result = []
    for line in lines:
        match = re.match(r"^access-list (\S+) seq 5 (permit|deny) (.+)$", line)
        if match and counts[match.group(1)] == 1:
            line = f"access-list {match.group(1)} {match.group(2)} {match.group(3)}"
        result.append(line)
    return tuple(sorted(result))


def evaluate_standard_acl(lines: list[str], name: str, source: str) -> dict[str, Any]:
    """Evaluate numbered standard IPv4 ACL rules for a source address only."""
    address = ipaddress.IPv4Address(source)
    rules = [line for line in lines if line.startswith(f"access-list {name} ")]
    if not rules:
        return {"result": "unknown", "reason": "ACL is absent", "matched_rule": None}
    parsed = []
    for line in rules:
        match = re.fullmatch(r"access-list \S+ seq (\d+) (permit|deny) (any|\S+)", line)
        if match:
            sequence, action, prefix = match.groups()
        else:
            single = re.fullmatch(r"access-list \S+ (permit|deny) (any|\S+)", line)
            if not single or len(rules) != 1:
                return {"result": "unknown", "reason": "Unsupported or unsequenced rule", "matched_rule": None}
            action, prefix = single.groups()
            sequence = "5"
        try:
            network = ipaddress.IPv4Network("0.0.0.0/0" if prefix == "any" else prefix, strict=False)
        except ValueError:
            return {"result": "unknown", "reason": "Unsupported IPv4 prefix", "matched_rule": None}
        parsed.append((int(sequence), action, network, line))
    if len({row[0] for row in parsed}) != len(parsed):
        return {"result": "unknown", "reason": "Duplicate sequence", "matched_rule": None}
    for _, action, network, line in sorted(parsed, key=lambda row: row[0]):
        if address in network:
            return {"result": action, "reason": "First matching rule", "matched_rule": line}
    return {"result": "deny", "reason": "Implicit deny", "matched_rule": None}


def evaluate_traffic_acl(rules: list[dict[str, Any]], flow: dict[str, str]) -> dict[str, Any]:
    _traffic_acl_rules(rules)
    source, destination = ipaddress.IPv4Address(flow['source']), ipaddress.IPv4Address(flow['destination'])
    if flow['protocol'] != 'icmp':
        return {'result': 'unknown', 'matched_rule': None}
    for rule in sorted(rules, key=lambda item: item['priority']):
        if (rule['interface'] == flow['interface'] and rule['protocol'] == flow['protocol']
                and source in ipaddress.IPv4Network(rule['source'])
                and destination in ipaddress.IPv4Network(rule['destination'])):
            return {'result': 'deny' if rule['action'] == 'drop' else 'permit', 'matched_rule': rule}
    return {'result': 'permit', 'matched_rule': None}


def build_intended_graph(baseline: dict[str, Any]) -> nx.Graph:
    graph = nx.Graph()
    common_ospf = baseline.get("ospf", {})
    default_area = str(common_ospf.get("area", "0.0.0.0"))
    default_passive = tuple(sorted(common_ospf.get("passive_interfaces", [])))

    for router, config in sorted(baseline["routers"].items()):
        router_node = f"router/{router}"
        networks = tuple(
            sorted(
                ( _prefix(network), default_area)
                for network in config.get("ospf", {}).get("networks", [])
            )
        )
        graph.add_node(
            router_node,
            type="router",
            router_id=str(ipaddress.ip_address(config["router_id"])),
            ospf={
                "router_id": str(
                    ipaddress.ip_address(config.get("ospf", {}).get("router_id", config["router_id"]))
                ),
                "networks": networks,
                "passive_interfaces": tuple(
                    sorted(config.get("ospf", {}).get("passive_interfaces", default_passive))
                ),
            },
            bgp=_bgp_lines(config.get("bgp", [])),
            access_lists=_acl_lines(config.get("access_lists", [])),
            routing_policies=tuple(sorted(config.get("routing_policies", []))),
        )
        if "traffic_acl_interfaces" in config:
            graph.nodes[router_node]["traffic_acls"] = _traffic_acl_rules(config.get("traffic_acls", []))
        for interface, attrs in sorted(config.get("interfaces", {}).items()):
            interface_node = f"interface/{router}/{interface}"
            graph.add_node(
                interface_node,
                type="interface",
                router=router,
                name=interface,
                addresses=_addresses(attrs.get("addresses", [])),
                admin_up=bool(attrs.get("admin_up", attrs.get("status", "up") == "up")),
                mtu=int(attrs["mtu"]) if attrs.get("mtu") is not None else None,
            )
            graph.add_edge(router_node, interface_node, relation="owns")

        for route in config.get("static_routes", []):
            prefix = _prefix(route["prefix"])
            next_hop = str(ipaddress.ip_address(route["next_hop"]))
            distance = int(route.get("distance", 1))
            route_node = f"static-route/{router}/{prefix}/{next_hop}/{distance}"
            graph.add_node(
                route_node,
                type="static_route",
                router=router,
                prefix=prefix,
                next_hop=next_hop,
                distance=distance,
            )
            graph.add_edge(router_node, route_node, relation="configures")
    return graph


def build_observed_graph(
    live_state: dict[str, Any], baseline: dict[str, Any]
) -> nx.Graph:
    graph = nx.Graph()
    management_interface = baseline.get("management_interface")
    default_area = str(baseline.get("ospf", {}).get("area", "0.0.0.0"))
    default_passive = tuple(sorted(baseline.get("ospf", {}).get("passive_interfaces", [])))

    for router, record in sorted(live_state["routers"].items()):
        config = record["configuration"]
        ospf = config.get("ospf", {})
        router_id = ospf.get("router_id")
        networks = tuple(
            sorted(
                (
                    _prefix(entry["prefix"]),
                    str(entry.get("area", default_area)),
                )
                for entry in ospf.get("networks", [])
            )
        )
        router_node = f"router/{router}"
        graph.add_node(
            router_node,
            type="router",
            router_id=router_id,
            ospf={
                "router_id": router_id,
                "networks": networks,
                "passive_interfaces": tuple(
                    sorted(ospf.get("passive_interfaces", default_passive))
                ),
            },
            bgp=_bgp_lines(config.get("bgp", [])),
            access_lists=_acl_lines(config.get("access_lists", [])),
            routing_policies=tuple(sorted(config.get("routing_policies", []))),
        )
        if "traffic_acl_interfaces" in baseline["routers"][router]:
            if "traffic_acls" not in config:
                raise ValueError(f"traffic ACLs for {router} were not collected")
            graph.nodes[router_node]["traffic_acls"] = _traffic_acl_rules(config["traffic_acls"])

        for interface, attrs in sorted(config.get("interfaces", {}).items()):
            if interface == management_interface:
                continue
            interface_node = f"interface/{router}/{interface}"
            graph.add_node(
                interface_node,
                type="interface",
                router=router,
                name=interface,
                addresses=_addresses(attrs.get("addresses", [])),
                admin_up=bool(attrs.get("admin_up", False)),
                mtu=int(attrs["mtu"]) if attrs.get("mtu") is not None else None,
            )
            graph.add_edge(router_node, interface_node, relation="owns")

        for route in config.get("static_routes", []):
            prefix = _prefix(route["prefix"])
            next_hop = str(ipaddress.ip_address(route["next_hop"]))
            distance = int(route.get("distance", 1))
            route_node = f"static-route/{router}/{prefix}/{next_hop}/{distance}"
            graph.add_node(
                route_node,
                type="static_route",
                router=router,
                prefix=prefix,
                next_hop=next_hop,
                distance=distance,
            )
            graph.add_edge(router_node, route_node, relation="configures")
    return graph


def wire(value: Any) -> Any:
    return json.loads(json.dumps(value, allow_nan=False))


def intended_state(baseline: dict[str, Any]) -> dict[str, Any]:
    graph = build_intended_graph(baseline)
    state: dict[str, Any] = {"schema_version": 1, "collected_at": None, "routers": {}}
    for router in sorted(baseline["routers"]):
        attrs = graph.nodes[f"router/{router}"]
        config = {"interfaces": {}, "static_routes": [], "ospf": {
            "router_id": attrs["ospf"]["router_id"],
            "networks": [{"prefix": p, "area": a} for p, a in attrs["ospf"]["networks"]],
            "passive_interfaces": list(attrs["ospf"]["passive_interfaces"]),
        }}
        intended_config = baseline["routers"][router]
        for key in ("bgp", "access_lists", "routing_policies"):
            if key in intended_config:
                config[key] = list(attrs[key])
        if "traffic_acl_interfaces" in intended_config:
            config["traffic_acls"] = [dict(zip(("interface", "priority", "source", "destination", "protocol", "action"), rule))
                                      for rule in attrs["traffic_acls"]]
        for node, data in graph.nodes(data=True):
            if data.get("router") != router:
                continue
            if data["type"] == "interface":
                config["interfaces"][data["name"]] = {
                    key: wire(data[key]) for key in ("addresses", "admin_up", "mtu")}
            elif data["type"] == "static_route":
                config["static_routes"].append({
                    key: data[key] for key in ("prefix", "next_hop", "distance")})
        state["routers"][router] = {"configuration": config,
            "operational": {"interface_status": {}, "routing_table": []}}
    validate_contract("canonical_state", state)
    return state


def validate_snapshot(state: dict[str, Any], baseline: dict[str, Any]) -> None:
    validate_contract("canonical_state", state)
    if set(state["routers"]) != set(baseline["routers"]):
        raise ValueError("snapshot router inventory differs from baseline; recollect all routers")


def build_relationship_graph(state: dict[str, Any], management: str | None = None) -> nx.Graph:
    graph = nx.Graph()
    endpoints = []
    for router, record in sorted(state["routers"].items()):
        graph.add_node(f"router/{router}", type="router")
        for name, attrs in sorted(record["configuration"]["interfaces"].items()):
            if name == management or not attrs["admin_up"]:
                continue
            node = f"interface/{router}/{name}"
            graph.add_node(node, type="interface", router=router, name=name, mtu=attrs["mtu"])
            graph.add_edge(f"router/{router}", node, relation="owns")
            for address in attrs["addresses"]:
                endpoints.append((router, node, ipaddress.IPv4Interface(address)))
    for first, second in combinations(endpoints, 2):
        ra, na, aa = first
        rb, nb, ab = second
        if ra != rb and aa.network == ab.network and aa.ip != ab.ip:
            graph.add_edge(na, nb, relation="shared_subnet", prefix=str(aa.network))
    graph.graph["endpoints"] = endpoints
    for router, record in sorted(state["routers"].items()):
        for route in record["configuration"]["static_routes"]:
            node = f"static-route/{router}/{route['prefix']}/{route['next_hop']}/{route['distance']}"
            binding = resolve_next_hop(graph, router, route["next_hop"])
            graph.add_node(node, type="static_route", router=router, **route, **binding)
            graph.add_edge(f"router/{router}", node, relation="configures")
            if binding["egress_interface"]:
                graph.add_edge(node, binding["egress_interface"], relation="uses_interface")
            if binding["peer"]:
                graph.add_edge(node, f"router/{binding['peer']}", relation="next_hop")
    return graph


def resolve_next_hop(graph: nx.Graph, router: str, next_hop: str) -> dict[str, Any]:
    hop = ipaddress.IPv4Address(next_hop)
    endpoints = graph.graph["endpoints"]
    local = [(node, address) for owner, node, address in endpoints
             if owner == router and hop in address.network and hop != address.ip]
    if not local:
        return {"status": "unresolved", "egress_interface": None, "peer": None}
    # Multiple overlapping subnets require route selection not implemented here.
    candidates = set()
    for node, address in local:
        for owner, peer_node, peer_address in endpoints:
            if owner != router and peer_address.ip == hop and graph.has_edge(node, peer_node):
                candidates.add((node, owner))
    if len({node for node, _ in local}) != 1 or len(candidates) > 1:
        return {"status": "ambiguous", "egress_interface": None, "peer": None}
    node = local[0][0]
    return {"status": "resolved" if candidates else "peer_unknown",
        "egress_interface": node, "peer": next(iter(candidates))[1] if candidates else None}


def _bgp_preference_bindings(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Relate inbound peers to preference only when the flattened policy is unambiguous."""
    policies = config.get("routing_policies", [])
    headers = [re.fullmatch(r"route-map (\S+) (permit|deny) (\d+)", line)
               for line in policies if line.startswith("route-map ")]
    preferences = [re.fullmatch(r"set local-preference (\d+)", line)
                   for line in policies if line.startswith("set local-preference ")]
    result = []
    for line in config.get("bgp", []):
        match = re.fullmatch(r"neighbor (\S+) route-map (\S+) in", line)
        if not match:
            continue
        peer, route_map = match.groups()
        known = (len(headers) == 1 and headers[0] is not None
                 and headers[0].group(1) == route_map and headers[0].group(2) == "permit"
                 and len(preferences) == 1 and preferences[0] is not None)
        result.append({"peer": peer, "route_map": route_map,
                       "local_preference": int(preferences[0].group(1)) if known else None,
                       "status": "configured" if known else "unknown"})
    return sorted(result, key=lambda row: (row["peer"], row["route_map"]))


def analyze_relationships(baseline: dict[str, Any], observed: dict[str, Any], *,
                          acl_test_flows: list[dict[str, str]] | None = None,
                          traffic_test_flows: list[dict[str, str]] | None = None) -> dict[str, Any]:
    validate_snapshot(observed, baseline)
    desired = intended_state(baseline)
    management = baseline.get("management_interface")
    graphs = [build_relationship_graph(state, management) for state in (desired, observed)]
    states = (desired, observed)
    bindings = []
    for router in sorted(baseline["routers"]):
        grouped = []
        for graph, state in zip(graphs, states):
            entries: dict[str, list[dict[str, Any]]] = {}
            for route in state["routers"][router]["configuration"]["static_routes"]:
                entries.setdefault(route["prefix"], []).append({**route,
                    **resolve_next_hop(graph, router, route["next_hop"])})
            grouped.append(entries)
        for prefix in sorted(set(grouped[0]) | set(grouped[1])):
            expected = sorted(grouped[0].get(prefix, []), key=lambda row: (row["next_hop"], row["distance"]))
            actual = sorted(grouped[1].get(prefix, []), key=lambda row: (row["next_hop"], row["distance"]))
            if expected != actual:
                bindings.append({"device": router, "prefix": prefix,
                    "expected": expected, "observed": actual})
    mismatches = []
    unknown_mtu = []
    for label, graph in zip(("expected", "observed"), graphs):
        for a, b, attrs in sorted(graph.edges(data=True)):
            if attrs["relation"] != "shared_subnet":
                continue
            interfaces = sorted([a, b])
            mtus = [graph.nodes[node]["mtu"] for node in interfaces]
            if None in mtus:
                unknown_mtu.append({"state": label, "interfaces": interfaces,
                    "prefix": attrs["prefix"], "mtus": mtus})
            elif mtus[0] != mtus[1]:
                mismatches.append({"state": label, "interfaces": interfaces,
                    "prefix": attrs["prefix"], "mtus": mtus})
    bgp_bindings = []
    for router in sorted(baseline["routers"]):
        before, after = (_bgp_preference_bindings(state["routers"][router]["configuration"])
                         for state in states)
        if before != after:
            bgp_bindings.append({"device": router, "expected": before, "observed": after})
    acl_results = []
    for flow in acl_test_flows or []:
        device, acl, source = flow["device"], flow["acl"], flow["source"]
        if device not in baseline["routers"]:
            raise ValueError("ACL test flow device is absent from baseline")
        results = [evaluate_standard_acl(state["routers"][device]["configuration"].get("access_lists", []),
                                         acl, source) for state in states]
        acl_results.append({"device": device, "acl": acl, "source": source,
                            "expected": results[0], "observed": results[1]})
    traffic_results = []
    for flow in traffic_test_flows or []:
        device, interface = flow['device'], flow['interface']
        if interface not in baseline['routers'].get(device, {}).get('traffic_acl_interfaces', []):
            raise ValueError("traffic ACL flow must use a monitored interface")
        results = [evaluate_traffic_acl(state['routers'][device]['configuration']['traffic_acls'], flow)
                   for state in states]
        traffic_results.append({'flow': flow, 'expected': results[0], 'observed': results[1]})
    return {"basis": "configuration_inference", "forwarding_verified": False,
        "static_route_bindings": bindings, "mtu_mismatches": mismatches,
        "mtu_unknown": unknown_mtu,
        "bgp_preference_bindings": bgp_bindings,
        "acl_test_flows": acl_results,
        "traffic_test_flows": traffic_results,
        "limitations": ["Shared IPv4 subnet does not prove a physical link or reachability.",
                        "Recursive next-hop resolution and protocol path selection are unsupported.",
                        "BGP route-map matching and actual path selection are not verified."]}
