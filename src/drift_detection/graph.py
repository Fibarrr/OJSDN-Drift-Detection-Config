"""Build configuration graphs, canonical state, and inferred IPv4 relationships.

Shared subnets and next-hop bindings are configuration inferences. They do not
prove physical links, forwarding paths, or packet reachability.
"""

from __future__ import annotations

import ipaddress
import json
from itertools import combinations
from typing import Any

import networkx as nx

from .contracts import validate_contract


def _addresses(values: list[str]) -> tuple[str, ...]:
    return tuple(sorted(str(ipaddress.ip_interface(value)) for value in values))


def _prefix(value: str) -> str:
    return str(ipaddress.ip_network(value, strict=False))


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
            bgp=tuple(sorted(config.get("bgp", []))),
            access_lists=tuple(sorted(config.get("access_lists", []))),
            routing_policies=tuple(sorted(config.get("routing_policies", []))),
        )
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
            bgp=tuple(sorted(config.get("bgp", []))),
            access_lists=tuple(sorted(config.get("access_lists", []))),
            routing_policies=tuple(sorted(config.get("routing_policies", []))),
        )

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


def analyze_relationships(baseline: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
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
    for label, graph in zip(("expected", "observed"), graphs):
        for a, b, attrs in sorted(graph.edges(data=True)):
            if attrs["relation"] != "shared_subnet":
                continue
            mtu_a, mtu_b = graph.nodes[a]["mtu"], graph.nodes[b]["mtu"]
            if mtu_a is not None and mtu_b is not None and mtu_a != mtu_b:
                mismatches.append({"state": label, "interfaces": sorted([a, b]),
                    "prefix": attrs["prefix"], "mtus": [mtu_a, mtu_b]})
    return {"basis": "configuration_inference", "forwarding_verified": False,
        "static_route_bindings": bindings, "mtu_mismatches": mismatches,
        "limitations": ["Shared IPv4 subnet does not prove a physical link or reachability.",
                        "Recursive next-hop resolution and protocol path selection are unsupported."]}
