"""Create fixture copies for three six-router graph densities; no containers are changed."""

from __future__ import annotations

import argparse
from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
SEEDS = ROOT / "experiments" / "research-fixtures"
GENERATOR_ID = "generate_density_fixtures.py:v1"
ROUTERS = [f"r{i}" for i in range(1, 7)]
RING = [("r1", "r2"), ("r2", "r3"), ("r3", "r4"),
        ("r4", "r5"), ("r5", "r6"), ("r1", "r6")]
PROFILES = {
    "sparse": RING + [("r1", "r3")],
    "medium": RING + [("r1", "r3"), ("r1", "r4"), ("r2", "r4"), ("r3", "r5")],
    "dense": [(a, b) for i, a in enumerate(ROUTERS) for b in ROUTERS[i + 1:]],
}
STAMP = "2026-11-19T12:00:00+00:00"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def profile_baseline(seed: dict, edges: list[tuple[str, str]]) -> tuple[dict, dict]:
    original = seed["baseline"]
    routes = {tuple(sorted(edge)) for edge in edges}
    if not {tuple(sorted(edge)) for edge in RING}.issubset(routes):
        raise ValueError("every topology density must include all six ring links")
    if tuple(sorted(("r1", "r2"))) not in routes or tuple(sorted(("r1", "r3"))) not in routes:
        raise ValueError("route drift fixtures require r1 links to r2 and r3")

    adjacency = {router: [] for router in ROUTERS}
    for a, b in sorted(routes):
        adjacency[a].append(b)
        adjacency[b].append(a)
    for router, neighbors in adjacency.items():
        neighbors.sort()
        if router == "r1":
            neighbors.remove("r2")
            neighbors.remove("r3")
            adjacency[router] = ["r2", "r3", *neighbors]

    subnets = {}
    subnet_iter = ipaddress.ip_network("10.1.0.0/16").subnets(new_prefix=30)
    for edge in sorted(routes):
        if edge == ("r1", "r2"):
            subnet = ipaddress.ip_network("10.0.12.0/30")
        elif edge == ("r1", "r3"):
            subnet = ipaddress.ip_network("10.0.13.0/30")
        else:
            subnet = next(subnet_iter)
        subnets[edge] = subnet

    router_data, observed_data = {}, {}
    for router in ROUTERS:
        old = original["routers"].get(router)
        if old is None:
            number = int(router[1:])
            old = {"router_id": f"10.255.0.{number}", "interfaces": {"lo": {
                "addresses": [f"10.255.0.{number}/32"], "admin_up": True, "mtu": 65536}},
                "static_routes": [], "ospf": {"networks": []}}
        interfaces = {"lo": deepcopy(old["interfaces"]["lo"])}
        ospf_networks = []
        for index, neighbor in enumerate(adjacency[router], 1):
            edge = tuple(sorted((router, neighbor)))
            subnet = subnets[edge]
            host = 1 if router == edge[0] else 2
            address = f"{subnet.network_address + host}/{subnet.prefixlen}"
            name = f"eth{index}"
            interfaces[name] = {"addresses": [address], "admin_up": True, "mtu": 9500}
            ospf_networks.append(str(subnet))
        loopback = interfaces["lo"]["addresses"][0]
        ospf_networks.append(str(ipaddress.ip_interface(loopback).network))
        peers = [f"10.255.0.{i}" for i in range(1, 7) if i != int(router[1:])]
        number = int(router[1:])
        bgp = ["router bgp 65000", f"bgp router-id 10.255.0.{number}"]
        for peer in peers:
            bgp.extend([f"neighbor {peer} remote-as 65000", f"neighbor {peer} update-source lo"])
        bgp.extend(["address-family ipv4 unicast", f"network 10.255.0.{number}/32"])
        for peer in peers:
            bgp.extend([f"neighbor {peer} activate", f"neighbor {peer} route-map RM-BGP in"])
        bgp.append("exit-address-family")
        acl = ["access-list BGP-LOOPBACK-ACL permit 10.255.0.0/24"]
        policies = ["route-map RM-BGP permit 10", "match ip address BGP-LOOPBACK-ACL",
                    "set local-preference 100"]
        router_data[router] = {"router_id": old["router_id"], "interfaces": interfaces,
            "static_routes": deepcopy(old.get("static_routes", [])),
            "ospf": {"networks": sorted(ospf_networks)}, "bgp": bgp,
            "access_lists": acl, "routing_policies": policies}
        observed_data[router] = {"configuration": {"interfaces": deepcopy(interfaces),
            "static_routes": deepcopy(old.get("static_routes", [])), "bgp": bgp,
            "access_lists": acl, "routing_policies": policies,
            "ospf": {"router_id": old["router_id"],
                "networks": [{"prefix": prefix, "area": original["ospf"]["area"]}
                             for prefix in sorted(ospf_networks)],
                "passive_interfaces": sorted(original["ospf"]["passive_interfaces"])}},
            "operational": {"interface_status": {name: {"oper_up": True}
                for name in interfaces}, "routing_table": []}}

    baseline = {"schema_version": 1, "management_interface": original.get("management_interface", "eth0"),
        "ospf": deepcopy(original["ospf"]), "routers": router_data}
    observed = {"schema_version": 1, "collected_at": STAMP, "routers": observed_data}
    return baseline, observed


def update_truth(fixtures: Path, baseline: dict) -> None:
    truth = read(fixtures / "ground_truth.json")
    by_id = {row["scenario_id"]: row for row in truth}
    for row in truth:
        row["expected_report"]["baseline"] = "intent/baseline.yml"
        row["expected_report"]["collected_at"] = STAMP
    for sid in (f"S{i:02d}" for i in range(20, 26)):
        change = by_id[sid]["expected_report"]["drift"][0]
        _, router, interface = change["object"].split("/")
        change["expected"] = baseline["routers"][router]["interfaces"][interface]["addresses"]
    ospf_cases = (("S26", "r1", "0.0.0.1"), ("S27", "r2", "0.0.0.1"),
                  ("S28", "r3", "0.0.0.1"), ("S29", "r1", "0.0.0.2"))
    for sid, router, new_area in ospf_cases:
        networks = sorted([[prefix, baseline["ospf"]["area"]]
                           for prefix in baseline["routers"][router]["ospf"]["networks"]])
        updated = [[prefix, new_area if index == 0 else area]
                   for index, (prefix, area) in enumerate(networks)]
        drift = {"kind": "attribute_changed", "object": f"router/{router}", "attribute": "ospf",
            "expected": {"router_id": baseline["routers"][router]["router_id"],
                "networks": networks, "passive_interfaces": sorted(baseline["ospf"]["passive_interfaces"])},
            "observed": {"router_id": baseline["routers"][router]["router_id"],
                "networks": updated, "passive_interfaces": sorted(baseline["ospf"]["passive_interfaces"])}}
        report = by_id[sid]["expected_report"]
        report["drift_count"] = 1
        report["drift"] = [drift]
    write(fixtures / "ground_truth.json", truth)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "research-density-fixtures")
    parser.add_argument("--force", action="store_true", help="replace this generator's previous output")
    args = parser.parse_args()
    output = args.output.resolve()
    if ROOT.resolve() not in output.parents:
        parser.error("output must stay inside this repository")
    if output.exists():
        try:
            owned = read(output / "generation_manifest.json").get("generated_by") == GENERATOR_ID
        except (OSError, json.JSONDecodeError):
            owned = False
        if not args.force or not owned:
            parser.error("output exists; pass --force only for this generator's own output")
        shutil.rmtree(output)
    output.mkdir(parents=True)
    seed = {"baseline": read(SEEDS / "baseline.json")}
    for name, edges in PROFILES.items():
        destination = output / name
        shutil.copytree(SEEDS, destination)
        baseline, observed = profile_baseline(seed, edges)
        write(destination / "baseline.json", baseline)
        write(destination / "observed.json", observed)
        update_truth(destination, baseline)
        manifest = read(destination / "generation_manifest.json")
        manifest.update(topology_density=name, node_count=6,
                        link_count=len({tuple(sorted(edge)) for edge in edges}))
        write(destination / "generation_manifest.json", manifest)
    write(output / "generation_manifest.json", {
        "schema_version": 1, "generated_by": GENERATOR_ID, "simulated": True,
        "node_count": 6, "profiles": {name: len({tuple(sorted(edge)) for edge in edges})
            for name, edges in PROFILES.items()},
        "note": "Synthetic topology state only; no Containerlab deployment was performed."})
    print(f"Generated 40-case fixtures for {len(PROFILES)} topology densities at {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())