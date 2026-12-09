"""Bounded smoke and inject/reset orchestration for the live lab."""

from copy import deepcopy
from datetime import datetime, timezone
import difflib
import ipaddress
import json
from pathlib import Path
import re
from time import perf_counter
from typing import Any

from ..collector import collect_live_state, monitored_acl_interfaces
from ..detector import report
from ..graph import (analyze_relationships, build_relationship_graph, intended_state,
                     resolve_next_hop, validate_snapshot, wire, _acl_lines as acl_lines)
from ..parsers import extract_json
from ..decision.engine import fingerprint, run_pipeline, validate_policy
from .bgp_path import (_bgp_snapshot_summary, _probe as probe,
                        _refresh_bgp as refresh_bgp)
from .operations import configure


def save(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")

def run_smoke(baseline: dict[str, Any], baseline_text: str, policy: dict[str, Any],
              scenario: dict[str, Any], runner: Any, classifier: Any, output: str | Path,
              *, repetitions: int = 2, baseline_path: str = "intent/ring-6-baseline.yml") -> dict[str, Any]:
    validate_policy(policy)
    lab_name = policy.get("lab_name")
    if (policy["scope"] != "lab_only" or not isinstance(lab_name, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", lab_name)):
        raise ValueError("smoke requires a lab_only policy with a valid lab_name")
    if not 1 <= repetitions <= 10:
        raise ValueError("smoke repetitions must be 1..10")
    device = scenario["device"]
    operation = scenario.get("operation")
    simulated_context = scenario.get('simulated_context')
    if simulated_context is not None:
        if operation != 'replace_static_route' or not isinstance(simulated_context, dict):
            raise ValueError('simulated incident is supported only for a route replacement')
        policy = deepcopy(policy)
        route = scenario['baseline_route']
        policy['approved_backups'] = [{'device': device, 'prefix': route['prefix'],
            'primary_next_hop': route['next_hop'], 'backup_next_hop': scenario['next_hop']}]
        validate_policy(policy)
    if operation not in {"no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp", "add_static_route", "replace_static_route", "remove_static_route", "set_mtu", "set_bgp_preference", "replace_bgp_acl", "add_traffic_drop"} or device not in baseline["routers"]:
        raise ValueError("unsupported smoke operation or device")
    target = str(ipaddress.IPv4Address(scenario["probe_target"]))
    desired = intended_state(baseline)
    owners = [router for router, record in desired["routers"].items()
        if any(str(ipaddress.ip_interface(address).ip) == target
               for data in record["configuration"]["interfaces"].values()
               for address in data["addresses"])]
    if len(owners) != 1 or (owners[0] == device) != (operation == 'add_traffic_drop'):
        raise ValueError("probe must target a unique different router in this lab")
    probe_device = scenario.get('probe_device', device)
    if probe_device not in baseline['routers']:
        raise ValueError('probe device is absent from baseline')
    graph = build_relationship_graph(desired, baseline.get("management_interface"))
    if operation in ("no_change", "refresh_bgp"):
        inject = restore = []
    elif operation == 'cosmetic_route':
        prefix = str(ipaddress.IPv4Network(scenario['prefix'], strict=True))
        existing = [item for item in desired['routers'][device]['configuration']['static_routes'] if item['prefix'] == prefix]
        if len(existing) != 1:
            raise ValueError('cosmetic route requires exactly one matching baseline route')
        route = existing[0]
        cosmetic_line = f"ip   route   {prefix}   {route['next_hop']}   {route['distance']}"
        inject = ['vtysh', '-c', 'configure terminal', '-c', cosmetic_line, '-c', 'end']
        restore = []
    elif operation == 'flush_neighbor':
        name = scenario['interface']
        if name not in baseline['routers'][device]['interfaces'] or name in {'lo', baseline.get('management_interface')}:
            raise ValueError('neighbor flush requires a lab data interface')
        binding = resolve_next_hop(graph, device, target)
        if binding['status'] != 'resolved' or binding['egress_interface'] != f'interface/{device}/{name}':
            raise ValueError('neighbor probe must target the directly connected peer')
        inject = ['ip', 'neigh', 'flush', 'dev', name]
        restore = []
    elif operation == "add_static_route":
        route = scenario["route"]
        prefix = str(ipaddress.IPv4Network(route["prefix"], strict=True))
        next_hop = str(ipaddress.IPv4Address(route["next_hop"]))
        if type(route.get("distance")) is not int or not 1 <= route["distance"] <= 255:
            raise ValueError("invalid static route distance")
        if prefix != target + "/32" and scenario.get('probe_route_impact') is not False:
            raise ValueError("route must target probe endpoint, or explicitly mark probe_route_impact false")
        if any(entry["prefix"] == prefix for entry in baseline["routers"][device].get("static_routes", [])):
            raise ValueError("injection prefix is already configured in intent")
        if resolve_next_hop(graph, device, next_hop)["status"] != "resolved":
            raise ValueError("injected next-hop must resolve to a known directly connected router")
        line = f"ip route {prefix} {next_hop} {route['distance']}"
        inject = ["vtysh", "-c", "configure terminal", "-c", line, "-c", "end"]
        restore = ["vtysh", "-c", "configure terminal", "-c", "no " + line, "-c", "end"]
    elif operation in ('replace_static_route', 'remove_static_route'):
        prefix = str(ipaddress.IPv4Network(scenario['prefix'], strict=True))
        existing = [item for item in desired['routers'][device]['configuration']['static_routes']
                    if item['prefix'] == prefix]
        if len(existing) != 1:
            raise ValueError('route operation requires exactly one baseline route for prefix')
        old_route = existing[0]
        old_line = f"ip route {prefix} {old_route['next_hop']} {old_route['distance']}"
        new_line = None
        if operation == 'replace_static_route':
            next_hop = str(ipaddress.IPv4Address(scenario['next_hop']))
            distance = scenario['distance']
            if type(distance) is not int or not 1 <= distance <= 255:
                raise ValueError('invalid static route distance')
            if next_hop == old_route['next_hop'] and distance == old_route['distance']:
                raise ValueError('replacement route must differ from baseline')
            new_line = f'ip route {prefix} {next_hop} {distance}'
        inject = ['vtysh', '-c', 'configure terminal', '-c', 'no ' + old_line]
        if new_line:
            inject += ['-c', new_line]
        inject += ['-c', 'end']
        restore = ['vtysh', '-c', 'configure terminal']
        if new_line:
            restore += ['-c', 'no ' + new_line]
        restore += ['-c', old_line, '-c', 'end']
    elif operation == "set_mtu":
        name, mtu = scenario["interface"], scenario["mtu"]
        interfaces = baseline["routers"][device]["interfaces"]
        if (name not in interfaces or name in {"lo", baseline.get("management_interface")}
                or type(mtu) is not int or not 576 <= mtu < interfaces[name]["mtu"]
                or policy.get("required_mtu", {}).get(device, {}).get(name) != interfaces[name]["mtu"]):
            raise ValueError("MTU scenario must lower a policy-controlled data interface")
        binding = resolve_next_hop(graph, device, target)
        if binding["status"] != "resolved" or binding["egress_interface"] != f"interface/{device}/{name}":
            raise ValueError("MTU probe must target the directly connected peer")
        inject = ["ip", "link", "set", "dev", name, "mtu", str(mtu)]
        restore = ["ip", "link", "set", "dev", name, "mtu", str(interfaces[name]["mtu"])]
    elif operation == 'set_bgp_preference':
        name, sequence, preference = scenario["route_map"], scenario["sequence"], scenario["local_preference"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                or type(sequence) is not int or not 1 <= sequence <= 65535
                or type(preference) is not int or not 0 <= preference <= 4294967295):
            raise ValueError("invalid BGP route-map or preference")
        required = policy.get("required_bgp_local_preference", {}).get(device, {}).get(f"{name} {sequence}")
        policies = desired["routers"][device]["configuration"].get("routing_policies", [])
        if (type(required) is not int or required == preference
                or policies.count(f"route-map {name} permit {sequence}") != 1
                or policies.count(f"set local-preference {required}") != 1
                or len([line for line in policies if line.startswith("route-map ")]) != 1
                or len([line for line in policies if line.startswith("set local-preference ")]) != 1):
            raise ValueError("BGP scenario requires one policy-controlled route-map and preference")
        if resolve_next_hop(graph, device, target)["status"] != "resolved":
            raise ValueError("BGP probe must target a directly connected peer")
        command_prefix = ["vtysh", "-c", "configure terminal", "-c", f"route-map {name} permit {sequence}", "-c"]
        inject = command_prefix + [f"set local-preference {preference}", "-c", "end"]
        restore = command_prefix + [f"set local-preference {required}", "-c", "end"]
    elif operation == 'replace_bgp_acl':
        acl_name = scenario['acl_name']
        action = scenario['action']
        acl_prefix = str(ipaddress.IPv4Network(scenario['prefix'], strict=True))
        if not isinstance(acl_name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', acl_name) or action not in ('permit', 'deny'):
            raise ValueError('invalid ACL name or action')
        acl_before = desired['routers'][device]['configuration'].get('access_lists', [])
        matching = [entry for entry in acl_before if entry.startswith(f'access-list {acl_name} ')]
        if len(matching) != 1:
            raise ValueError('ACL replacement requires exactly one baseline rule with this name')
        acl_old = matching[0]
        acl_new = f'access-list {acl_name} {action} {acl_prefix}'
        if acl_old == acl_new:
            raise ValueError('replacement ACL must differ from baseline')
        inject = ['vtysh', '-c', 'configure terminal', '-c', 'no ' + acl_old, '-c', acl_new, '-c', 'end']
        restore = ['vtysh', '-c', 'configure terminal', '-c', 'no ' + acl_new, '-c', acl_old, '-c', 'end']
    else:
        name, priority = scenario['interface'], scenario['priority']
        source = str(ipaddress.IPv4Address(scenario['source']))
        destination = str(ipaddress.IPv4Address(scenario['destination']))
        flow = {'device': device, 'interface': name, 'source': source,
                'destination': destination, 'protocol': 'icmp'}
        if (flow not in policy.get('required_traffic_flows', [])
                or name not in baseline['routers'][device].get('traffic_acl_interfaces', [])
                or baseline['routers'][device].get('traffic_acls') != []
                or type(priority) is not int or not 1 <= priority <= 65535
                or destination != target or probe_device == device):
            raise ValueError('traffic ACL scenario is outside monitored policy scope')
        source_owners = [router for router, record in desired['routers'].items()
                         if any(str(ipaddress.ip_interface(address).ip) == source
                                for data in record['configuration']['interfaces'].values()
                                for address in data['addresses'])]
        if source_owners != [probe_device] or resolve_next_hop(graph, device, source)['egress_interface'] != f'interface/{device}/{name}':
            raise ValueError('traffic ACL probe source must be the directly connected peer')
        inject = ['tc', 'filter', 'add', 'dev', name, 'ingress', 'protocol', 'ip', 'pref', str(priority),
                  'flower', 'src_ip', source + '/32', 'dst_ip', destination + '/32', 'ip_proto', 'icmp', 'action', 'drop']
        restore = ['tc', 'qdisc', 'del', 'dev', name, 'clsact']
        traffic_rule = {'interface': name, 'priority': priority, 'source': source + '/32',
                        'destination': destination + '/32', 'protocol': 'icmp', 'action': 'drop'}
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    manifest: dict[str, Any] = {"schema_version": 1, "mode": "scenario_applied_proposal_dry_run",
        "simulated": False, "scenario": scenario, "baseline_sha256": fingerprint(baseline),
        "policy_sha256": fingerprint(policy), "runs": [], "passed": False}
    save(output / "manifest.json", manifest)
    try:
        manifest["containers"] = runner.verify_lab(list(baseline["routers"]), policy["lab_name"])
        manifest["model"] = None if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp") else classifier.preflight()
        for index in range(repetitions):
            directory = output / f"run-{index + 1}"
            directory.mkdir()
            record: dict[str, Any] = {"repetition": index + 1, "restored": False}
            manifest["runs"].append(record)
            before = collect_live_state(list(baseline["routers"]), runner, acl_interfaces=monitored_acl_interfaces(baseline))
            validate_snapshot(before, baseline)
            save(directory / "before.json", before)
            if operation in ('replace_static_route', 'remove_static_route'):
                save(directory / 'baseline.json', baseline)
            raw_before = runner.run(device, ['vtysh', '-c', 'show running-config'])
            (directory / 'running-config-before.txt').write_text(raw_before, encoding='utf-8')
            if operation == "set_bgp_preference":
                save(directory / "bgp-before.json", extract_json(runner.run(device, ["vtysh", "-c", "show bgp ipv4 unicast json"])))
            if report(baseline, before)["drift_count"]:
                raise ValueError("lab is not clean; refusing to modify existing drift")
            initial_probe = probe(runner, probe_device, target)
            save(directory / "probe-before.json", initial_probe)
            record["packet_probes"] = {"before": {
                "transmitted": initial_probe["transmitted"],
                "received": initial_probe["received"],
                "packet_loss_percent": initial_probe["packet_loss_percent"],
                "success": initial_probe["success"]}}
            if not initial_probe["success"]:
                raise ValueError("baseline connectivity check failed")
            if operation == 'flush_neighbor':
                neighbors_before = runner.run(device, ['ip', 'neigh', 'show', 'dev', name, 'to', target])
                if not neighbors_before.strip():
                    raise ValueError('neighbor entry was not learned during baseline probe')
                (directory / 'neighbors-before.txt').write_text(neighbors_before, encoding='utf-8')
            if operation == 'add_traffic_drop':
                qdiscs = extract_json(runner.run(device, ['tc', '-j', 'qdisc', 'show', 'dev', name]))
                if not isinstance(qdiscs, list) or any(q.get('kind') in ('clsact', 'ingress') for q in qdiscs):
                    raise ValueError('existing ingress qdisc prevents scoped ACL experiment')
            dirty = False
            save(directory / "recovery.json", {"device": device,
                "commands": [restore], "note": "Restore the injected change, then recollect and verify baseline/probes."})
            try:
                dirty = True  # command may partially apply before failing
                injection_started = perf_counter()
                if operation == "no_change":
                    pass
                elif operation == 'refresh_bgp':
                    refresh_bgp(runner, device)
                elif operation == 'cosmetic_route':
                    configure(runner, device, cosmetic_line)
                elif operation == "add_static_route":
                    configure(runner, device, line)
                else:
                    if operation == 'add_traffic_drop':
                        runner.run(device, ['tc', 'qdisc', 'add', 'dev', name, 'clsact'])
                    response = runner.run(device, inject)
                    if operation in ("set_bgp_preference", "replace_bgp_acl", "replace_static_route", "remove_static_route") and re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", response, re.I):
                        raise ValueError(f"FRR rejected configuration: {response}")
                    if operation in ("set_bgp_preference", "replace_bgp_acl"):
                        refresh_bgp(runner, device)
                record["injection_ms"] = (perf_counter() - injection_started) * 1000
                if operation == 'flush_neighbor':
                    neighbors_after = runner.run(device, ['ip', 'neigh', 'show', 'dev', name, 'to', target])
                    (directory / 'neighbors-after.txt').write_text(neighbors_after, encoding='utf-8')
                    if neighbors_after.strip():
                        raise ValueError('neighbor entry remained after flush')
                collection_started = perf_counter()
                observed = collect_live_state(list(baseline["routers"]), runner, acl_interfaces=monitored_acl_interfaces(baseline))
                record["collection_ms"] = (perf_counter() - collection_started) * 1000
                validate_snapshot(observed, baseline)
                diff_started = perf_counter()
                result = wire(report(baseline, observed))
                relationships = analyze_relationships(baseline, observed)
                record["graph_diff_and_analysis_ms"] = (perf_counter() - diff_started) * 1000
                record["timing_boundary"] = "injection, collection, and graph diff plus analysis measured separately; excludes validation and SLM"
                save(directory / "observed.json", observed)
                save(directory / "drift.json", result)
                save(directory / "relationships.json", relationships)
                raw_observed = runner.run(device, ['vtysh', '-c', 'show running-config'])
                (directory / 'running-config-observed.txt').write_text(raw_observed, encoding='utf-8')
                text_diff = ''.join(difflib.unified_diff(raw_before.splitlines(keepends=True),
                    raw_observed.splitlines(keepends=True), fromfile='before', tofile='observed'))
                (directory / 'text.diff').write_text(text_diff, encoding='utf-8')
                config_changed = any(before['routers'][router]['configuration'] != observed['routers'][router]['configuration']
                                     for router in baseline['routers'])
                record['baselines'] = {
                    'text_diff': {'detected': bool(text_diff), 'action': 'PROPOSE_REVERT' if text_diff else 'NO_ACTION',
                                  'scope': 'FRR running-config only; kernel interface settings are not included'},
                    'blind_gitops': {'detected': config_changed,
                                     'action': 'PROPOSE_REVERT' if config_changed else 'NO_ACTION',
                                     'mode': 'proposal_only', 'note': 'compares collected configurations directly; no overwrite applied'},
                }
                if operation == "set_bgp_preference":
                    save(directory / "bgp-injected.json", extract_json(runner.run(device, ["vtysh", "-c", "show bgp ipv4 unicast json"])))
                if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp"):
                    expected = []
                elif operation == "add_static_route":
                    expected = [{"kind": "unexpected_object", "object": f"static-route/{device}/{prefix}/{next_hop}/{route['distance']}"}]
                elif operation in ('replace_static_route', 'remove_static_route'):
                    expected = [{'kind': 'missing_object', 'object': f"static-route/{device}/{prefix}/{old_route['next_hop']}/{old_route['distance']}"}]
                    if new_line:
                        expected.append({'kind': 'unexpected_object', 'object': f'static-route/{device}/{prefix}/{next_hop}/{distance}'})
                elif operation == "set_mtu":
                    expected = [{"kind": "attribute_changed", "object": f"interface/{device}/{name}",
                                 "attribute": "mtu", "expected": interfaces[name]["mtu"], "observed": mtu}]
                elif operation == 'set_bgp_preference':
                    expected = [{"kind": "attribute_changed", "object": f"router/{device}",
                                 "attribute": "routing_policies", "expected": sorted(policies),
                                 "observed": sorted(f"set local-preference {preference}" if item == f"set local-preference {required}" else item for item in policies)}]
                elif operation == 'replace_bgp_acl':
                    expected = [{"kind": "attribute_changed", "object": f"router/{device}",
                                 "attribute": "access_lists", "expected": sorted(acl_before),
                                 "observed": sorted(acl_new if item == acl_old else item for item in acl_before)}]
                else:
                    expected = [{'kind': 'attribute_changed', 'object': f'router/{device}', 'attribute': 'traffic_acls',
                                 'expected': [], 'observed': [[name, priority, source + '/32', destination + '/32', 'icmp', 'drop']]}]
                config = observed['routers'][device]['configuration']
                if operation == 'add_static_route':
                    injected_ok = route in config['static_routes']
                elif operation in ('replace_static_route', 'remove_static_route'):
                    injected_ok = old_route not in config['static_routes']
                    if new_line:
                        injected_ok = injected_ok and {'prefix': prefix, 'next_hop': next_hop, 'distance': distance} in config['static_routes']
                elif operation == 'set_mtu':
                    injected_ok = config['interfaces'][name]['mtu'] == mtu
                elif operation == 'set_bgp_preference':
                    injected_ok = f'set local-preference {preference}' in config['routing_policies']
                elif operation == 'replace_bgp_acl':
                    canonical_acl = acl_lines(config['access_lists'])
                    injected_ok = acl_new in canonical_acl and acl_old not in canonical_acl
                elif operation == 'add_traffic_drop':
                    injected_ok = traffic_rule in config['traffic_acls']
                else:
                    injected_ok = True
                record['injection_verified'] = injected_ok
                if not injected_ok:
                    raise ValueError('requested configuration was not observed after injection')
                record['detected'] = bool(result['drift'])
                record['expected_drift'] = scenario.get('ground_truth', {}).get('configuration_drift', bool(expected))
                record['detection_matches_truth'] = record['detected'] == record['expected_drift']
                record['exact_drift_match'] = result['drift'] == expected
                injected_probe = probe(runner, probe_device, target)
                save(directory / "probe-injected.json", injected_probe)
                record["packet_probes"]["injected"] = {
                    "transmitted": injected_probe["transmitted"],
                    "received": injected_probe["received"],
                    "packet_loss_percent": injected_probe["packet_loss_percent"],
                    "success": injected_probe["success"]}
            except BaseException as error:
                record["injection_error"] = f"{type(error).__name__}: {error}"
                raise
            finally:
                if dirty:
                    if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp"):
                        pass
                    elif operation == "add_static_route":
                        configure(runner, device, "no " + line)
                    else:
                        if operation == 'add_traffic_drop':
                            qdiscs = extract_json(runner.run(device, ['tc', '-j', 'qdisc', 'show', 'dev', name]))
                            response = runner.run(device, restore) if any(q.get('kind') == 'clsact' for q in qdiscs) else ''
                        else:
                            response = runner.run(device, restore)
                        if operation in ("set_bgp_preference", "replace_bgp_acl", "replace_static_route", "remove_static_route") and re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", response, re.I):
                            raise ValueError(f"FRR rejected restoration: {response}")
                        if operation in ("set_bgp_preference", "replace_bgp_acl"):
                            refresh_bgp(runner, device)
                    restored = collect_live_state(list(baseline["routers"]), runner, acl_interfaces=monitored_acl_interfaces(baseline))
                    validate_snapshot(restored, baseline)
                    save(directory / "restored.json", restored)
                    if operation == "set_bgp_preference":
                        save(directory / "bgp-restored.json", extract_json(runner.run(device, ["vtysh", "-c", "show bgp ipv4 unicast json"])))
                    restored_probe = probe(runner, probe_device, target)
                    save(directory / "probe-restored.json", restored_probe)
                    record.setdefault("packet_probes", {})["restored"] = {
                        "transmitted": restored_probe["transmitted"],
                        "received": restored_probe["received"],
                        "packet_loss_percent": restored_probe["packet_loss_percent"],
                        "success": restored_probe["success"]}
                    record["restored"] = not report(baseline, restored)["drift_count"] and restored_probe["success"]
                    save(output / "manifest.json", manifest)
                    if not record["restored"]:
                        raise ValueError("cleanup did not restore baseline/connectivity; inspect run artifacts")
            if operation == "set_bgp_preference":
                record["bgp_observations"] = {
                    phase: _bgp_snapshot_summary(json.loads((directory / f"bgp-{phase}.json").read_text()))
                    for phase in ("before", "injected", "restored")}
            if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp"):
                record.update(pipeline_completed=True, classification=None,
                              recommendation="NO_ACTION", ground_truth_match=not record['detected'],
                              proposal_sha256=None)
                continue
            # Restore before inference so model timeouts do not leave drift active.
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            def fact(value: Any, kind: str, reference: str, observed_at: str | None = None) -> dict[str, Any]:
                return {"value": value, "source": {"kind": kind,
                    "ref": str(directory / reference), "simulated": False}, "observed_at": observed_at or stamp}
            evidence = {} if operation == 'replace_bgp_acl' else {
                **({'expected_next_hop': fact(old_route['next_hop'], 'GIT_CONFIG', 'baseline.json')} if operation in ('replace_static_route', 'remove_static_route') else {}),
                **({'actual_next_hop': fact(next_hop, 'FRR_CONFIG', 'observed.json', observed['collected_at'])} if operation == 'replace_static_route' else {}),
                'backup_approved': fact(False, 'POLICY', 'policy.json'),
                'restore_connectivity_verified': fact(True, 'PROBE', 'probe-restored.json', restored_probe['observed_at']),
                'restored_config_verified': fact(True, 'FRR_CONFIG', 'restored.json', restored['collected_at']),
            } if operation in ('replace_static_route', 'remove_static_route') else {
                "actual_next_hop": fact(next_hop, "FRR_CONFIG", "observed.json", observed['collected_at']),
                "backup_approved": fact(False, "POLICY", "policy.json"),
                "restore_connectivity_verified": fact(True, "PROBE", "probe-restored.json", restored_probe['observed_at']),
                "restored_config_verified": fact(True, "FRR_CONFIG", "restored.json", restored['collected_at']),
            } if operation == "add_static_route" else {
                "mtu_required": fact(interfaces[name]["mtu"], "POLICY", "policy.json"),
                "mtu_observed": fact(mtu, "INTERFACE_STATUS", "observed.json", observed['collected_at']),
                "restore_connectivity_verified": fact(True, "PROBE", "probe-restored.json", restored_probe['observed_at']),
                "restored_config_verified": fact(True, "INTERFACE_STATUS", "restored.json", restored['collected_at']),
            } if operation == "set_mtu" else {
                "bgp_preference_required": fact(required, "POLICY", "policy.json"),
                "bgp_preference_observed": fact(preference, "FRR_CONFIG", "observed.json", observed['collected_at']),
                "restore_connectivity_verified": fact(True, "PROBE", "probe-restored.json", restored_probe['observed_at']),
                "restored_config_verified": fact(True, "FRR_CONFIG", "restored.json", restored['collected_at']),
            } if operation == 'set_bgp_preference' else {
                'traffic_policy': fact(flow, 'POLICY', 'policy.json'),
                'traffic_observed': fact(traffic_rule, 'TC_CONFIG', 'observed.json', observed['collected_at']),
                'traffic_blocked': fact(injected_probe['transmitted'] == 3 and injected_probe['received'] == 0, 'PROBE', 'probe-injected.json', injected_probe['observed_at']),
                'traffic_probe_scope': fact(flow, 'PROBE', 'probe-injected.json', injected_probe['observed_at']),
                'restore_connectivity_verified': fact(True, 'PROBE', 'probe-restored.json', restored_probe['observed_at']),
                'restored_config_verified': fact(True, 'TC_CONFIG', 'restored.json', restored['collected_at']),
            }
            if scenario.get('omit_restoration_evidence') is True:
                evidence.pop('restore_connectivity_verified', None)
                evidence.pop('restored_config_verified', None)
            if simulated_context is not None:
                # These are controlled experiment inputs, never live safety evidence.
                for key, kind in [('backup_approved', 'POLICY'), ('primary_reachable', 'PROBE'),
                                  ('backup_reachable', 'PROBE'), ('approval_present', 'APPROVAL_RECORD'),
                                  ('approval_revoked', 'APPROVAL_RECORD')]:
                    if key in simulated_context:
                        evidence[key] = {'value': simulated_context[key], 'source': {'kind': kind,
                            'ref': 'scenario:' + scenario['scenario_id'], 'simulated': True}, 'observed_at': stamp}
                    else:
                        evidence.pop(key, None)
            save(directory / "policy.json", policy)
            decision = run_pipeline(baseline, observed, policy, classifier,
                scenario_id=scenario["scenario_id"], device=device, evidence=evidence,
                baseline_text=baseline_text, baseline_path=baseline_path)
            save(directory / "decision.json", decision)
            (directory / "proposal.patch").write_text(decision["proposal"]["patch"], encoding="utf-8")
            record["pipeline_completed"] = decision["error"] is None
            evaluated = decision['validation']['recommendation']
            record["classification"] = evaluated['classification'] if evaluated else None
            record["recommendation"] = evaluated['recommendation'] if evaluated else 'NO_ACTION'
            expected_action = "REVIEW_REQUIRED" if operation in ("set_bgp_preference", "replace_bgp_acl") or scenario.get('omit_restoration_evidence') is True else "PROPOSE_REVERT"
            expected_class = "UNCERTAIN" if operation == "replace_bgp_acl" else "POLICY_VIOLATION"
            if 'ground_truth' in scenario:
                expected_class = scenario['ground_truth']['classification']
                expected_action = scenario['ground_truth']['recommendation']
            record['ground_truth'] = {'classification': expected_class, 'recommendation': expected_action}
            record["ground_truth_match"] = record["classification"] == expected_class and record["recommendation"] == expected_action
            record["proposal_sha256"] = fingerprint(decision["proposal"]["patch"])
        signatures = {(row["classification"], row["recommendation"], row["proposal_sha256"])
                      for row in manifest["runs"]}
        manifest["consistent"] = len(signatures) == 1 if repetitions > 1 else None
        manifest["passed"] = (repetitions == 1 or manifest["consistent"]) and all(
            row["restored"] and row["pipeline_completed"] and row["ground_truth_match"] for row in manifest["runs"])
    except BaseException as error:
        manifest["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        manifest["packet_loss_summary"] = {}
        for phase in ("before", "injected", "restored"):
            samples = [run.get("packet_probes", {}).get(phase) for run in manifest["runs"]]
            samples = [sample for sample in samples if sample is not None]
            sent = sum(sample["transmitted"] for sample in samples)
            received = sum(sample["received"] for sample in samples)
            manifest["packet_loss_summary"][phase] = {
                "samples": len(samples), "transmitted": sent, "received": received,
                "packet_loss_percent": round(100 * (sent - received) / sent, 3) if sent else None}
        save(output / "manifest.json", manifest)
    return manifest

