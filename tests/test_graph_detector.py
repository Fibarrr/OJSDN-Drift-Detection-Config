import json
from pathlib import Path
import unittest

from drift_detection.detector import detect_drift
from drift_detection.experiments import apply_mutations
from drift_detection.graph import (intended_state, validate_snapshot, analyze_relationships,
                                   build_relationship_graph, resolve_next_hop)

FIXTURES = Path(__file__).parent / 'fixtures'


def read(name):
    return json.loads((FIXTURES / name).read_text())


def observation(sid):
    scenario = next(item for item in read('scenarios.json') if item['scenario_id'] == sid)
    return apply_mutations(read('observed.json'), scenario['mutations'])


def fixture():
    baseline = {
        "management_interface": "eth0",
        "ospf": {"area": "0.0.0.0", "passive_interfaces": ["lo"]},
        "routers": {
            "r1": {
                "router_id": "10.255.0.1",
                "interfaces": {
                    "lo": {"addresses": ["10.255.0.1/32"], "admin_up": True, "mtu": 65536},
                    "eth1": {"addresses": ["10.0.12.1/30"], "admin_up": True, "mtu": 9500},
                },
                "static_routes": [],
                "ospf": {"networks": ["10.0.12.0/30", "10.255.0.1/32"]},
            }
        },
    }
    router = {
        "configuration": {
            "interfaces": {
                "eth0": {"addresses": ["172.20.20.3/24"], "admin_up": True, "mtu": 1500},
                "eth1": {"addresses": ["10.0.12.1/30"], "admin_up": True, "mtu": 9500},
                "lo": {"addresses": ["10.255.0.1/32"], "admin_up": True, "mtu": 65536},
            },
            "static_routes": [],
            "ospf": {
                "router_id": "10.255.0.1",
                "networks": [
                    {"prefix": "10.255.0.1/32", "area": "0.0.0.0"},
                    {"prefix": "10.0.12.0/30", "area": "0.0.0.0"},
                ],
                "passive_interfaces": ["lo"],
            },
        },
        "operational": {"routing_table": []},
    }
    return baseline, {"routers": {"r1": router}}


class GraphDetectorTests(unittest.TestCase):
    def test_same_semantics_ignore_order_and_dynamic_route_table(self):
        baseline, observed = fixture()
        observed["routers"]["r1"]["operational"]["routing_table"] = [
            {"prefix": "10.0.12.0/30", "protocol": "ospf", "next_hops": []}
        ]
        self.assertEqual(detect_drift(baseline, observed), [])

    def test_mtu_change_is_detected(self):
        baseline, observed = fixture()
        observed["routers"]["r1"]["configuration"]["interfaces"]["eth1"]["mtu"] = 9000
        drift = detect_drift(baseline, observed)
        self.assertTrue(any(item.get("attribute") == "mtu" for item in drift))

    def test_interface_address_change_is_detected(self):
        baseline, observed = fixture()
        observed["routers"]["r1"]["configuration"]["interfaces"]["eth1"]["addresses"] = ["10.0.12.5/30"]
        drift = detect_drift(baseline, observed)
        self.assertTrue(any(item.get("attribute") == "addresses" for item in drift))

    def test_bgp_and_filter_policy_changes_are_graph_drift(self):
        baseline, observed = fixture()
        router = baseline["routers"]["r1"]
        router["bgp"] = ["router bgp 65001", "neighbor 10.255.0.2 remote-as 65002"]
        router["access_lists"] = ["ip prefix-list LO seq 10 permit 10.255.0.0/24 le 32"]
        router["routing_policies"] = ["route-map EDGE-IN permit 10", "set local-preference 100"]
        state = intended_state(baseline)
        observed["routers"]["r1"]["configuration"].update(state["routers"]["r1"]["configuration"])
        observed["routers"]["r1"]["configuration"]["routing_policies"][-1] = "set local-preference 200"
        drift = detect_drift(baseline, observed)
        self.assertEqual(drift, [{"kind": "attribute_changed", "object": "router/r1",
            "attribute": "routing_policies",
            "expected": ("route-map EDGE-IN permit 10", "set local-preference 100"),
            "observed": ("route-map EDGE-IN permit 10", "set local-preference 200")}])

    def test_static_route_addition_is_detected(self):
        baseline, observed = fixture()
        observed["routers"]["r1"]["configuration"]["static_routes"] = [
            {"prefix": "203.0.113.0/24", "next_hop": "10.0.12.2", "distance": 1}
        ]
        drift = detect_drift(baseline, observed)
        self.assertTrue(any("static-route/r1/203.0.113.0/24" in item.get("object", "") for item in drift))

    def test_static_route_deletion_is_detected(self):
        baseline, observed = fixture()
        route = {"prefix": "203.0.113.0/24", "next_hop": "10.0.12.2", "distance": 1}
        baseline["routers"]["r1"]["static_routes"] = [route]
        drift = detect_drift(baseline, observed)
        self.assertTrue(any(item.get("kind") == "missing_object" and "static-route/r1/203.0.113.0/24" in item.get("object", "") for item in drift))


class RelationshipTests(unittest.TestCase):
    def test_intent_adapter_matches_independent_canonical_fixture(self):
        self.assertEqual(intended_state(read('baseline.json')), read('canonical_state.json'))

    def test_next_hop_changes_peer_and_egress(self):
        result = analyze_relationships(read('baseline.json'), observation('S05'))
        binding = result['static_route_bindings'][0]
        self.assertEqual(binding['expected'][0]['peer'], 'r2')
        self.assertEqual(binding['expected'][0]['egress_interface'], 'interface/r1/eth1')
        self.assertEqual(binding['observed'][0]['peer'], 'r3')
        self.assertEqual(binding['observed'][0]['egress_interface'], 'interface/r1/eth2')
        self.assertIs(result['forwarding_verified'], False)
        graph = build_relationship_graph(observation('S05'))
        route = 'static-route/r1/203.0.113.0/24/10.0.13.2/1'
        self.assertEqual(graph.edges[route, 'interface/r1/eth2']['relation'], 'uses_interface')
        self.assertEqual(graph.edges[route, 'router/r3']['relation'], 'next_hop')

    def test_mtu_mismatch_identifies_two_endpoints(self):
        result = analyze_relationships(read('baseline.json'), observation('S03'))
        mismatch = next(item for item in result['mtu_mismatches'] if item['state'] == 'observed')
        self.assertEqual(mismatch['interfaces'], ['interface/r1/eth1', 'interface/r2/eth1'])
        self.assertEqual(set(mismatch['mtus']), {9000, 9500})

    def test_unknown_and_admin_down_next_hops_are_not_reachable_claims(self):
        state = read('observed.json')
        graph = build_relationship_graph(state)
        self.assertEqual(resolve_next_hop(graph, 'r1', '10.0.12.99')['status'], 'unresolved')
        self.assertEqual(resolve_next_hop(graph, 'r1', '10.0.12.3')['status'], 'peer_unknown')
        state['routers']['r1']['configuration']['interfaces']['eth1']['admin_up'] = False
        graph = build_relationship_graph(state)
        self.assertEqual(resolve_next_hop(graph, 'r1', '10.0.12.2')['status'], 'unresolved')

    def test_duplicate_peer_address_is_ambiguous(self):
        state = read('observed.json')
        state['routers']['r3']['configuration']['interfaces']['eth1']['addresses'] = ['10.0.12.2/30']
        self.assertEqual(resolve_next_hop(build_relationship_graph(state), 'r1', '10.0.12.2')['status'], 'ambiguous')

    def test_partial_snapshot_inventory_is_rejected(self):
        state = read('observed.json')
        del state['routers']['r2']
        with self.assertRaisesRegex(ValueError, 'inventory'):
            validate_snapshot(state, read('baseline.json'))

if __name__ == '__main__':
    unittest.main()
