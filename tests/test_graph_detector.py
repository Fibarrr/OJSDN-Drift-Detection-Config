import json
from pathlib import Path
import unittest
from drift_detection.graph import _acl_lines, _bgp_lines, evaluate_standard_acl, evaluate_traffic_acl

from drift_detection.detector import detect_drift
from drift_detection.evaluation.replay import apply_mutations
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
    def test_traffic_acl_first_matching_priority_controls_action(self):
        flow = {'interface': 'eth1', 'source': '10.0.0.2', 'destination': '10.0.0.1', 'protocol': 'icmp'}
        common = {'interface': 'eth1', 'source': '10.0.0.2/32', 'destination': '10.0.0.1/32', 'protocol': 'icmp'}
        allow = {**common, 'priority': 10, 'action': 'pass'}
        deny = {**common, 'priority': 20, 'action': 'drop'}
        self.assertEqual(evaluate_traffic_acl([deny, allow], flow)['result'], 'permit')
        self.assertEqual(evaluate_traffic_acl([{**deny, 'priority': 5}, allow], flow)['result'], 'deny')

    def test_standard_acl_order_implicit_deny_and_unknown(self):
        rules = ['access-list A seq 10 permit 10.0.0.0/8',
                 'access-list A seq 5 deny 10.1.0.0/16']
        self.assertEqual(evaluate_standard_acl(rules, 'A', '10.1.2.3')['result'], 'deny')
        self.assertEqual(evaluate_standard_acl(rules, 'A', '10.2.2.3')['result'], 'permit')
        self.assertEqual(evaluate_standard_acl(rules, 'A', '192.0.2.1')['result'], 'deny')
        self.assertEqual(evaluate_standard_acl(['access-list A permit 10.0.0.0/8'], 'A', '10.1.2.3')['result'], 'permit')
        self.assertEqual(evaluate_standard_acl(['access-list A seq 5 permit tcp any'], 'A', '10.0.0.1')['result'], 'unknown')
        self.assertEqual(evaluate_standard_acl([], 'A', '10.0.0.1')['result'], 'unknown')

    def test_frr_default_bgp_activation_and_acl_sequence(self):
        base = ["neighbor 10.0.0.2 remote-as 65000", "address-family ipv4 unicast"]
        self.assertEqual(_bgp_lines(base), _bgp_lines(base + ["neighbor 10.0.0.2 activate"]))
        disabled = base + ["no bgp default ipv4-unicast"]
        self.assertNotEqual(_bgp_lines(disabled), _bgp_lines(disabled + ["neighbor 10.0.0.2 activate"]))
        mixed = base + ["address-family ipv6 unicast"]
        self.assertNotEqual(_bgp_lines(mixed), _bgp_lines(mixed + ["neighbor 10.0.0.2 activate"]))
        self.assertEqual(_acl_lines(["access-list A permit 10.0.0.0/8"]),
                         _acl_lines(["access-list A seq 5 permit 10.0.0.0/8"]))
        self.assertNotEqual(_acl_lines(["access-list A seq 5 permit any", "access-list A seq 10 deny any"]),
                            _acl_lines(["access-list A seq 10 permit any", "access-list A seq 5 deny any"]))
        with self.assertRaisesRegex(ValueError, 'order is unknown'):
            _acl_lines(['access-list A permit any', 'access-list A deny any'])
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
    def test_traffic_acl_detects_drop_and_explains_targeted_flow(self):
        baseline = read('baseline.json')
        baseline['routers']['r1']['traffic_acl_interfaces'] = ['eth1']
        baseline['routers']['r1']['traffic_acls'] = []
        observed = intended_state(baseline)
        observed['routers']['r1']['configuration']['traffic_acls'] = [{
            'interface': 'eth1', 'priority': 100, 'source': '10.0.12.2/32',
            'destination': '10.0.12.1/32', 'protocol': 'icmp', 'action': 'drop'}]
        flow = {'device': 'r1', 'interface': 'eth1', 'source': '10.0.12.2',
                'destination': '10.0.12.1', 'protocol': 'icmp'}
        result = analyze_relationships(baseline, observed, traffic_test_flows=[flow])
        self.assertEqual(result['traffic_test_flows'][0]['expected']['result'], 'permit')
        self.assertEqual(result['traffic_test_flows'][0]['observed']['result'], 'deny')
        self.assertTrue(any(item.get('attribute') == 'traffic_acls' for item in detect_drift(baseline, observed)))
        del observed['routers']['r1']['configuration']['traffic_acls']
        with self.assertRaisesRegex(ValueError, 'not collected'):
            detect_drift(baseline, observed)

    def test_acl_flow_reports_configuration_change_without_claiming_forwarding(self):
        baseline = read('baseline.json')
        baseline['routers']['r1']['access_lists'] = ['access-list A seq 5 deny 10.1.0.0/16',
                                                      'access-list A seq 10 permit 10.0.0.0/8']
        observed = intended_state(baseline)
        observed['routers']['r1']['configuration']['access_lists'] = ['access-list A seq 5 permit 10.0.0.0/8',
                                                                        'access-list A seq 10 deny 10.1.0.0/16']
        result = analyze_relationships(baseline, observed, acl_test_flows=[{
            'device': 'r1', 'acl': 'A', 'source': '10.1.2.3'}])
        self.assertEqual(result['acl_test_flows'][0]['expected']['result'], 'deny')
        self.assertEqual(result['acl_test_flows'][0]['observed']['result'], 'permit')
        self.assertIs(result['forwarding_verified'], False)

    def test_bgp_preference_links_peer_and_reports_ambiguous_policy(self):
        baseline = read('baseline.json')
        router = baseline['routers']['r1']
        router['bgp'] = ['neighbor 10.0.12.2 route-map EDGE in']
        router['routing_policies'] = ['route-map EDGE permit 10', 'set local-preference 100']
        observed = intended_state(baseline)
        policy = observed['routers']['r1']['configuration']['routing_policies']
        policy[policy.index('set local-preference 100')] = 'set local-preference 200'
        change = analyze_relationships(baseline, observed)['bgp_preference_bindings'][0]
        self.assertEqual(change['expected'][0]['local_preference'], 100)
        self.assertEqual(change['observed'][0]['local_preference'], 200)
        self.assertEqual(change['observed'][0]['peer'], '10.0.12.2')
        policy.append('route-map OTHER permit 10')
        change = analyze_relationships(baseline, observed)['bgp_preference_bindings'][0]
        self.assertEqual(change['observed'][0]['status'], 'unknown')
        self.assertIsNone(change['observed'][0]['local_preference'])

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

    def test_missing_mtu_on_shared_subnet_is_unknown(self):
        baseline = read('baseline.json')
        observed = read('observed.json')
        observed['routers']['r1']['configuration']['interfaces']['eth1']['mtu'] = None
        result = analyze_relationships(baseline, observed)
        unknown = next(item for item in result['mtu_unknown'] if item['state'] == 'observed'
                       and 'interface/r1/eth1' in item['interfaces'])
        self.assertIsNone(unknown['mtus'][unknown['interfaces'].index('interface/r1/eth1')])
        self.assertFalse(any(item['state'] == 'observed' and item['interfaces'] == unknown['interfaces']
                             for item in result['mtu_mismatches']))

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
