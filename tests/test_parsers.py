import unittest
from pathlib import Path

import yaml

from drift_detection.parsers import (
    extract_json,
    normalize_interfaces,
    normalize_operational_routes,
    parse_running_config,
)


class ParserTests(unittest.TestCase):
    def test_extra_link_baseline_matches_router_configuration(self):
        root = Path(__file__).resolve().parents[1]
        baseline = yaml.safe_load((root / 'intent/ring-6-plus-r1-r4-baseline.yml').read_text())
        topology = yaml.safe_load((root / 'topology/ring-6-plus-r1-r4.clab.yml').read_text())
        self.assertEqual(len(baseline['routers']), 6)
        self.assertIn({'endpoints': ['r1:eth3', 'r4:eth3']}, topology['topology']['links'])
        for router in ('r1', 'r4'):
            parsed = parse_running_config((root / 'topology/configs-ring-6-plus-r1-r4' / router / 'frr.conf').read_text())
            expected = [{'prefix': prefix, 'area': baseline['ospf']['area']}
                        for prefix in sorted(baseline['routers'][router]['ospf']['networks'])]
            self.assertEqual(parsed['ospf']['networks'], expected)
            self.assertIn('10.0.14.0/30', baseline['routers'][router]['ospf']['networks'])

    def test_six_router_configs_match_declared_bgp_acl_and_ospf_intent(self):
        root = Path(__file__).resolve().parents[1]
        baseline = yaml.safe_load((root / "intent/ring-6-baseline.yml").read_text(encoding="utf-8"))
        for router, intent in baseline["routers"].items():
            with self.subTest(router=router):
                parsed = parse_running_config(
                    (root / "topology/configs" / router / "frr.conf").read_text(encoding="utf-8")
                )
                self.assertEqual(parsed["static_routes"], intent["static_routes"])
                self.assertEqual(parsed["bgp"], sorted(intent["bgp"]))
                self.assertEqual(parsed["access_lists"], sorted(intent["access_lists"]))
                self.assertEqual(parsed["routing_policies"], sorted(intent["routing_policies"]))
                self.assertEqual(parsed["ospf"]["router_id"], intent["router_id"])
                self.assertEqual(parsed["ospf"]["networks"], [
                    {"prefix": prefix, "area": baseline["ospf"]["area"]}
                    for prefix in sorted(intent["ospf"]["networks"])
                ])
                self.assertEqual(parsed["ospf"]["passive_interfaces"],
                                 intent["ospf"].get("passive_interfaces", baseline["ospf"]["passive_interfaces"]))

    def test_bracketed_flags_and_unknown_mtu_are_preserved(self):
        parsed = normalize_interfaces({"eth1": {"flags": "<UP,BROADCAST,LOWER_UP>", "ipAddresses": []}})
        self.assertTrue(parsed["eth1"]["admin_up"])
        self.assertTrue(parsed["eth1"]["oper_up"])
        self.assertIsNone(parsed["eth1"]["mtu"])

    def test_missing_status_is_not_invented(self):
        with self.assertRaisesRegex(ValueError, "missing administrative"):
            normalize_interfaces({"eth1": {"mtu": 1500}})

    def test_unsupported_static_route_is_not_silently_dropped(self):
        for line in ("ip route vrf blue 203.0.113.0/24 10.0.0.2",
                     "ip route 203.0.113.0/24 10.0.0.2 tag 10"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                parse_running_config(line)

    def test_acl_blocks_are_not_silently_dropped(self):
        with self.assertRaisesRegex(ValueError, 'unsupported ACL block'):
            parse_running_config('ip access-list TEST\n 10 permit ip any any\n')

    def test_numeric_ospf_area_is_normalized(self):
        config = parse_running_config("router ospf\n network 10.0.0.0/30 area 0\n")
        self.assertEqual(config["ospf"]["networks"], [{"prefix": "10.0.0.0/30", "area": "0.0.0.0"}])

    def test_json_extractor_ignores_vtysh_warning(self):
        self.assertEqual(extract_json("% warning\n{\"eth1\": {\"mtu\": 1500}}"), {"eth1": {"mtu": 1500}})

    def test_interface_normalization_sorts_ipv4_and_separates_oper_state(self):
        parsed = normalize_interfaces(
            {
                "eth1": {
                    "administrativeStatus": "up",
                    "operationalStatus": "down",
                    "mtu": 1500,
                    "ipAddresses": [
                        {"address": "2001:db8::1/64"},
                        {"address": "10.0.0.1/30"},
                    ],
                }
            }
        )
        self.assertEqual(parsed["eth1"], {"addresses": ["10.0.0.1/30"], "admin_up": True, "oper_up": False, "mtu": 1500})

    def test_operational_route_order_is_normalized(self):
        parsed = normalize_operational_routes(
            {
                "10.0.0.0/24": [
                    {
                        "prefix": "10.0.0.0/24",
                        "protocol": "ospf",
                        "selected": True,
                        "installed": True,
                        "nexthops": [
                            {"ip": "10.0.0.3", "interfaceName": "eth2"},
                            {"ip": "10.0.0.2", "interfaceName": "eth1"},
                        ],
                    }
                ]
            }
        )
        self.assertEqual(parsed[0]["next_hops"][0]["ip"], "10.0.0.2")

    def test_running_config_extracts_bgp_local_preference_and_acl_policy(self):
        parsed = parse_running_config(
            """router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.255.0.2 remote-as 65002
 address-family ipv4 unicast
  neighbor 10.255.0.2 route-map EDGE-IN in
 exit-address-family
!
ip prefix-list LOOPBACKS seq 10 permit 10.255.0.0/24 le 32
route-map EDGE-IN permit 10
 match ip address prefix-list LOOPBACKS
 set local-preference 175
!
access-list MGMT permit 10.0.0.0/8
"""
        )
        self.assertIn("router bgp 65001", parsed["bgp"])
        self.assertIn("set local-preference 175", parsed["routing_policies"])
        self.assertIn("ip prefix-list LOOPBACKS seq 10 permit 10.255.0.0/24 le 32", parsed["access_lists"])
        self.assertIn("access-list MGMT permit 10.0.0.0/8", parsed["access_lists"])

    def test_indented_bgp_separator_keeps_address_family(self):
        parsed = parse_running_config("router bgp 65000\n neighbor 10.0.0.2 remote-as 65000\n !\n address-family ipv4 unicast\n  network 10.0.0.0/24\n exit-address-family\nexit\n")
        self.assertIn("address-family ipv4 unicast", parsed["bgp"])
        self.assertIn("network 10.0.0.0/24", parsed["bgp"])

    def test_running_config_extracts_static_and_ospf_config(self):
        parsed = parse_running_config(
            """Building configuration...
Current configuration:
ip route 203.0.113.0/24 10.0.0.2 5
router ospf
 ospf router-id 10.255.0.1
 passive-interface lo
 network 10.0.0.0/255.255.255.252 area 0.0.0.0
!
"""
        )
        self.assertEqual(parsed["static_routes"], [{"prefix": "203.0.113.0/24", "next_hop": "10.0.0.2", "distance": 5}])
        self.assertEqual(parsed["ospf"]["router_id"], "10.255.0.1")
        self.assertEqual(parsed["ospf"]["networks"], [{"prefix": "10.0.0.0/30", "area": "0.0.0.0"}])
        self.assertEqual(parsed["ospf"]["passive_interfaces"], ["lo"])


if __name__ == "__main__":
    unittest.main()
