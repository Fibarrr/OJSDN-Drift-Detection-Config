from copy import deepcopy
import json
from pathlib import Path
import unittest

import yaml

from drift_detection.collector import collect_live_state
from drift_detection.contracts import ContractError, validate_contract, validate_exchange
from drift_detection.detector import report
from drift_detection.parsers import parse_running_config


FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parents[1]


def read(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class ContractTests(unittest.TestCase):
    def test_canonical_intent_and_observation_examples(self):
        for name in ("canonical_state.json", "observed.json"):
            with self.subTest(name=name):
                validate_contract("canonical_state", read(name))
        state = read("canonical_state.json")
        self.assertEqual(report(read("baseline.json"), state)["drift"], [])

    def test_scenarios_match_independent_golden_reports(self):
        truth = {case["scenario_id"]: case for case in read("ground_truth.json")}
        scenarios = read("scenarios.json")
        self.assertEqual({case["scenario_id"] for case in scenarios}, set(truth))
        for scenario in scenarios:
            sid = scenario["scenario_id"]
            with self.subTest(scenario=sid):
                observed = read("observed.json")  # reset before every case
                for mutation in scenario["mutations"]:
                    parent = observed
                    for part in mutation["path"][:-1]:
                        parent = parent[part]
                    parent[mutation["path"][-1]] = deepcopy(mutation["value"])
                validate_contract("canonical_state", observed)
                result = report(read("baseline.json"), observed)
                validate_contract("drift_report", result)
                self.assertEqual(result, truth[sid]["expected_report"])
                self.assertEqual(bool(result["drift"]), truth[sid]["configuration_drift"])
                expected = truth[sid]["expected_recommendation"]
                if expected is not None:
                    context = read(f"contexts/{sid}.json")
                    self.assertEqual(context["drift_report"], result)
                    validate_exchange(context, expected)
                    self.assertTrue(all(item["source"]["simulated"]
                                        for item in context["evidence"].values()))

    def test_cosmetic_raw_configuration_has_same_parsed_semantics(self):
        before = (FIXTURES / "cosmetic/before.conf").read_text()
        after = (FIXTURES / "cosmetic/after.conf").read_text()
        self.assertNotEqual(before, after)
        parsed = parse_running_config(before)
        self.assertEqual(parsed, parse_running_config(after))
        config = read("observed.json")["routers"]["r1"]["configuration"]
        self.assertEqual(parsed["static_routes"], config["static_routes"])
        self.assertEqual(parsed["ospf"], config["ospf"])

    def test_collector_output_conforms_using_command_fixture(self):
        class Runner:
            def run(self, router, command):
                if command[-1] == "show interface json":
                    return json.dumps({"lo": {"administrativeStatus": "up",
                        "operationalStatus": "up", "mtu": 65536,
                        "ipAddresses": [{"address": "10.255.0.1/32"}]}})
                if command[-1] == "show ip route json":
                    return "{}"
                if command[-1] == "show running-config":
                    return "router ospf\n ospf router-id 10.255.0.1\n"
                raise AssertionError(command)

        validate_contract("canonical_state", collect_live_state(
            ["r1"], runner=Runner(), collected_at="2026-11-19T12:00:00Z"))

    def test_reject_invalid_canonical_fields(self):
        cases = [
            (["schema_version"], "1.0"),
            (["schema_version"], 2),
            (["schema_version"], True),
            (["collected_at"], "2026-11-19T12:00:00"),
            (["collected_at"], "2026-02-30T12:00:00Z"),
            (["routers", "r1", "configuration", "interfaces", "eth1", "admin_up"], "up"),
            (["routers", "r1", "configuration", "interfaces", "eth1", "mtu"], 0),
            (["routers", "r1", "configuration", "interfaces", "eth1", "addresses"], ["999.0.0.1/30"]),
            (["routers", "r1", "configuration", "static_routes", 0, "prefix"], "203.0.113.1/24"),
            (["routers", "r1", "configuration", "static_routes", 0, "distance"], 256),
        ]
        for path, value in cases:
            with self.subTest(path=path, value=value):
                payload = read("observed.json")
                parent = payload
                for part in path[:-1]:
                    parent = parent[part]
                parent[path[-1]] = value
                with self.assertRaises(ContractError):
                    validate_contract("canonical_state", payload)

    def test_reject_missing_unknown_and_non_json_fields(self):
        for change in ("missing", "unknown", "nan", "tuple", "bad-key"):
            with self.subTest(change=change):
                payload = read("observed.json")
                if change == "missing":
                    del payload["routers"]["r1"]["configuration"]["static_routes"]
                elif change == "unknown":
                    payload["execute"] = "docker exec"
                elif change == "nan":
                    payload["routers"]["r1"]["configuration"]["interfaces"]["eth1"]["mtu"] = float("nan")
                elif change == "tuple":
                    payload["routers"] = ()
                else:
                    payload[1] = "not a JSON object key"
                with self.assertRaises(ContractError):
                    validate_contract("canonical_state", payload)

    def test_reject_bad_report_and_nested_count(self):
        context = read("contexts/S05.json")
        for mutation in ("count", "kind", "attribute", "foreign-device"):
            with self.subTest(mutation=mutation):
                payload = deepcopy(context)
                drift = payload["drift_report"]
                if mutation == "count":
                    drift["drift_count"] = 99
                elif mutation == "kind":
                    drift["drift"][0]["kind"] = "route_broken"
                elif mutation == "attribute":
                    drift["drift"][0] = {"kind": "attribute_changed",
                        "object": "interface/r1/eth1", "attribute": "mtu", "expected": 9500}
                else:
                    drift["drift"][0]["object"] = "router/r2"
                with self.assertRaises(ContractError):
                    validate_contract("decision_context", payload)

    def test_reject_response_identity_unknown_evidence_and_actions(self):
        context = read("contexts/S05.json")
        expected = next(case["expected_recommendation"] for case in read("ground_truth.json")
                        if case["scenario_id"] == "S05")
        changes = {"scenario_id": "S99", "drift_id": "another-drift", "device": "r2",
            "policy_id": "unknown", "classification": "SAFE", "recommendation": "EXECUTE",
            "evidence_refs": ["made_up"], "decision_time_ms": -1, "shell_command": "vtysh"}
        for key, value in changes.items():
            with self.subTest(key=key):
                payload = {**expected, key: value}
                with self.assertRaises(ContractError):
                    validate_exchange(context, payload)

    def test_evidence_requires_source_and_simulation_marker(self):
        for mutation in ("source", "simulated", "kind", "timestamp"):
            with self.subTest(mutation=mutation):
                context = read("contexts/S05.json")
                evidence = context["evidence"]["primary_reachable"]
                if mutation == "source":
                    del evidence["source"]
                elif mutation == "simulated":
                    del evidence["source"]["simulated"]
                elif mutation == "kind":
                    evidence["source"]["kind"] = "MODEL_GUESS"
                else:
                    evidence["observed_at"] = "yesterday"
                with self.assertRaises(ContractError):
                    validate_contract("decision_context", context)

    def test_emergency_ground_truth_is_backed_by_fixture_policy(self):
        policy = yaml.safe_load((ROOT / "tests/fixtures/policy.yml").read_text())
        context = read("contexts/S05.json")
        evidence = context["evidence"]
        approved = policy["approved_backups"][0]
        self.assertEqual(context["policy_id"], policy["policy_id"])
        self.assertEqual(context["device"], approved["device"])
        route = read("baseline.json")["routers"][approved["device"]]["static_routes"][0]
        self.assertEqual(route["prefix"], approved["prefix"])
        self.assertEqual(evidence["expected_next_hop"]["value"], approved["primary_next_hop"])
        self.assertEqual(evidence["actual_next_hop"]["value"], approved["backup_next_hop"])
        self.assertIs(evidence["primary_reachable"]["value"], False)
        for key in ("backup_reachable", "backup_approved", "approval_present"):
            self.assertIs(evidence[key]["value"], True)
        self.assertNotIn("approval_present", read("contexts/S06.json")["evidence"])
        conflict = read("contexts/S07.json")["evidence"]
        self.assertIs(conflict["approval_present"]["value"], True)
        self.assertIs(conflict["approval_revoked"]["value"], True)

    def test_unknown_contract_is_rejected(self):
        with self.assertRaises(ContractError):
            validate_contract("anything", {})

    def test_violation_ground_truth_matches_policy_parameters(self):
        policy = yaml.safe_load((ROOT / "tests/fixtures/policy.yml").read_text())
        truth = {case["scenario_id"]: case for case in read("ground_truth.json")}
        mtu = read("contexts/S03.json")["evidence"]
        self.assertEqual(mtu["mtu_required"]["value"], policy["required_mtu"]["r1"]["eth1"])
        self.assertNotEqual(mtu["mtu_required"]["value"], mtu["mtu_observed"]["value"])
        self.assertIs(mtu["restore_connectivity_verified"]["value"], True)
        self.assertEqual(truth["S03"]["expected_recommendation"]["recommendation"], "PROPOSE_REVERT")
        unapproved = read("contexts/S04.json")["evidence"]
        self.assertNotIn(unapproved["actual_next_hop"]["value"],
                         [entry["backup_next_hop"] for entry in policy["approved_backups"]])
        self.assertIs(unapproved["backup_approved"]["value"], False)
        self.assertNotIn("restore_connectivity_verified", unapproved)
        self.assertEqual(truth["S04"]["expected_recommendation"]["recommendation"], "REVIEW_REQUIRED")


if __name__ == "__main__":
    unittest.main()
