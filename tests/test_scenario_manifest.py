import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ScenarioManifestTests(unittest.TestCase):
    def test_manifest_has_one_entry_for_each_scenario_and_preserves_adapters(self):
        manifest = json.loads((ROOT / "research/scenarios/scenario-manifest.json").read_text())
        lab = json.loads((ROOT / "research/scenarios/lab-scenarios.json").read_text())
        fixtures = json.loads(
            (ROOT / "research/fixtures/scenarios.json").read_text()
        )
        ground_truth = json.loads(
            (ROOT / "research/fixtures/ground_truth.json").read_text()
        )

        entries = manifest["scenarios"]
        self.assertEqual(len(entries), 40)
        ids = [entry["scenario_id"] for entry in entries]
        self.assertEqual(ids, [f"S{i:02d}" for i in range(40)])
        self.assertEqual(ids, [item["scenario_id"] for item in lab])
        self.assertEqual(ids, [item["scenario_id"] for item in fixtures])
        self.assertEqual(ids, [item["scenario_id"] for item in ground_truth])

        for entry, lab_case, fixture_case, truth in zip(
            entries, lab, fixtures, ground_truth
        ):
            self.assertEqual(
                entry["adapters"]["lab"]["operation"], lab_case["operation"]
            )
            self.assertEqual(
                entry["adapters"]["fixture"]["mutation_count"],
                len(fixture_case["mutations"]),
            )
            self.assertEqual(entry["configuration_drift"], truth["configuration_drift"])

    def test_manifest_uses_separate_taxonomy_fields(self):
        manifest = json.loads((ROOT / "research/scenarios/scenario-manifest.json").read_text())
        mutation_types = {
            "NO_CHANGE",
            "COSMETIC",
            "OPERATIONAL_ONLY",
            "STATIC_ROUTE",
            "MTU",
            "BGP_LOCAL_PREFERENCE",
            "ACL",
        }
        classifications = {None, "COSMETIC", "VALID_EMERGENCY", "POLICY_VIOLATION", "UNCERTAIN"}
        actions = {"NO_ACTION", "PROPOSE_GIT_UPDATE", "PROPOSE_REVERT", "REVIEW_REQUIRED"}

        for entry in manifest["scenarios"]:
            self.assertIn(entry["mutation_type"], mutation_types)
            self.assertIn(entry["classification"], classifications)
            self.assertIn(entry["expected_action"], actions)
            self.assertEqual(entry["execution_modes"], ["LIVE_LAB", "FIXTURE_ONLY"])


if __name__ == "__main__":
    unittest.main()
