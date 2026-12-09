from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest

import yaml

from drift_detection.decision import RuleClassifier
from drift_detection.evaluation.fixture_replay import replay_fixtures

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "research" / "fixtures"


class ResearchFixtureTests(unittest.TestCase):
    def test_catalog_has_40_cases_and_expected_families(self):
        scenarios = json.loads((FIXTURES / "scenarios.json").read_text(encoding="utf-8"))
        truth = json.loads((FIXTURES / "ground_truth.json").read_text(encoding="utf-8"))
        manifest = json.loads((FIXTURES / "generation_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(len(scenarios), 40)
        self.assertEqual(len(truth), 40)
        self.assertEqual({row["scenario_id"] for row in scenarios},
                         {row["scenario_id"] for row in truth})
        self.assertEqual(manifest["families"], {
            "mtu-policy-violation": 12,
            "static-route-drift": 10,
            "bgp-local-preference": 4,
            "access-list-change": 4,
            "operational-only": 2,
        })
        self.assertEqual(Counter(row["category"] for row in truth), {
            "CONFIGURATION": 35,
            "OPERATIONAL_ONLY": 3,
            "COSMETIC": 1,
            "UNCHANGED": 1,
        })

    def test_graph_rules_match_all_expanded_fixture_reports(self):
        policy = yaml.safe_load((FIXTURES / "policy.yml").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            result = replay_fixtures(FIXTURES, policy, RuleClassifier(),
                                     Path(directory) / "replay", repetitions=1)
        self.assertEqual(result["scenario_count"], 40)
        graph = result["metrics"]["graph_rules"]
        self.assertEqual(graph["runs"], 40)
        self.assertEqual(graph["error_count"], 0)
        self.assertEqual(graph["exact_report_match_rate"], 1.0)

    def test_all_drift_cases_have_decision_context_and_ground_truth(self):
        scenarios = json.loads((FIXTURES / 'scenarios.json').read_text(encoding='utf-8'))
        truth = json.loads((FIXTURES / 'ground_truth.json').read_text(encoding='utf-8'))
        self.assertEqual([row['scenario_id'] for row in scenarios], [f'S{i:02}' for i in range(40)])
        for row in truth:
            with self.subTest(scenario=row['scenario_id']):
                if row['configuration_drift']:
                    self.assertIsNotNone(row['expected_recommendation'])
                    context = json.loads((FIXTURES / 'contexts' / f"{row['scenario_id']}.json").read_text())
                    self.assertEqual(context['drift_report'], row['expected_report'])
                    self.assertTrue(all(item['source']['simulated'] for item in context['evidence'].values()))


if __name__ == "__main__":
    unittest.main()
