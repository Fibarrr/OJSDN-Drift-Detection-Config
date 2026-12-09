import importlib.util
from pathlib import Path
import unittest

import yaml

from drift_detection.graph import build_relationship_graph, intended_state, validate_snapshot


ROOT = Path(__file__).resolve().parents[1]
GENERATOR_PATH = ROOT / "research" / "generators" / "generate_density_fixtures.py"
SPEC = importlib.util.spec_from_file_location("density_fixture_generator", GENERATOR_PATH)
assert SPEC is not None and SPEC.loader is not None
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class DensityFixtureTests(unittest.TestCase):
    def test_profiles_build_valid_six_router_graphs_at_declared_densities(self):
        baseline = yaml.safe_load((ROOT / "intent/ring-6-baseline.yml").read_text(encoding="utf-8"))
        expected_links = {"sparse": 7, "medium": 10, "dense": 15}

        for profile, edges in GENERATOR.PROFILES.items():
            with self.subTest(profile=profile):
                generated_baseline, observed = GENERATOR.profile_baseline(
                    {"baseline": baseline}, edges
                )
                self.assertEqual(set(generated_baseline["routers"]),
                                 {f"r{number}" for number in range(1, 7)})
                self.assertEqual(len(edges), expected_links[profile])
                validate_snapshot(observed, generated_baseline)
                graph = build_relationship_graph(
                    intended_state(generated_baseline), generated_baseline["management_interface"]
                )
                shared_links = [attrs for _, _, attrs in graph.edges(data=True)
                                if attrs["relation"] == "shared_subnet"]
                self.assertEqual(len(shared_links), expected_links[profile])


if __name__ == "__main__":
    unittest.main()
