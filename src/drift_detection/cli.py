"""Command-line interface for live collection and drift reporting."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import subprocess
from typing import Any

import yaml

from .collector import DockerExecRunner, collect_live_state, monitored_acl_interfaces
from .graph import intended_state, validate_snapshot, analyze_relationships
from .detector import format_report, report
from .decision import RuleClassifier
from .evaluation.fixture_replay import replay_fixtures, replay_decisions
from .lab.bgp_path import run_bgp_path_check
from .lab.smoke import run_smoke
from .lab.temporary_route import run_with_temporary_route
from .lab.batch import run_lab_batch
from .decision.engine import OllamaClassifier, run_pipeline


def load_baseline(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as source:
        baseline = yaml.safe_load(source)
    if not isinstance(baseline, dict) or not isinstance(baseline.get("routers"), dict):
        raise ValueError("baseline must contain a routers mapping")
    return baseline


def _read_json(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as source:
        return json.load(source)


def _write_json(path: str | Path, payload: dict[str, Any]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="drift-detection")
    subparsers = parser.add_subparsers(dest="command", required=True)

    collect = subparsers.add_parser("collect", help="collect live FRR state as JSON")
    collect.add_argument("--baseline", default="intent/ring-6-baseline.yml")
    collect.add_argument("--output", default="artifacts/live_state.json")
    collect.add_argument("--container-prefix", default="clab-drift-detection-tubes")
    collect.add_argument("--wsl-distro", help="WSL distro whose Docker Engine should be used on Windows")

    detect = subparsers.add_parser("detect", help="compare a snapshot with intent")
    detect.add_argument("--baseline", default="intent/ring-6-baseline.yml")
    detect.add_argument("--observed", default="artifacts/live_state.json")
    detect.add_argument("--output", help="optional path for the JSON report")
    detect.add_argument("--format", choices=("text", "json"), default="text")

    analyze = subparsers.add_parser("analyze", help="analyze configuration relationships and optional ACL test flows")
    analyze.add_argument("--baseline", default="intent/ring-6-baseline.yml")
    analyze.add_argument("--observed", default="artifacts/live_state.json")
    analyze.add_argument("--output")
    analyze.add_argument("--acl-test-flows", help="JSON list of device, acl, and source mappings")
    analyze.add_argument("--traffic-test-flows", help="JSON list of device, interface, source, destination, protocol mappings")

    recommend = subparsers.add_parser("recommend", help="classify a snapshot and produce a dry-run proposal")
    recommend.add_argument("--baseline", default="intent/ring-6-baseline.yml")
    recommend.add_argument("--observed", required=True)
    recommend.add_argument("--policy", default="research/policies/policy-ring-6.yml")
    recommend.add_argument("--evidence", required=True, help="JSON evidence map or decision context containing evidence")
    recommend.add_argument("--scenario-id", required=True)
    recommend.add_argument("--device", required=True)
    recommend.add_argument("--output", required=True, help="new artifact directory")

    replay = subparsers.add_parser("replay", help="repeat simulated development fixtures with baseline comparisons")
    replay.add_argument("--fixtures", default="tests/fixtures")
    replay.add_argument("--policy", default="tests/fixtures/policy.yml")
    replay.add_argument("--repetitions", type=int, default=2)
    replay.add_argument("--backend", choices=("rules", "ollama"), default="rules")
    replay.add_argument("--output", required=True, help="new artifact directory")

    decisions = subparsers.add_parser('replay-decisions', help='evaluate decisions on fixture contexts independently of detection')
    decisions.add_argument('--fixtures', default='tests/fixtures')
    decisions.add_argument('--policy', default='tests/fixtures/policy.yml')
    decisions.add_argument('--repetitions', type=int, default=1)
    decisions.add_argument('--backend', choices=('rules', 'ollama'), default='rules')
    decisions.add_argument('--output', required=True)

    smoke = subparsers.add_parser("smoke", help="inject/reset one bounded route on the existing testbed")
    smoke.add_argument("--baseline", default="intent/ring-6-baseline.yml")
    smoke.add_argument("--policy", default="research/policies/policy-ring-6.yml")
    smoke.add_argument("--scenario", default="research/scenarios/smoke/static-route-add.json")
    smoke.add_argument("--scenario-id", help="select one scenario by ID from a JSON list")
    smoke.add_argument("--container-prefix", default="clab-drift-detection-tubes")
    smoke.add_argument("--wsl-distro", help="WSL distro whose Docker Engine should be used on Windows")
    smoke.add_argument("--repetitions", type=int, default=2)
    smoke.add_argument("--apply-scenario", action="store_true", help="allow temporary lab injection and cleanup; proposal stays dry-run")
    smoke.add_argument("--output", required=True, help="new artifact directory")
    batch = subparsers.add_parser('lab-batch', help='run the complete 40-case inventory on both project labs')
    batch.add_argument('--scenarios', default='research/scenarios/lab-scenarios.json')
    batch.add_argument('--repetitions-per-topology', type=int, default=5)
    batch.add_argument('--scenario-id', action='append', help='run only these IDs for a small pilot')
    batch.add_argument('--backend', choices=('rules', 'ollama'), default='ollama')
    batch.add_argument('--apply-scenario', action='store_true')
    batch.add_argument('--output', required=True)
    bgp_path = subparsers.add_parser('bgp-path-check', help='temporarily verify BGP path selection on the project lab')
    bgp_path.add_argument('--baseline', default='intent/ring-6-baseline.yml')
    bgp_path.add_argument('--policy', default='research/policies/policy-ring-6.yml')
    bgp_path.add_argument('--container-prefix', default='clab-drift-detection-tubes')
    bgp_path.add_argument('--wsl-distro')
    bgp_path.add_argument('--apply-scenario', action='store_true')
    bgp_path.add_argument('--output', required=True)
    for command in (recommend, replay, decisions, smoke, batch):
        command.add_argument("--model", default="mistral:7b")
        command.add_argument("--ollama-url", default="http://127.0.0.1:11434")
        command.add_argument("--timeout", type=float, default=60)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == 'lab-batch':
            if not args.apply_scenario:
                raise ValueError('lab-batch temporarily modifies project labs; pass --apply-scenario')
            scenarios = _read_json(args.scenarios)
            if not isinstance(scenarios, list):
                raise ValueError('lab scenarios must be a JSON list')
            if args.scenario_id:
                selected = set(args.scenario_id)
                scenarios = [item for item in scenarios if item.get('scenario_id') in selected]
                if {item['scenario_id'] for item in scenarios} != selected:
                    raise ValueError('one or more selected scenario IDs are missing')
            topologies = []
            for baseline_path, policy_path in [('intent/ring-6-baseline.yml', 'research/policies/policy-ring-6.yml'),
                                                ('intent/ring-6-plus-r1-r4-baseline.yml', 'research/policies/policy-ring-6-plus-r1-r4.yml')]:
                policy = load_yaml(policy_path)
                topologies.append({'baseline': load_baseline(baseline_path),
                    'baseline_text': Path(baseline_path).read_text(encoding='utf-8'),
                    'baseline_path': baseline_path, 'policy': policy,
                    'runner': DockerExecRunner('clab-' + policy['lab_name'])})
            classifier = RuleClassifier() if args.backend == 'rules' else OllamaClassifier(args.model, args.ollama_url, args.timeout)
            result = run_lab_batch(scenarios, topologies, classifier, args.output,
                                   repetitions=args.repetitions_per_topology,
                                   require_complete=not bool(args.scenario_id),
                                   smoke_runner=run_smoke,
                                   temporary_route_runner=run_with_temporary_route)
            print(json.dumps(result, indent=2))
            return 0
        if args.command in {"replay", "replay-decisions"}:
            policy = load_yaml(args.policy)
            classifier = RuleClassifier() if args.backend == "rules" else OllamaClassifier(
                args.model, args.ollama_url, args.timeout)
            metadata = {"backend": "rules", "simulated": True} if args.backend == "rules" else classifier.preflight()
            if args.command == 'replay-decisions':
                summary = replay_decisions(args.fixtures, policy, classifier, args.output,
                                           repetitions=args.repetitions, model_metadata=metadata)
                print(json.dumps(summary, indent=2))
                return 2 if summary['error_count'] or summary['incomplete_scenarios'] else 0
            summary = replay_fixtures(args.fixtures, policy, classifier, args.output,
                                      args.repetitions, metadata)
            print(json.dumps(summary, indent=2))
            return 2 if any(row["error_count"] for row in summary["metrics"].values()) else 0
        baseline = load_baseline(args.baseline)
        intended_state(baseline)
        if args.command == 'bgp-path-check':
            if not args.apply_scenario:
                raise ValueError('bgp-path-check modifies the project lab temporarily; pass --apply-scenario')
            policy = load_yaml(args.policy)
            if policy.get('scope') != 'lab_only':
                raise ValueError('BGP path check requires lab_only policy')
            result = run_bgp_path_check(baseline, DockerExecRunner(args.container_prefix, args.wsl_distro),
                                        args.output, lab_name=policy.get('lab_name', ''))
            print(json.dumps(result, indent=2))
            return 0 if result['passed'] else 1
        if args.command == "collect":
            routers = list(baseline["routers"])
            state = collect_live_state(routers, DockerExecRunner(args.container_prefix, args.wsl_distro),
                                       acl_interfaces=monitored_acl_interfaces(baseline))
            validate_snapshot(state, baseline)
            _write_json(args.output, state)
            print(f"Collected {len(routers)} router(s) to {args.output}")
            return 0

        if args.command == "smoke":
            if not args.apply_scenario:
                raise ValueError("smoke temporarily mutates the project lab; pass --apply-scenario to run inject/reset")
            scenario = _read_json(args.scenario)
            if isinstance(scenario, list):
                matches = [item for item in scenario if isinstance(item, dict) and item.get('scenario_id') == args.scenario_id]
                if len(matches) != 1:
                    raise ValueError('scenario list requires --scenario-id matching exactly one entry')
                scenario = matches[0]
            elif args.scenario_id and scenario.get('scenario_id') != args.scenario_id:
                raise ValueError('scenario ID does not match selected scenario')
            policy = load_yaml(args.policy)
            runner = DockerExecRunner(args.container_prefix, args.wsl_distro)
            classifier = OllamaClassifier(args.model, args.ollama_url, args.timeout)
            if 'baseline_route' in scenario:
                result = run_with_temporary_route(baseline, policy, scenario, runner, classifier, args.output,
                                                  repetitions=args.repetitions, baseline_path=args.baseline,
                                                  smoke_runner=run_smoke)
            else:
                result = run_smoke(baseline, Path(args.baseline).read_text(encoding="utf-8"),
                    policy, scenario, runner, classifier, args.output,
                    repetitions=args.repetitions, baseline_path=args.baseline)
            print(json.dumps(result, indent=2))
            return 0 if result["passed"] else 1

        observed = _read_json(args.observed)
        validate_snapshot(observed, baseline)
        if args.command == "analyze":
            flows = _read_json(args.acl_test_flows) if args.acl_test_flows else None
            if flows is not None and (not isinstance(flows, list) or any(
                    not isinstance(flow, dict) or set(flow) != {"device", "acl", "source"}
                    or not all(isinstance(value, str) and value for value in flow.values())
                    for flow in flows)):
                raise ValueError("ACL test flows must be a JSON list of device, acl, and source strings")
            traffic_flows = _read_json(args.traffic_test_flows) if args.traffic_test_flows else None
            if traffic_flows is not None and (not isinstance(traffic_flows, list) or any(
                    not isinstance(flow, dict) or set(flow) != {'device', 'interface', 'source', 'destination', 'protocol'}
                    or not all(isinstance(value, str) and value for value in flow.values())
                    for flow in traffic_flows)):
                raise ValueError('Traffic test flows must contain device, interface, source, destination and protocol strings')
            result = analyze_relationships(baseline, observed, acl_test_flows=flows, traffic_test_flows=traffic_flows)
            if args.output:
                _write_json(args.output, result)
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "recommend":
            evidence = _read_json(args.evidence)
            if "evidence" in evidence:
                evidence = evidence["evidence"]
            output = Path(args.output)
            output.mkdir(parents=True, exist_ok=False)
            result = run_pipeline(baseline, observed, load_yaml(args.policy),
                OllamaClassifier(args.model, args.ollama_url, args.timeout),
                scenario_id=args.scenario_id, device=args.device, evidence=evidence,
                baseline_text=Path(args.baseline).read_text(encoding="utf-8"), baseline_path=args.baseline)
            _write_json(output / "decision.json", result)
            (output / "proposal.patch").write_text(result["proposal"]["patch"], encoding="utf-8")
            print(json.dumps(result["validation"], indent=2))
            return 2 if result["error"] else (1 if result["proposal"]["action"] == "REVIEW_REQUIRED" else 0)

        result = report(baseline, observed)
        if args.output:
            _write_json(args.output, result)
        if args.format == "json":
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(format_report(result))
        return 1 if result["drift_count"] else 0
    except (OSError, ValueError, subprocess.SubprocessError, yaml.YAMLError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


def load_yaml(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as source:
        value = yaml.safe_load(source)
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a mapping")
    return value


if __name__ == "__main__":
    raise SystemExit(main())
