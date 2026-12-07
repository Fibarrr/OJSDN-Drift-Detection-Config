"""Command-line interface for live collection and drift reporting."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import subprocess
from typing import Any

import yaml

from .collector import DockerExecRunner, collect_live_state
from .graph import intended_state, validate_snapshot, analyze_relationships
from .detector import format_report, report
from .experiments import RuleClassifier, replay_fixtures, run_smoke
from .remediation import OllamaClassifier, run_pipeline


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
    collect.add_argument("--baseline", default="intent/baseline.yml")
    collect.add_argument("--output", default="artifacts/live_state.json")
    collect.add_argument("--container-prefix", default="clab-drift-detection-tubes")
    collect.add_argument("--wsl-distro", help="WSL distro whose Docker Engine should be used on Windows")

    detect = subparsers.add_parser("detect", help="compare a snapshot with intent")
    detect.add_argument("--baseline", default="intent/baseline.yml")
    detect.add_argument("--observed", default="artifacts/live_state.json")
    detect.add_argument("--output", help="optional path for the JSON report")
    detect.add_argument("--format", choices=("text", "json"), default="text")

    analyze = subparsers.add_parser("analyze", help="analyze next-hop ownership and MTU relationships")
    analyze.add_argument("--baseline", default="intent/baseline.yml")
    analyze.add_argument("--observed", default="artifacts/live_state.json")
    analyze.add_argument("--output")

    recommend = subparsers.add_parser("recommend", help="classify a snapshot and produce a dry-run proposal")
    recommend.add_argument("--baseline", default="intent/baseline.yml")
    recommend.add_argument("--observed", required=True)
    recommend.add_argument("--policy", default="experiments/policy.yml")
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

    smoke = subparsers.add_parser("smoke", help="inject/reset one bounded route on the existing testbed")
    smoke.add_argument("--baseline", default="intent/baseline.yml")
    smoke.add_argument("--policy", default="experiments/policy.yml")
    smoke.add_argument("--scenario", default="experiments/static-route-add.json")
    smoke.add_argument("--container-prefix", default="clab-drift-detection-tubes")
    smoke.add_argument("--wsl-distro", help="WSL distro whose Docker Engine should be used on Windows")
    smoke.add_argument("--repetitions", type=int, default=2)
    smoke.add_argument("--apply-scenario", action="store_true", help="allow temporary lab injection and cleanup; proposal stays dry-run")
    smoke.add_argument("--output", required=True, help="new artifact directory")
    for command in (recommend, replay, smoke):
        command.add_argument("--model", default="mistral:7b")
        command.add_argument("--ollama-url", default="http://127.0.0.1:11434")
        command.add_argument("--timeout", type=float, default=60)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "replay":
            policy = load_yaml(args.policy)
            classifier = RuleClassifier() if args.backend == "rules" else OllamaClassifier(
                args.model, args.ollama_url, args.timeout)
            metadata = {"backend": "rules", "simulated": True} if args.backend == "rules" else classifier.preflight()
            summary = replay_fixtures(args.fixtures, policy, classifier, args.output,
                                      args.repetitions, metadata)
            print(json.dumps(summary, indent=2))
            return 2 if any(row["error_count"] for row in summary["metrics"].values()) else 0
        baseline = load_baseline(args.baseline)
        intended_state(baseline)
        if args.command == "collect":
            routers = list(baseline["routers"])
            state = collect_live_state(routers, DockerExecRunner(args.container_prefix, args.wsl_distro))
            validate_snapshot(state, baseline)
            _write_json(args.output, state)
            print(f"Collected {len(routers)} router(s) to {args.output}")
            return 0

        if args.command == "smoke":
            if not args.apply_scenario:
                raise ValueError("smoke temporarily mutates the project lab; pass --apply-scenario to run inject/reset")
            result = run_smoke(baseline, Path(args.baseline).read_text(encoding="utf-8"),
                load_yaml(args.policy), _read_json(args.scenario),
                DockerExecRunner(args.container_prefix, args.wsl_distro),
                OllamaClassifier(args.model, args.ollama_url, args.timeout), args.output,
                repetitions=args.repetitions, baseline_path=args.baseline)
            print(json.dumps(result, indent=2))
            return 0 if result["passed"] else 1

        observed = _read_json(args.observed)
        validate_snapshot(observed, baseline)
        if args.command == "analyze":
            result = analyze_relationships(baseline, observed)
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
