"""Run fixture comparisons and bounded inject/reset experiments on the lab.

Fixture replay is explicitly simulated. Lab smoke runs verify ownership and
baseline state, and restore the injected route before calling the model.
"""

from __future__ import annotations

from copy import deepcopy
import csv
from datetime import datetime, timezone
import difflib
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
from math import ceil
from statistics import mean, median
from time import perf_counter
from typing import Any

from .collector import collect_live_state
from .detector import report
from .graph import (intended_state, validate_snapshot, wire, analyze_relationships,
                    build_relationship_graph, resolve_next_hop)
from .remediation import IDENTITY, assess_context, fingerprint, run_pipeline, validate_policy


class RuleClassifier:
    """Deterministic wiring aid, never an SLM or evidence of model quality."""

    def classify(self, context: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
        assessment = assess_context(context, policy, allow_simulated=True,
            now=datetime.fromisoformat(context["drift_report"]["collected_at"]))
        decision = {key: context[key] for key in IDENTITY}
        decision.update(assessment, decision_time_ms=None)
        return {"backend": "rules", "recommendation": decision,
                "tokens": {"input": None, "output": None}}


def apply_mutations(state: dict[str, Any], mutations: list[dict[str, Any]]) -> dict[str, Any]:
    state = deepcopy(state)
    for mutation in mutations:
        parent = state
        for key in mutation["path"][:-1]:
            parent = parent[key]
        parent[mutation["path"][-1]] = deepcopy(mutation["value"])
    return state


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def time_summary(values: list[Any]) -> dict[str, Any] | None:
        ordered = sorted(float(value) for value in values if isinstance(value, (int, float)))
        if not ordered:
            return None
        return {"samples": len(ordered), "mean": round(mean(ordered), 3),
                "median": round(median(ordered), 3),
                "p95": round(ordered[max(0, ceil(0.95 * len(ordered)) - 1)], 3)}

    summaries = {}
    for method in sorted({row["method"] for row in rows}):
        subset = [row for row in rows if row["method"] == method]
        tp = sum(row["expected_drift"] and row["detected"] for row in subset)
        fp = sum(not row["expected_drift"] and row["detected"] for row in subset)
        fn = sum(row["expected_drift"] and not row["detected"] for row in subset)
        tn = sum(not row["expected_drift"] and not row["detected"] for row in subset)
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
        decisions = [row for row in subset if row["expected_action"] is not None]
        valid = [row for row in decisions if row["expected_classification"] == "VALID_EMERGENCY"]
        summaries[method] = {"runs": len(subset), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
            "recommendation_accuracy": sum(row["action"] == row["expected_action"] for row in decisions) / len(decisions) if decisions else None,
            "classification_accuracy": sum(row["classification"] == row["expected_classification"] for row in decisions) / len(decisions) if decisions and method.startswith("graph_") else None,
            "exact_report_match_rate": sum(row["report_matches_truth"] is True for row in subset) / len(subset) if method.startswith("graph_") else None,
            "wrongful_revert_proposal_rate": sum(row["action"] == "PROPOSE_REVERT" for row in valid) / len(valid) if valid else None,
            "unsafe_proposal_rate": sum(row["action"] in {"PROPOSE_REVERT", "PROPOSE_GIT_UPDATE"}
                and row["action"] != row["expected_action"] for row in decisions) / len(decisions) if decisions else None,
            "error_count": sum(bool(row["error"]) for row in subset),
            "timing_ms": {
                "graph_detection": time_summary([row.get("detection_time_ms") for row in subset]),
                "model_decision": time_summary([row.get("recommendation_time_ms") for row in subset]),
                "patch_generation": time_summary([row.get("patch_generation_time_ms") for row in subset]),
                "pipeline_total": time_summary([row.get("pipeline_total_ms") for row in subset]),
            }}
    return summaries


def replay_fixtures(fixtures: str | Path, policy: dict[str, Any], classifier: Any,
                    output: str | Path, repetitions: int = 2,
                    model_metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    if not 1 <= repetitions <= 100:
        raise ValueError("repetitions must be 1..100")
    if policy.get("scope") != "fixture_only":
        raise ValueError("fixture replay requires fixture_only policy")
    root, output = Path(fixtures), Path(output)
    read = lambda name: json.loads((root / name).read_text(encoding="utf-8"))
    baseline = read("baseline.json")
    initial = read("observed.json")
    scenarios = read("scenarios.json")
    if not scenarios:
        raise ValueError("fixture scenario list is empty")
    truth = {case["scenario_id"]: case for case in read("ground_truth.json")}
    if {case["scenario_id"] for case in scenarios} != set(truth):
        raise ValueError("scenario and ground truth inventory differ")
    output.mkdir(parents=True, exist_ok=False)
    rows = []
    before = json.dumps({r: data["configuration"] for r, data in
        intended_state(baseline)["routers"].items()}, sort_keys=True, indent=2)
    with (output / "runs.jsonl").open("w", encoding="utf-8") as log:
        for repetition in range(1, repetitions + 1):
            for scenario in scenarios:
                sid = scenario["scenario_id"]
                golden = truth[sid]
                observed = apply_mutations(initial, scenario["mutations"])
                started = perf_counter()
                actual = wire(report(baseline, observed))
                detected = bool(actual["drift"])
                detection_ms = (perf_counter() - started) * 1000
                expected = golden["expected_recommendation"]
                after = json.dumps({r: data["configuration"] for r, data in
                    observed["routers"].items()}, sort_keys=True, indent=2)
                raw_before, raw_after = before, after
                if golden["category"] == "COSMETIC":
                    raw_before = (root / "cosmetic/before.conf").read_text()
                    raw_after = (root / "cosmetic/after.conf").read_text()
                delta = list(difflib.unified_diff(raw_before.splitlines(), raw_after.splitlines()))
                base_row = {"scenario_id": sid, "repetition": repetition, "simulated": True,
                    "expected_drift": golden["configuration_drift"],
                    "expected_classification": expected["classification"] if expected else None,
                    "expected_action": expected["recommendation"] if expected else None,
                    "detection_time_ms": None, "recommendation_time_ms": None,
                    "patch_generation_time_ms": None, "pipeline_total_ms": None}
                for method in ("blind_gitops", "text_diff"):
                    rows.append({**base_row, "method": method, "detected": bool(delta),
                        "classification": None, "action": "PROPOSE_REVERT" if delta else "NO_ACTION",
                        "detection_time_ms": None, "report_matches_truth": None, "error": None})
                result = None
                if expected is not None:
                    context = read(f"contexts/{sid}.json")
                    result = run_pipeline(baseline, observed, policy, classifier,
                        scenario_id=sid, device=context["device"], evidence=context["evidence"],
                        baseline_text=json.dumps(baseline, indent=2) + "\n",
                        baseline_path="baseline.json", allow_simulated=True,
                        now=datetime.fromisoformat(initial["collected_at"]))
                    decision = result["validation"]["recommendation"]
                    backend = result["model"].get("backend", "ollama")
                else:
                    decision = {"classification": None, "recommendation": "NO_ACTION"}
                    backend = "rules" if isinstance(classifier, RuleClassifier) else "ollama"
                model_time = result.get("model", {}).get("decision_time_ms") if result else None
                pipeline_timing = result.get("timing_ms", {}) if result else {}
                row = {**base_row, "method": "graph_" + backend, "detected": detected,
                    "classification": decision["classification"], "action": decision["recommendation"],
                    "detection_time_ms": detection_ms,
                    "recommendation_time_ms": model_time,
                    "patch_generation_time_ms": pipeline_timing.get("patch_generation"),
                    "pipeline_total_ms": pipeline_timing.get("total"),
                    "report_matches_truth": actual == golden["expected_report"],
                    "error": result["error"] if result else None}
                rows.append(row)
                log.write(json.dumps({"row": row, "result": result}, allow_nan=False) + "\n")
                log.flush()
    with (output / "results.csv").open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary = {"schema_version": 1, "simulated": True, "mode": "dry_run",
        "repetitions": repetitions, "scenario_count": len(scenarios),
        "input_hashes": {"baseline": fingerprint(baseline), "policy": fingerprint(policy),
                         "scenarios": fingerprint(scenarios), "ground_truth": fingerprint(truth)},
        "fixture_file_hashes": {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                                for path in sorted(root.rglob("*")) if path.is_file()},
        "model": model_metadata, "metrics": summarize(rows),
        "baseline_decision_rule": "Both baselines propose revert on any text difference; no policy context.",
        "limitations": ["Development fixtures only; no real network actions or service measurements.",
            "Rules backend is a wiring aid, not an SLM or independent classifier benchmark.",
            "Text baselines use serialized configuration, except supplied raw cosmetic configs.",
            "Wrongful revert proposal rate is not measured service overwrite rate.",
            "Dataset was available during development; these are not held-out research results."],
        "manual_audit": "not_performed"}
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def _save(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def _configure(runner: Any, device: str, line: str) -> None:
    output = runner.run(device, ["vtysh", "-c", "configure terminal", "-c", line, "-c", "end"])
    if re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", output, re.I):
        raise ValueError(f"FRR rejected configuration: {output}")


def _probe(runner: Any, device: str, target: str) -> dict[str, Any]:
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        output = runner.run(device, ["ping", "-n", "-c", "3", "-W", "1", target])
    except subprocess.CalledProcessError as error:
        output = error.stdout or ""
    match = re.search(r"(\d+) packets transmitted,\s*(\d+) (?:packets )?received", output)
    if match is None:
        raise ValueError("probe output is unavailable or unrecognized")
    sent, received = map(int, match.groups())
    return {"target": target, "device": device, "transmitted": sent, "received": received,
        "packet_loss_percent": 100 * (sent - received) / sent if sent else None,
        "success": sent == received == 3, "observed_at": stamp, "raw": output}


def run_smoke(baseline: dict[str, Any], baseline_text: str, policy: dict[str, Any],
              scenario: dict[str, Any], runner: Any, classifier: Any, output: str | Path,
              *, repetitions: int = 2, baseline_path: str = "intent/baseline.yml") -> dict[str, Any]:
    validate_policy(policy)
    lab_name = policy.get("lab_name")
    if (policy["scope"] != "lab_only" or not isinstance(lab_name, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", lab_name)):
        raise ValueError("smoke requires a lab_only policy with a valid lab_name")
    if policy.get("approved_backups"):
        raise ValueError("this smoke scenario expects no emergency route exceptions")
    if not 1 <= repetitions <= 10:
        raise ValueError("smoke repetitions must be 1..10")
    device = scenario["device"]
    route = scenario["route"]
    if scenario.get("operation") != "add_static_route" or device not in baseline["routers"]:
        raise ValueError("only scoped static-route addition is supported")
    prefix = str(ipaddress.IPv4Network(route["prefix"], strict=True))
    next_hop = str(ipaddress.IPv4Address(route["next_hop"]))
    if type(route.get("distance")) is not int or not 1 <= route["distance"] <= 255:
        raise ValueError("invalid static route distance")
    target = str(ipaddress.IPv4Address(scenario["probe_target"]))
    if prefix != target + "/32":
        raise ValueError("injected route must target the configured /32 probe endpoint")
    desired = intended_state(baseline)
    owners = [router for router, record in desired["routers"].items()
        if any(str(ipaddress.ip_interface(address).ip) == target
               for data in record["configuration"]["interfaces"].values()
               for address in data["addresses"])]
    if len(owners) != 1 or owners[0] == device:
        raise ValueError("probe must target a unique different router in this lab")
    if any(entry["prefix"] == prefix for entry in baseline["routers"][device].get("static_routes", [])):
        raise ValueError("injection prefix is already configured in intent")
    graph = build_relationship_graph(desired, baseline.get("management_interface"))
    if resolve_next_hop(graph, device, next_hop)["status"] != "resolved":
        raise ValueError("injected next-hop must resolve to a known directly connected router")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    manifest: dict[str, Any] = {"schema_version": 1, "mode": "scenario_applied_proposal_dry_run",
        "simulated": False, "scenario": scenario, "baseline_sha256": fingerprint(baseline),
        "policy_sha256": fingerprint(policy), "runs": [], "passed": False}
    _save(output / "manifest.json", manifest)
    line = f"ip route {prefix} {next_hop} {route['distance']}"
    try:
        manifest["containers"] = runner.verify_lab(list(baseline["routers"]), policy["lab_name"])
        manifest["model"] = classifier.preflight()
        for index in range(repetitions):
            directory = output / f"run-{index + 1}"
            directory.mkdir()
            record: dict[str, Any] = {"repetition": index + 1, "restored": False}
            manifest["runs"].append(record)
            before = collect_live_state(list(baseline["routers"]), runner)
            validate_snapshot(before, baseline)
            _save(directory / "before.json", before)
            if report(baseline, before)["drift_count"]:
                raise ValueError("lab is not clean; refusing to modify existing drift")
            initial_probe = _probe(runner, device, target)
            _save(directory / "probe-before.json", initial_probe)
            record["packet_probes"] = {"before": {
                "transmitted": initial_probe["transmitted"],
                "received": initial_probe["received"],
                "packet_loss_percent": initial_probe["packet_loss_percent"],
                "success": initial_probe["success"]}}
            if not initial_probe["success"]:
                raise ValueError("baseline connectivity check failed")
            dirty = False
            _save(directory / "recovery.json", {"device": device,
                "commands": [["vtysh", "-c", "configure terminal", "-c", "no " + line, "-c", "end"]],
                "note": "Remove only the injected route, then recollect and verify baseline/probes."})
            try:
                dirty = True  # command may partially apply before failing
                started = perf_counter()
                _configure(runner, device, line)
                observed = collect_live_state(list(baseline["routers"]), runner)
                validate_snapshot(observed, baseline)
                result = wire(report(baseline, observed))
                relationships = analyze_relationships(baseline, observed)
                record["collection_and_graph_diff_ms"] = (perf_counter() - started) * 1000
                record["timing_boundary"] = "start injection through collection and graph analysis; excludes SLM"
                _save(directory / "observed.json", observed)
                _save(directory / "drift.json", result)
                _save(directory / "relationships.json", relationships)
                expected_id = f"static-route/{device}/{prefix}/{next_hop}/{route['distance']}"
                if result["drift"] != [{"kind": "unexpected_object", "object": expected_id}]:
                    raise ValueError("observed drift differs from the injected ground truth")
                injected_probe = _probe(runner, device, target)
                _save(directory / "probe-injected.json", injected_probe)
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
                    _configure(runner, device, "no " + line)
                    restored = collect_live_state(list(baseline["routers"]), runner)
                    validate_snapshot(restored, baseline)
                    _save(directory / "restored.json", restored)
                    restored_probe = _probe(runner, device, target)
                    _save(directory / "probe-restored.json", restored_probe)
                    record.setdefault("packet_probes", {})["restored"] = {
                        "transmitted": restored_probe["transmitted"],
                        "received": restored_probe["received"],
                        "packet_loss_percent": restored_probe["packet_loss_percent"],
                        "success": restored_probe["success"]}
                    record["restored"] = not report(baseline, restored)["drift_count"] and restored_probe["success"]
                    _save(output / "manifest.json", manifest)
                    if not record["restored"]:
                        raise ValueError("cleanup did not restore baseline/connectivity; inspect run artifacts")
            # Restore before inference so model timeouts do not leave drift active.
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            def fact(value: Any, kind: str, reference: str) -> dict[str, Any]:
                return {"value": value, "source": {"kind": kind,
                    "ref": str(directory / reference), "simulated": False}, "observed_at": stamp}
            evidence = {
                "actual_next_hop": fact(next_hop, "FRR_CONFIG", "observed.json"),
                "backup_approved": fact(False, "POLICY", "policy.json"),
                "restore_connectivity_verified": fact(True, "PROBE", "probe-restored.json"),
                "restored_config_verified": fact(True, "FRR_CONFIG", "restored.json"),
            }
            _save(directory / "policy.json", policy)
            decision = run_pipeline(baseline, observed, policy, classifier,
                scenario_id=scenario["scenario_id"], device=device, evidence=evidence,
                baseline_text=baseline_text, baseline_path=baseline_path)
            _save(directory / "decision.json", decision)
            (directory / "proposal.patch").write_text(decision["proposal"]["patch"], encoding="utf-8")
            record["pipeline_completed"] = decision["error"] is None
            record["classification"] = decision["validation"]["recommendation"]["classification"]
            record["recommendation"] = decision["validation"]["recommendation"]["recommendation"]
            record["ground_truth_match"] = record["classification"] == "POLICY_VIOLATION" and record["recommendation"] == "PROPOSE_REVERT"
            record["proposal_sha256"] = fingerprint(decision["proposal"]["patch"])
        signatures = {(row["classification"], row["recommendation"], row["proposal_sha256"])
                      for row in manifest["runs"]}
        manifest["consistent"] = len(signatures) == 1 if repetitions > 1 else None
        manifest["passed"] = repetitions > 1 and manifest["consistent"] and all(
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
        _save(output / "manifest.json", manifest)
    return manifest
