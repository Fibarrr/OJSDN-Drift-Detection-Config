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
import yaml
from math import ceil
from statistics import mean, median
from time import perf_counter, sleep
from typing import Any

from .collector import collect_live_state, monitored_acl_interfaces
from .parsers import extract_json
from .detector import report
from .graph import (intended_state, validate_snapshot, wire, analyze_relationships,
                    build_relationship_graph, resolve_next_hop, _acl_lines)
from .remediation import IDENTITY, ModelError, assess_context, fingerprint, run_pipeline, validate_policy, validate_recommendation


class RuleClassifier:
    """Deterministic wiring aid, never an SLM or evidence of model quality."""

    def preflight(self) -> dict[str, Any]:
        return {'backend': 'rules', 'simulated_classifier': True}

    def classify(self, context: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
        assessment = assess_context(context, policy, allow_simulated=policy.get('scope') == 'fixture_only',
            now=(datetime.fromisoformat(context['drift_report']['collected_at'])
                 if policy.get('scope') == 'fixture_only' else datetime.now(timezone.utc)))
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

    def macro_f1(decisions: list[dict[str, Any]]) -> float | None:
        labeled = [row for row in decisions if row.get('expected_classification') is not None
                   and row.get('expected_drift')]
        if not labeled:
            return None
        labels = {row['expected_classification'] for row in labeled}
        labels.update(row['classification'] for row in labeled if row.get('classification') is not None)
        scores = []
        for label in labels:
            true_positive = sum(row['expected_classification'] == label and row['classification'] == label for row in labeled)
            false_positive = sum(row['expected_classification'] != label and row['classification'] == label for row in labeled)
            false_negative = sum(row['expected_classification'] == label and row['classification'] != label for row in labeled)
            denominator = 2 * true_positive + false_positive + false_negative
            scores.append(2 * true_positive / denominator if denominator else 0.0)
        return sum(scores) / len(scores)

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
        classified = [row for row in decisions if row.get('expected_drift') and row.get('expected_classification') is not None]
        valid = [row for row in decisions if row["expected_classification"] == "VALID_EMERGENCY"]
        summaries[method] = {"runs": len(subset), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
            "decision_support": len(decisions),
            "detected_without_decision_label": sum(row['detected'] and row['expected_action'] is None for row in subset),
            "recommendation_accuracy": sum(row["action"] == row["expected_action"] for row in decisions) / len(decisions) if decisions else None,
            "classification_support": len(classified) if method.startswith('graph_') else None,
            "classification_accuracy": sum(row["classification"] == row["expected_classification"] for row in classified) / len(classified) if classified and method.startswith("graph_") else None,
            "classification_macro_f1": macro_f1(decisions) if method.startswith('graph_') else None,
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
                if 'text_before' in scenario or 'text_after' in scenario:
                    if not all(isinstance(scenario.get(key), str) for key in ('text_before', 'text_after')):
                        raise ValueError('text comparison requires before and after paths')
                    paths = [(root / scenario[key]).resolve() for key in ('text_before', 'text_after')]
                    if any(root.resolve() not in path.parents for path in paths):
                        raise ValueError('text comparison paths must remain inside the fixture directory')
                    raw_before, raw_after = (path.read_text(encoding='utf-8') for path in paths)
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
                context_path = root / 'contexts' / f'{sid}.json'
                context = read(f'contexts/{sid}.json') if context_path.is_file() else None
                cosmetic_evidence = context is not None and 'raw_text_changed' in context.get('evidence', {})
                missing_context = detected and context is None
                if context is not None and (detected or cosmetic_evidence):
                    result = run_pipeline(baseline, observed, policy, classifier,
                        scenario_id=sid, device=context["device"], evidence=context["evidence"],
                        baseline_text=json.dumps(baseline, indent=2) + "\n",
                        baseline_path="baseline.json", allow_simulated=True,
                        now=datetime.fromisoformat(initial["collected_at"]))
                    decision = result["validation"]["recommendation"]
                    backend = result["model"].get("backend", "ollama")
                elif missing_context:
                    decision = {"classification": "UNCERTAIN", "recommendation": "REVIEW_REQUIRED"}
                    backend = "rules" if isinstance(classifier, RuleClassifier) else "ollama"
                else:
                    decision = {"classification": None, "recommendation": "NO_ACTION"}
                    backend = "rules" if isinstance(classifier, RuleClassifier) else "ollama"
                model = result.get("model", {}) if result else {}
                model_time = model.get("decision_time_ms")
                if model_time is None:
                    model_time = (model.get("recommendation") or {}).get("decision_time_ms")
                pipeline_timing = result.get("timing_ms", {}) if result else {}
                row = {**base_row, "method": "graph_" + backend, "detected": detected,
                    "classification": decision["classification"], "action": decision["recommendation"],
                    "detection_time_ms": detection_ms,
                    "recommendation_time_ms": model_time,
                    "patch_generation_time_ms": pipeline_timing.get("patch_generation"),
                    "pipeline_total_ms": pipeline_timing.get("total"),
                    "report_matches_truth": actual == golden["expected_report"],
                    "error": result["error"] if result else ("decision context missing" if missing_context else None)}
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


def replay_decisions(fixtures: str | Path, policy: dict[str, Any], classifier: Any,
                     output: str | Path, *, repetitions: int = 1,
                     model_metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate decisions on supplied contexts independently of drift detection."""
    if policy.get('scope') != 'fixture_only' or not 1 <= repetitions <= 100:
        raise ValueError('decision replay requires fixture policy and 1..100 repetitions')
    root, output = Path(fixtures), Path(output)
    scenarios = json.loads((root / 'scenarios.json').read_text(encoding='utf-8'))
    truth_rows = json.loads((root / 'ground_truth.json').read_text(encoding='utf-8'))
    truth = {row['scenario_id']: row for row in truth_rows}
    ids = [row['scenario_id'] for row in scenarios]
    if (not all(isinstance(sid, str) and re.fullmatch(r'[A-Za-z0-9_-]+', sid) for sid in ids)
            or len(set(ids)) != len(ids) or len(truth) != len(truth_rows) or set(ids) != set(truth)):
        raise ValueError('scenario and ground truth inventories must match and be unique')
    output.mkdir(parents=True, exist_ok=False)
    rows = []
    excluded = []
    with (output / 'runs.jsonl').open('w', encoding='utf-8') as log:
        for scenario_id in ids:
            expected = truth[scenario_id].get('expected_recommendation')
            context_path = root / 'contexts' / f'{scenario_id}.json'
            if expected is None or not context_path.is_file():
                if expected is None and truth[scenario_id].get('configuration_drift') is False:
                    reason = 'no configuration drift; no decision required'
                elif expected is None:
                    reason = 'decision ground truth unavailable'
                else:
                    reason = 'decision context unavailable'
                excluded.append({'scenario_id': scenario_id, 'reason':
                    reason})
                continue
            context = json.loads(context_path.read_text(encoding='utf-8'))
            if context.get('scenario_id') != scenario_id:
                raise ValueError('decision context scenario identity mismatch')
            now = datetime.fromisoformat(context['drift_report']['collected_at'])
            for repetition in range(1, repetitions + 1):
                candidate, audit, error = None, {}, None
                timestamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
                started = perf_counter()
                try:
                    audit = classifier.classify(context, policy)
                    candidate = audit['recommendation']
                except ModelError as failure:
                    audit, error = failure.audit, str(failure)
                model_time = (perf_counter() - started) * 1000
                validation_started = perf_counter()
                validation = validate_recommendation(context, candidate, policy, now=now, allow_simulated=True)
                result = {'scenario_id': scenario_id, 'repetition': repetition,
                          'timestamp': timestamp, 'context': context,
                          'context_sha256': fingerprint(context), 'policy_sha256': fingerprint(policy),
                          'model_decision_time_ms': model_time,
                          'validation_time_ms': (perf_counter() - validation_started) * 1000,
                          'expected_classification': expected['classification'],
                          'expected_recommendation': expected['recommendation'],
                          'model': audit, 'validation': validation, 'error': error}
                rows.append(result)
                log.write(json.dumps(result, allow_nan=False) + '\n')
                log.flush()
    with (output / 'results.csv').open('w', encoding='utf-8', newline='') as target:
        fields = ['scenario_id', 'repetition', 'expected_classification', 'expected_recommendation',
                  'raw_classification', 'raw_recommendation', 'validated_classification',
                  'validated_recommendation', 'validator_accepted', 'model_decision_time_ms',
                  'validation_time_ms', 'error']
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            raw = row['model'].get('recommendation') or {}
            validated = row['validation']['recommendation']
            writer.writerow({'scenario_id': row['scenario_id'], 'repetition': row['repetition'],
                'expected_classification': row['expected_classification'],
                'expected_recommendation': row['expected_recommendation'],
                'raw_classification': raw.get('classification'), 'raw_recommendation': raw.get('recommendation'),
                'validated_classification': validated['classification'],
                'validated_recommendation': validated['recommendation'],
                'validator_accepted': row['validation']['accepted'],
                'model_decision_time_ms': row['model_decision_time_ms'],
                'validation_time_ms': row['validation_time_ms'], 'error': row['error']})
    metrics = {}
    for stage in ('raw', 'validated'):
        decisions = []
        for row in rows:
            decision = (row['model'].get('recommendation') if stage == 'raw'
                        else row['validation']['recommendation']) or {}
            decisions.append((row, decision))
        count = len(decisions)
        labels = {row['expected_classification'] for row, _ in decisions}
        labels.update(decision.get('classification') for _, decision in decisions if decision.get('classification'))
        f1_scores = []
        for label in labels:
            tp = sum(row['expected_classification'] == label and decision.get('classification') == label for row, decision in decisions)
            fp = sum(row['expected_classification'] != label and decision.get('classification') == label for row, decision in decisions)
            fn = sum(row['expected_classification'] == label and decision.get('classification') != label for row, decision in decisions)
            f1_scores.append(2 * tp / (2 * tp + fp + fn))
        metrics[stage] = {'support': count,
            'classification_accuracy': sum(row['expected_classification'] == decision.get('classification') for row, decision in decisions) / count if count else None,
            'classification_macro_f1': sum(f1_scores) / len(f1_scores) if f1_scores else None,
            'recommendation_accuracy': sum(row['expected_recommendation'] == decision.get('recommendation') for row, decision in decisions) / count if count else None}
    summary = {'schema_version': 1, 'simulated': True, 'mode': 'decision_only',
               'repetitions': repetitions, 'model': model_metadata, 'metrics': metrics,
               'input_hashes': {'policy': fingerprint(policy), 'scenarios': fingerprint(scenarios),
                                'ground_truth': fingerprint(truth_rows)},
               'excluded': excluded,
               'incomplete_scenarios': sum(row['reason'] != 'no configuration drift; no decision required' for row in excluded),
               'error_count': sum(bool(row['error']) for row in rows)}
    _save(output / 'summary.json', summary)
    return summary


def _save(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def run_lab_batch(scenarios: list[dict[str, Any]], topologies: list[dict[str, Any]], classifier: Any,
                  output: str | Path, *, repetitions: int = 5, require_complete: bool = True) -> dict[str, Any]:
    """Run the complete inventory sequentially; stop if lab execution fails."""
    ids = [item.get('scenario_id') for item in scenarios]
    if not ids or len(set(ids)) != len(ids) or any(not re.fullmatch(r'S\d{2}', str(s)) for s in ids):
        raise ValueError('lab scenario IDs must be unique S00 through S39')
    if require_complete and (len(ids) != 40 or set(ids) != {f'S{i:02}' for i in range(40)}):
        raise ValueError('full batch requires exactly S00 through S39')
    if len(topologies) != 2 or not 1 <= repetitions <= 10:
        raise ValueError('batch requires two topologies and 1..10 repetitions per topology')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    batch = {'schema_version': 1, 'simulated': False, 'status': 'running',
             'contains_simulated_context': any('simulated_context' in item for item in scenarios),
             'repetitions_per_topology': repetitions, 'runs': [], 'error': None}
    results = []
    fields = ['topology', 'scenario_id', 'repetition', 'method', 'expected_drift', 'detected',
              'expected_classification', 'expected_action', 'classification', 'action',
              'injection_verified', 'restored', 'collection_ms', 'detection_ms',
              'packet_loss_percent', 'input_tokens', 'output_tokens', 'error']
    def save_results() -> None:
        with (output / 'results.csv').open('w', encoding='utf-8', newline='') as target:
            writer = csv.DictWriter(target, fieldnames=fields)
            writer.writeheader()
            writer.writerows(results)
        valid = [{**item, 'report_matches_truth': None, 'detection_time_ms': item.get('detection_ms')}
                 for item in results if item.get('detected') is not None]
        topologies_seen = sorted({item['topology'] for item in results})
        _save(output / 'summary.json', {'simulated': False, 'mode': 'proposal_only',
            'detection_rows': len(valid), 'missing_detection_rows': len(results) - len(valid),
            'rows_with_errors': sum(bool(item.get('error')) for item in results),
            'combined': summarize(valid),
            'by_topology': {name: summarize([item for item in valid if item['topology'] == name])
                            for name in topologies_seen},
            'limitations': ['Wrongful revert counts are proposals, not applied service overwrites.',
                'Reconciliation time is not measured in proposal-only mode.',
                'Text diff reads FRR running-config and does not include kernel MTU settings.',
                'Blind GitOps comparison uses collected configuration and does not apply a sync.',
                'Synthetic incident and approval context is not live safety evidence.']})
    _save(output / 'manifest.json', batch)
    try:
        for topology in topologies:
            name = topology['policy']['lab_name']
            if not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', name):
                raise ValueError('invalid topology lab name')
            for scenario in scenarios:
                run_dir = output / name / scenario['scenario_id']
                run_dir.parent.mkdir(parents=True, exist_ok=True)
                row = {'topology': name, 'scenario_id': scenario['scenario_id'], 'status': 'running',
                       'artifact': str(run_dir)}
                batch['runs'].append(row)
                _save(output / 'manifest.json', batch)
                try:
                    if 'baseline_route' in scenario:
                        result = run_with_temporary_route(topology['baseline'], topology['policy'], scenario,
                            topology['runner'], classifier, run_dir, repetitions=repetitions,
                            baseline_path=topology['baseline_path'])
                    else:
                        result = run_smoke(topology['baseline'], topology['baseline_text'], topology['policy'], scenario,
                            topology['runner'], classifier, run_dir, repetitions=repetitions,
                            baseline_path=topology['baseline_path'])
                except BaseException as error:
                    row.update(status='error', error=f'{type(error).__name__}: {error}')
                    truth = scenario['ground_truth']
                    for method in ('text_diff', 'blind_gitops', 'graph_rules' if isinstance(classifier, RuleClassifier) else 'graph_slm'):
                        results.append({'topology': name, 'scenario_id': scenario['scenario_id'],
                            'repetition': None, 'method': method,
                            'expected_drift': truth['configuration_drift'],
                            'expected_classification': truth['classification'],
                            'expected_action': truth['recommendation'], 'error': row['error']})
                    save_results()
                    raise
                row.update(status='completed', passed=result['passed'],
                           restored=all(run['restored'] for run in result['runs']))
                for run in result['runs']:
                    run_dir_inner = run_dir / ('scenario' if 'baseline_route' in scenario else '') / f"run-{run['repetition']}"
                    decision_path = run_dir_inner / 'decision.json'
                    decision = json.loads(decision_path.read_text()) if decision_path.exists() else {}
                    tokens = decision.get('model', {}).get('tokens', {})
                    truth = scenario['ground_truth']
                    common = {'topology': name, 'scenario_id': scenario['scenario_id'],
                        'repetition': run['repetition'], 'expected_drift': truth['configuration_drift'],
                        'expected_classification': truth['classification'], 'expected_action': truth['recommendation'],
                        'injection_verified': run.get('injection_verified'), 'restored': run.get('restored'),
                        'collection_ms': run.get('collection_ms'), 'detection_ms': None,
                        'packet_loss_percent': run.get('packet_probes', {}).get('injected', {}).get('packet_loss_percent'),
                        'input_tokens': None, 'output_tokens': None, 'error': None}
                    for method in ('text_diff', 'blind_gitops'):
                        comparison = run['baselines'][method]
                        results.append({**common, 'method': method, 'detected': comparison['detected'],
                            'classification': None, 'action': comparison['action']})
                    results.append({**common, 'method': 'graph_rules' if isinstance(classifier, RuleClassifier) else 'graph_slm', 'detected': run['detected'],
                        'classification': run['classification'], 'action': run['recommendation'],
                        'detection_ms': run.get('graph_diff_and_analysis_ms'),
                        'input_tokens': tokens.get('input'), 'output_tokens': tokens.get('output'),
                        'error': decision.get('error')})
                save_results()
                _save(output / 'manifest.json', batch)
        batch['status'] = 'completed'
    except BaseException as error:
        batch.update(status='error', error=f'{type(error).__name__}: {error}')
        raise
    finally:
        _save(output / 'manifest.json', batch)
    return batch


def _configure(runner: Any, device: str, line: str) -> None:
    output = runner.run(device, ["vtysh", "-c", "configure terminal", "-c", line, "-c", "end"])
    if re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", output, re.I):
        raise ValueError(f"FRR rejected configuration: {output}")


def run_with_temporary_route(baseline: dict[str, Any], policy: dict[str, Any], scenario: dict[str, Any],
                             runner: Any, classifier: Any, output: str | Path, *, repetitions: int = 2,
                             baseline_path: str = 'intent/baseline.yml') -> dict[str, Any]:
    """Add a scoped test route to the clean lab, run the case, then remove it."""
    validate_policy(policy)
    if policy.get('scope') != 'lab_only' or not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', policy.get('lab_name', '')):
        raise ValueError('temporary baseline route requires a named lab-only policy')
    device = scenario['device']
    if device not in baseline['routers']:
        raise ValueError('unknown route device')
    route = scenario['baseline_route']
    prefix = str(ipaddress.IPv4Network(route['prefix'], strict=True))
    next_hop = str(ipaddress.IPv4Address(route['next_hop']))
    distance = route['distance']
    if type(distance) is not int or not 1 <= distance <= 255:
        raise ValueError('invalid baseline route distance')
    if any(item['prefix'] == prefix for item in baseline['routers'][device].get('static_routes', [])):
        raise ValueError('temporary route prefix already exists in baseline')
    desired = intended_state(baseline)
    graph = build_relationship_graph(desired, baseline.get('management_interface'))
    if resolve_next_hop(graph, device, next_hop)['status'] != 'resolved':
        raise ValueError('temporary baseline next-hop must be a directly connected lab router')
    runner.verify_lab(list(baseline['routers']), policy['lab_name'])
    before = collect_live_state(list(baseline['routers']), runner, acl_interfaces=monitored_acl_interfaces(baseline))
    validate_snapshot(before, baseline)
    if report(baseline, before)['drift_count']:
        raise ValueError('lab is not clean before temporary baseline setup')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    line = f'ip route {prefix} {next_hop} {distance}'
    status = {'temporary_route': route, 'device': device, 'restored': False, 'error': None}
    _save(output / 'setup.json', status)
    amended = deepcopy(baseline)
    amended['routers'][device].setdefault('static_routes', []).append(
        {'prefix': prefix, 'next_hop': next_hop, 'distance': distance})
    try:
        _configure(runner, device, line)
        result = run_smoke(amended, yaml.safe_dump(amended, sort_keys=False), policy, scenario,
                           runner, classifier, output / 'scenario', repetitions=repetitions,
                           baseline_path=baseline_path)
    except BaseException as error:
        status['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        _configure(runner, device, 'no ' + line)
        restored = collect_live_state(list(baseline['routers']), runner, acl_interfaces=monitored_acl_interfaces(baseline))
        validate_snapshot(restored, baseline)
        status['restored'] = report(baseline, restored)['drift_count'] == 0
        _save(output / 'setup.json', status)
        if not status['restored']:
            raise ValueError('temporary baseline route cleanup did not restore the lab')
    return result


def _refresh_bgp(runner: Any, device: str) -> None:
    output = runner.run(device, ["vtysh", "-c", "clear bgp ipv4 unicast * soft in"])
    if re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", output, re.I):
        raise ValueError(f"FRR rejected BGP soft refresh: {output}")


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


def _bgp_snapshot_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Summarize observed attributes without inferring validity or forwarding."""
    routes = snapshot.get("routes")
    if not isinstance(routes, dict):
        return {"status": "unknown", "reason": "BGP routes are unavailable"}
    entries = []
    for prefix, paths in sorted(routes.items()):
        if not isinstance(paths, list):
            return {"status": "unknown", "reason": "Unsupported BGP route format"}
        for path in paths:
            if not isinstance(path, dict):
                return {"status": "unknown", "reason": "Unsupported BGP path format"}
            entries.append({"prefix": prefix, "peer": path.get("peerId"),
                            "local_preference": path.get("locPrf"),
                            "valid": path.get("valid"), "bestpath": path.get("bestpath")})
    return {"status": "observed", "paths": entries}


def _selected_bgp_peer(snapshot: dict[str, Any]) -> str | None:
    paths = snapshot.get('paths')
    if not isinstance(paths, list):
        return None
    selected = [path.get('peer', {}).get('peerId') for path in paths if isinstance(path, dict)
                and path.get('valid') is True and isinstance(path.get('bestpath'), dict)
                and path['bestpath'].get('overall') is True]
    return selected[0] if len(selected) == 1 and isinstance(selected[0], str) else None


def run_bgp_path_check(baseline: dict[str, Any], runner: Any, output: str | Path,
                       *, lab_name: str = 'drift-detection-tubes') -> dict[str, Any]:
    """Run a bounded, temporary two-path BGP experiment on the project ring."""
    routers = sorted(baseline['routers'])
    if (routers != ['r1', 'r2', 'r3', 'r4', 'r5', 'r6']
            or lab_name not in {'drift-detection-tubes', 'drift-detection-extra'}):
        raise ValueError('BGP path check requires the six-router project lab')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    manifest = {'schema_version': 1, 'mode': 'temporary_lab_scenario', 'passed': False,
                'restored': False, 'baseline_sha256': fingerprint(baseline)}
    _save(output / 'manifest.json', manifest)
    dirty = False

    def command(router: str, *lines: str) -> None:
        args = ['vtysh', '-c', 'configure terminal']
        for line in lines:
            args += ['-c', line]
        result = runner.run(router, args + ['-c', 'end'])
        if re.search(r'%\s*(Unknown|Invalid|Ambiguous|Can\x27t|Command incomplete)', result, re.I):
            raise ValueError(f'FRR rejected configuration: {result}')

    def snapshot(label: str) -> dict[str, Any]:
        value = extract_json(runner.run('r1', ['vtysh', '-c', 'show bgp ipv4 unicast 198.18.0.1/32 json']))
        if not isinstance(value, dict):
            raise ValueError('BGP route snapshot is malformed')
        _save(output / f'bgp-{label}.json', value)
        routes = {router: extract_json(runner.run(router, ['vtysh', '-c', 'show ip route 198.18.0.1/32 json']))
                  for router in routers}
        _save(output / f'rib-{label}.json', routes)
        return value

    try:
        manifest['containers'] = runner.verify_lab(routers, lab_name)
        before = collect_live_state(routers, runner, acl_interfaces=monitored_acl_interfaces(baseline))
        if report(baseline, before)['drift_count']:
            raise ValueError('lab is not clean; refusing BGP path experiment')
        for router in ('r1', 'r2', 'r3', 'r4'):
            config = runner.run(router, ['vtysh', '-c', 'show running-config'])
            if '198.18.0.1' in config or 'RM-TEMP-PATH' in config:
                raise ValueError('temporary BGP path identifiers already exist')
            if router in ('r1', 'r4') and 'access-list BGP-LOOPBACK-ACL seq 10 ' in config:
                raise ValueError('temporary ACL sequence is already in use')
            if 'router bgp 65000' not in config:
                raise ValueError('expected BGP AS is absent')
        if 'neighbor 10.255.0.3 route-map RM-BGP in' not in before['routers']['r1']['configuration']['bgp']:
            raise ValueError('expected r1 peer policy is absent')
        dirty = True
        for router in ('r1', 'r4'):
            command(router, 'access-list BGP-LOOPBACK-ACL seq 10 permit 198.18.0.1/32')
        for router in ('r2', 'r3'):
            command(router, 'interface lo', 'ip address 198.18.0.1/32', 'exit',
                    'router bgp 65000', 'address-family ipv4 unicast', 'network 198.18.0.1/32')
        sleep(5)
        _refresh_bgp(runner, 'r1')
        sleep(3)
        first = snapshot('before')
        first_probe = _probe(runner, 'r1', '198.18.0.1')
        _save(output / 'probe-before.json', first_probe)
        command('r1', 'route-map RM-TEMP-PATH permit 10', 'set local-preference 200', 'exit',
                'router bgp 65000', 'address-family ipv4 unicast',
                'neighbor 10.255.0.3 route-map RM-TEMP-PATH in')
        _refresh_bgp(runner, 'r1')
        sleep(3)
        second = snapshot('changed')
        second_probe = _probe(runner, 'r1', '198.18.0.1')
        _save(output / 'probe-changed.json', second_probe)
        manifest['before_peer'] = _selected_bgp_peer(first)
        manifest['changed_peer'] = _selected_bgp_peer(second)
        manifest['observed_path_change'] = (manifest['before_peer'] == '10.255.0.2'
                                            and manifest['changed_peer'] == '10.255.0.3')
        manifest['probe_success'] = first_probe['success'] and second_probe['success']
    except BaseException as error:
        manifest['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        if dirty:
            errors = []
            commands = [
                ('r1', ('router bgp 65000', 'address-family ipv4 unicast',
                        'neighbor 10.255.0.3 route-map RM-BGP in', 'exit-address-family', 'exit',
                        'no route-map RM-TEMP-PATH', 'no access-list BGP-LOOPBACK-ACL seq 10 permit 198.18.0.1/32')),
                ('r4', ('no access-list BGP-LOOPBACK-ACL seq 10 permit 198.18.0.1/32',)),
                *[(router, ('router bgp 65000', 'address-family ipv4 unicast', 'no network 198.18.0.1/32',
                            'exit-address-family', 'exit', 'interface lo', 'no ip address 198.18.0.1/32'))
                  for router in ('r2', 'r3')],
            ]
            for router, lines in commands:
                try:
                    command(router, *lines)
                except Exception as error:
                    errors.append(f'{router}: {error}')
            try:
                _refresh_bgp(runner, 'r1')
                sleep(3)
                restored = collect_live_state(routers, runner, acl_interfaces=monitored_acl_interfaces(baseline))
                _save(output / 'restored.json', restored)
                manifest['restored'] = report(baseline, restored)['drift_count'] == 0
            except Exception as error:
                errors.append(f'verification: {error}')
            if not manifest['restored']:
                errors.append('baseline not verified')
            if errors:
                manifest['restoration_errors'] = errors
            manifest['passed'] = bool(not errors and manifest.get('observed_path_change') and manifest.get('probe_success'))
        _save(output / 'manifest.json', manifest)
        if manifest.get('restoration_errors'):
            raise RuntimeError('BGP path experiment restoration failed; inspect artifacts')
    return manifest


def run_smoke(baseline: dict[str, Any], baseline_text: str, policy: dict[str, Any],
              scenario: dict[str, Any], runner: Any, classifier: Any, output: str | Path,
              *, repetitions: int = 2, baseline_path: str = "intent/baseline.yml") -> dict[str, Any]:
    validate_policy(policy)
    lab_name = policy.get("lab_name")
    if (policy["scope"] != "lab_only" or not isinstance(lab_name, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", lab_name)):
        raise ValueError("smoke requires a lab_only policy with a valid lab_name")
    if not 1 <= repetitions <= 10:
        raise ValueError("smoke repetitions must be 1..10")
    device = scenario["device"]
    operation = scenario.get("operation")
    simulated_context = scenario.get('simulated_context')
    if simulated_context is not None:
        if operation != 'replace_static_route' or not isinstance(simulated_context, dict):
            raise ValueError('simulated incident is supported only for a route replacement')
        policy = deepcopy(policy)
        route = scenario['baseline_route']
        policy['approved_backups'] = [{'device': device, 'prefix': route['prefix'],
            'primary_next_hop': route['next_hop'], 'backup_next_hop': scenario['next_hop']}]
        validate_policy(policy)
    if operation not in {"no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp", "add_static_route", "replace_static_route", "remove_static_route", "set_mtu", "set_bgp_preference", "replace_bgp_acl", "add_traffic_drop"} or device not in baseline["routers"]:
        raise ValueError("unsupported smoke operation or device")
    target = str(ipaddress.IPv4Address(scenario["probe_target"]))
    desired = intended_state(baseline)
    owners = [router for router, record in desired["routers"].items()
        if any(str(ipaddress.ip_interface(address).ip) == target
               for data in record["configuration"]["interfaces"].values()
               for address in data["addresses"])]
    if len(owners) != 1 or (owners[0] == device) != (operation == 'add_traffic_drop'):
        raise ValueError("probe must target a unique different router in this lab")
    probe_device = scenario.get('probe_device', device)
    if probe_device not in baseline['routers']:
        raise ValueError('probe device is absent from baseline')
    graph = build_relationship_graph(desired, baseline.get("management_interface"))
    if operation in ("no_change", "refresh_bgp"):
        inject = restore = []
    elif operation == 'cosmetic_route':
        prefix = str(ipaddress.IPv4Network(scenario['prefix'], strict=True))
        existing = [item for item in desired['routers'][device]['configuration']['static_routes'] if item['prefix'] == prefix]
        if len(existing) != 1:
            raise ValueError('cosmetic route requires exactly one matching baseline route')
        route = existing[0]
        cosmetic_line = f"ip   route   {prefix}   {route['next_hop']}   {route['distance']}"
        inject = ['vtysh', '-c', 'configure terminal', '-c', cosmetic_line, '-c', 'end']
        restore = []
    elif operation == 'flush_neighbor':
        name = scenario['interface']
        if name not in baseline['routers'][device]['interfaces'] or name in {'lo', baseline.get('management_interface')}:
            raise ValueError('neighbor flush requires a lab data interface')
        binding = resolve_next_hop(graph, device, target)
        if binding['status'] != 'resolved' or binding['egress_interface'] != f'interface/{device}/{name}':
            raise ValueError('neighbor probe must target the directly connected peer')
        inject = ['ip', 'neigh', 'flush', 'dev', name]
        restore = []
    elif operation == "add_static_route":
        route = scenario["route"]
        prefix = str(ipaddress.IPv4Network(route["prefix"], strict=True))
        next_hop = str(ipaddress.IPv4Address(route["next_hop"]))
        if type(route.get("distance")) is not int or not 1 <= route["distance"] <= 255:
            raise ValueError("invalid static route distance")
        if prefix != target + "/32" and scenario.get('probe_route_impact') is not False:
            raise ValueError("route must target probe endpoint, or explicitly mark probe_route_impact false")
        if any(entry["prefix"] == prefix for entry in baseline["routers"][device].get("static_routes", [])):
            raise ValueError("injection prefix is already configured in intent")
        if resolve_next_hop(graph, device, next_hop)["status"] != "resolved":
            raise ValueError("injected next-hop must resolve to a known directly connected router")
        line = f"ip route {prefix} {next_hop} {route['distance']}"
        inject = ["vtysh", "-c", "configure terminal", "-c", line, "-c", "end"]
        restore = ["vtysh", "-c", "configure terminal", "-c", "no " + line, "-c", "end"]
    elif operation in ('replace_static_route', 'remove_static_route'):
        prefix = str(ipaddress.IPv4Network(scenario['prefix'], strict=True))
        existing = [item for item in desired['routers'][device]['configuration']['static_routes']
                    if item['prefix'] == prefix]
        if len(existing) != 1:
            raise ValueError('route operation requires exactly one baseline route for prefix')
        old_route = existing[0]
        old_line = f"ip route {prefix} {old_route['next_hop']} {old_route['distance']}"
        new_line = None
        if operation == 'replace_static_route':
            next_hop = str(ipaddress.IPv4Address(scenario['next_hop']))
            distance = scenario['distance']
            if type(distance) is not int or not 1 <= distance <= 255:
                raise ValueError('invalid static route distance')
            if next_hop == old_route['next_hop'] and distance == old_route['distance']:
                raise ValueError('replacement route must differ from baseline')
            new_line = f'ip route {prefix} {next_hop} {distance}'
        inject = ['vtysh', '-c', 'configure terminal', '-c', 'no ' + old_line]
        if new_line:
            inject += ['-c', new_line]
        inject += ['-c', 'end']
        restore = ['vtysh', '-c', 'configure terminal']
        if new_line:
            restore += ['-c', 'no ' + new_line]
        restore += ['-c', old_line, '-c', 'end']
    elif operation == "set_mtu":
        name, mtu = scenario["interface"], scenario["mtu"]
        interfaces = baseline["routers"][device]["interfaces"]
        if (name not in interfaces or name in {"lo", baseline.get("management_interface")}
                or type(mtu) is not int or not 576 <= mtu < interfaces[name]["mtu"]
                or policy.get("required_mtu", {}).get(device, {}).get(name) != interfaces[name]["mtu"]):
            raise ValueError("MTU scenario must lower a policy-controlled data interface")
        binding = resolve_next_hop(graph, device, target)
        if binding["status"] != "resolved" or binding["egress_interface"] != f"interface/{device}/{name}":
            raise ValueError("MTU probe must target the directly connected peer")
        inject = ["ip", "link", "set", "dev", name, "mtu", str(mtu)]
        restore = ["ip", "link", "set", "dev", name, "mtu", str(interfaces[name]["mtu"])]
    elif operation == 'set_bgp_preference':
        name, sequence, preference = scenario["route_map"], scenario["sequence"], scenario["local_preference"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                or type(sequence) is not int or not 1 <= sequence <= 65535
                or type(preference) is not int or not 0 <= preference <= 4294967295):
            raise ValueError("invalid BGP route-map or preference")
        required = policy.get("required_bgp_local_preference", {}).get(device, {}).get(f"{name} {sequence}")
        policies = desired["routers"][device]["configuration"].get("routing_policies", [])
        if (type(required) is not int or required == preference
                or policies.count(f"route-map {name} permit {sequence}") != 1
                or policies.count(f"set local-preference {required}") != 1
                or len([line for line in policies if line.startswith("route-map ")]) != 1
                or len([line for line in policies if line.startswith("set local-preference ")]) != 1):
            raise ValueError("BGP scenario requires one policy-controlled route-map and preference")
        if resolve_next_hop(graph, device, target)["status"] != "resolved":
            raise ValueError("BGP probe must target a directly connected peer")
        command_prefix = ["vtysh", "-c", "configure terminal", "-c", f"route-map {name} permit {sequence}", "-c"]
        inject = command_prefix + [f"set local-preference {preference}", "-c", "end"]
        restore = command_prefix + [f"set local-preference {required}", "-c", "end"]
    elif operation == 'replace_bgp_acl':
        acl_name = scenario['acl_name']
        action = scenario['action']
        acl_prefix = str(ipaddress.IPv4Network(scenario['prefix'], strict=True))
        if not isinstance(acl_name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', acl_name) or action not in ('permit', 'deny'):
            raise ValueError('invalid ACL name or action')
        acl_before = desired['routers'][device]['configuration'].get('access_lists', [])
        matching = [entry for entry in acl_before if entry.startswith(f'access-list {acl_name} ')]
        if len(matching) != 1:
            raise ValueError('ACL replacement requires exactly one baseline rule with this name')
        acl_old = matching[0]
        acl_new = f'access-list {acl_name} {action} {acl_prefix}'
        if acl_old == acl_new:
            raise ValueError('replacement ACL must differ from baseline')
        inject = ['vtysh', '-c', 'configure terminal', '-c', 'no ' + acl_old, '-c', acl_new, '-c', 'end']
        restore = ['vtysh', '-c', 'configure terminal', '-c', 'no ' + acl_new, '-c', acl_old, '-c', 'end']
    else:
        name, priority = scenario['interface'], scenario['priority']
        source = str(ipaddress.IPv4Address(scenario['source']))
        destination = str(ipaddress.IPv4Address(scenario['destination']))
        flow = {'device': device, 'interface': name, 'source': source,
                'destination': destination, 'protocol': 'icmp'}
        if (flow not in policy.get('required_traffic_flows', [])
                or name not in baseline['routers'][device].get('traffic_acl_interfaces', [])
                or baseline['routers'][device].get('traffic_acls') != []
                or type(priority) is not int or not 1 <= priority <= 65535
                or destination != target or probe_device == device):
            raise ValueError('traffic ACL scenario is outside monitored policy scope')
        source_owners = [router for router, record in desired['routers'].items()
                         if any(str(ipaddress.ip_interface(address).ip) == source
                                for data in record['configuration']['interfaces'].values()
                                for address in data['addresses'])]
        if source_owners != [probe_device] or resolve_next_hop(graph, device, source)['egress_interface'] != f'interface/{device}/{name}':
            raise ValueError('traffic ACL probe source must be the directly connected peer')
        inject = ['tc', 'filter', 'add', 'dev', name, 'ingress', 'protocol', 'ip', 'pref', str(priority),
                  'flower', 'src_ip', source + '/32', 'dst_ip', destination + '/32', 'ip_proto', 'icmp', 'action', 'drop']
        restore = ['tc', 'qdisc', 'del', 'dev', name, 'clsact']
        traffic_rule = {'interface': name, 'priority': priority, 'source': source + '/32',
                        'destination': destination + '/32', 'protocol': 'icmp', 'action': 'drop'}
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    manifest: dict[str, Any] = {"schema_version": 1, "mode": "scenario_applied_proposal_dry_run",
        "simulated": False, "scenario": scenario, "baseline_sha256": fingerprint(baseline),
        "policy_sha256": fingerprint(policy), "runs": [], "passed": False}
    _save(output / "manifest.json", manifest)
    try:
        manifest["containers"] = runner.verify_lab(list(baseline["routers"]), policy["lab_name"])
        manifest["model"] = None if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp") else classifier.preflight()
        for index in range(repetitions):
            directory = output / f"run-{index + 1}"
            directory.mkdir()
            record: dict[str, Any] = {"repetition": index + 1, "restored": False}
            manifest["runs"].append(record)
            before = collect_live_state(list(baseline["routers"]), runner, acl_interfaces=monitored_acl_interfaces(baseline))
            validate_snapshot(before, baseline)
            _save(directory / "before.json", before)
            if operation in ('replace_static_route', 'remove_static_route'):
                _save(directory / 'baseline.json', baseline)
            raw_before = runner.run(device, ['vtysh', '-c', 'show running-config'])
            (directory / 'running-config-before.txt').write_text(raw_before, encoding='utf-8')
            if operation == "set_bgp_preference":
                _save(directory / "bgp-before.json", extract_json(runner.run(device, ["vtysh", "-c", "show bgp ipv4 unicast json"])))
            if report(baseline, before)["drift_count"]:
                raise ValueError("lab is not clean; refusing to modify existing drift")
            initial_probe = _probe(runner, probe_device, target)
            _save(directory / "probe-before.json", initial_probe)
            record["packet_probes"] = {"before": {
                "transmitted": initial_probe["transmitted"],
                "received": initial_probe["received"],
                "packet_loss_percent": initial_probe["packet_loss_percent"],
                "success": initial_probe["success"]}}
            if not initial_probe["success"]:
                raise ValueError("baseline connectivity check failed")
            if operation == 'flush_neighbor':
                neighbors_before = runner.run(device, ['ip', 'neigh', 'show', 'dev', name, 'to', target])
                if not neighbors_before.strip():
                    raise ValueError('neighbor entry was not learned during baseline probe')
                (directory / 'neighbors-before.txt').write_text(neighbors_before, encoding='utf-8')
            if operation == 'add_traffic_drop':
                qdiscs = extract_json(runner.run(device, ['tc', '-j', 'qdisc', 'show', 'dev', name]))
                if not isinstance(qdiscs, list) or any(q.get('kind') in ('clsact', 'ingress') for q in qdiscs):
                    raise ValueError('existing ingress qdisc prevents scoped ACL experiment')
            dirty = False
            _save(directory / "recovery.json", {"device": device,
                "commands": [restore], "note": "Restore the injected change, then recollect and verify baseline/probes."})
            try:
                dirty = True  # command may partially apply before failing
                injection_started = perf_counter()
                if operation == "no_change":
                    pass
                elif operation == 'refresh_bgp':
                    _refresh_bgp(runner, device)
                elif operation == 'cosmetic_route':
                    _configure(runner, device, cosmetic_line)
                elif operation == "add_static_route":
                    _configure(runner, device, line)
                else:
                    if operation == 'add_traffic_drop':
                        runner.run(device, ['tc', 'qdisc', 'add', 'dev', name, 'clsact'])
                    response = runner.run(device, inject)
                    if operation in ("set_bgp_preference", "replace_bgp_acl", "replace_static_route", "remove_static_route") and re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", response, re.I):
                        raise ValueError(f"FRR rejected configuration: {response}")
                    if operation in ("set_bgp_preference", "replace_bgp_acl"):
                        _refresh_bgp(runner, device)
                record["injection_ms"] = (perf_counter() - injection_started) * 1000
                if operation == 'flush_neighbor':
                    neighbors_after = runner.run(device, ['ip', 'neigh', 'show', 'dev', name, 'to', target])
                    (directory / 'neighbors-after.txt').write_text(neighbors_after, encoding='utf-8')
                    if neighbors_after.strip():
                        raise ValueError('neighbor entry remained after flush')
                collection_started = perf_counter()
                observed = collect_live_state(list(baseline["routers"]), runner, acl_interfaces=monitored_acl_interfaces(baseline))
                record["collection_ms"] = (perf_counter() - collection_started) * 1000
                validate_snapshot(observed, baseline)
                diff_started = perf_counter()
                result = wire(report(baseline, observed))
                relationships = analyze_relationships(baseline, observed)
                record["graph_diff_and_analysis_ms"] = (perf_counter() - diff_started) * 1000
                record["timing_boundary"] = "injection, collection, and graph diff plus analysis measured separately; excludes validation and SLM"
                _save(directory / "observed.json", observed)
                _save(directory / "drift.json", result)
                _save(directory / "relationships.json", relationships)
                raw_observed = runner.run(device, ['vtysh', '-c', 'show running-config'])
                (directory / 'running-config-observed.txt').write_text(raw_observed, encoding='utf-8')
                text_diff = ''.join(difflib.unified_diff(raw_before.splitlines(keepends=True),
                    raw_observed.splitlines(keepends=True), fromfile='before', tofile='observed'))
                (directory / 'text.diff').write_text(text_diff, encoding='utf-8')
                config_changed = any(before['routers'][router]['configuration'] != observed['routers'][router]['configuration']
                                     for router in baseline['routers'])
                record['baselines'] = {
                    'text_diff': {'detected': bool(text_diff), 'action': 'PROPOSE_REVERT' if text_diff else 'NO_ACTION',
                                  'scope': 'FRR running-config only; kernel interface settings are not included'},
                    'blind_gitops': {'detected': config_changed,
                                     'action': 'PROPOSE_REVERT' if config_changed else 'NO_ACTION',
                                     'mode': 'proposal_only', 'note': 'compares collected configurations directly; no overwrite applied'},
                }
                if operation == "set_bgp_preference":
                    _save(directory / "bgp-injected.json", extract_json(runner.run(device, ["vtysh", "-c", "show bgp ipv4 unicast json"])))
                if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp"):
                    expected = []
                elif operation == "add_static_route":
                    expected = [{"kind": "unexpected_object", "object": f"static-route/{device}/{prefix}/{next_hop}/{route['distance']}"}]
                elif operation in ('replace_static_route', 'remove_static_route'):
                    expected = [{'kind': 'missing_object', 'object': f"static-route/{device}/{prefix}/{old_route['next_hop']}/{old_route['distance']}"}]
                    if new_line:
                        expected.append({'kind': 'unexpected_object', 'object': f'static-route/{device}/{prefix}/{next_hop}/{distance}'})
                elif operation == "set_mtu":
                    expected = [{"kind": "attribute_changed", "object": f"interface/{device}/{name}",
                                 "attribute": "mtu", "expected": interfaces[name]["mtu"], "observed": mtu}]
                elif operation == 'set_bgp_preference':
                    expected = [{"kind": "attribute_changed", "object": f"router/{device}",
                                 "attribute": "routing_policies", "expected": sorted(policies),
                                 "observed": sorted(f"set local-preference {preference}" if item == f"set local-preference {required}" else item for item in policies)}]
                elif operation == 'replace_bgp_acl':
                    expected = [{"kind": "attribute_changed", "object": f"router/{device}",
                                 "attribute": "access_lists", "expected": sorted(acl_before),
                                 "observed": sorted(acl_new if item == acl_old else item for item in acl_before)}]
                else:
                    expected = [{'kind': 'attribute_changed', 'object': f'router/{device}', 'attribute': 'traffic_acls',
                                 'expected': [], 'observed': [[name, priority, source + '/32', destination + '/32', 'icmp', 'drop']]}]
                config = observed['routers'][device]['configuration']
                if operation == 'add_static_route':
                    injected_ok = route in config['static_routes']
                elif operation in ('replace_static_route', 'remove_static_route'):
                    injected_ok = old_route not in config['static_routes']
                    if new_line:
                        injected_ok = injected_ok and {'prefix': prefix, 'next_hop': next_hop, 'distance': distance} in config['static_routes']
                elif operation == 'set_mtu':
                    injected_ok = config['interfaces'][name]['mtu'] == mtu
                elif operation == 'set_bgp_preference':
                    injected_ok = f'set local-preference {preference}' in config['routing_policies']
                elif operation == 'replace_bgp_acl':
                    canonical_acl = _acl_lines(config['access_lists'])
                    injected_ok = acl_new in canonical_acl and acl_old not in canonical_acl
                elif operation == 'add_traffic_drop':
                    injected_ok = traffic_rule in config['traffic_acls']
                else:
                    injected_ok = True
                record['injection_verified'] = injected_ok
                if not injected_ok:
                    raise ValueError('requested configuration was not observed after injection')
                record['detected'] = bool(result['drift'])
                record['expected_drift'] = scenario.get('ground_truth', {}).get('configuration_drift', bool(expected))
                record['detection_matches_truth'] = record['detected'] == record['expected_drift']
                record['exact_drift_match'] = result['drift'] == expected
                injected_probe = _probe(runner, probe_device, target)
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
                    if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp"):
                        pass
                    elif operation == "add_static_route":
                        _configure(runner, device, "no " + line)
                    else:
                        if operation == 'add_traffic_drop':
                            qdiscs = extract_json(runner.run(device, ['tc', '-j', 'qdisc', 'show', 'dev', name]))
                            response = runner.run(device, restore) if any(q.get('kind') == 'clsact' for q in qdiscs) else ''
                        else:
                            response = runner.run(device, restore)
                        if operation in ("set_bgp_preference", "replace_bgp_acl", "replace_static_route", "remove_static_route") and re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", response, re.I):
                            raise ValueError(f"FRR rejected restoration: {response}")
                        if operation in ("set_bgp_preference", "replace_bgp_acl"):
                            _refresh_bgp(runner, device)
                    restored = collect_live_state(list(baseline["routers"]), runner, acl_interfaces=monitored_acl_interfaces(baseline))
                    validate_snapshot(restored, baseline)
                    _save(directory / "restored.json", restored)
                    if operation == "set_bgp_preference":
                        _save(directory / "bgp-restored.json", extract_json(runner.run(device, ["vtysh", "-c", "show bgp ipv4 unicast json"])))
                    restored_probe = _probe(runner, probe_device, target)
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
            if operation == "set_bgp_preference":
                record["bgp_observations"] = {
                    phase: _bgp_snapshot_summary(json.loads((directory / f"bgp-{phase}.json").read_text()))
                    for phase in ("before", "injected", "restored")}
            if operation in ("no_change", "cosmetic_route", "flush_neighbor", "refresh_bgp"):
                record.update(pipeline_completed=True, classification=None,
                              recommendation="NO_ACTION", ground_truth_match=not record['detected'],
                              proposal_sha256=None)
                continue
            # Restore before inference so model timeouts do not leave drift active.
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            def fact(value: Any, kind: str, reference: str, observed_at: str | None = None) -> dict[str, Any]:
                return {"value": value, "source": {"kind": kind,
                    "ref": str(directory / reference), "simulated": False}, "observed_at": observed_at or stamp}
            evidence = {} if operation == 'replace_bgp_acl' else {
                **({'expected_next_hop': fact(old_route['next_hop'], 'GIT_CONFIG', 'baseline.json')} if operation in ('replace_static_route', 'remove_static_route') else {}),
                **({'actual_next_hop': fact(next_hop, 'FRR_CONFIG', 'observed.json', observed['collected_at'])} if operation == 'replace_static_route' else {}),
                'backup_approved': fact(False, 'POLICY', 'policy.json'),
                'restore_connectivity_verified': fact(True, 'PROBE', 'probe-restored.json', restored_probe['observed_at']),
                'restored_config_verified': fact(True, 'FRR_CONFIG', 'restored.json', restored['collected_at']),
            } if operation in ('replace_static_route', 'remove_static_route') else {
                "actual_next_hop": fact(next_hop, "FRR_CONFIG", "observed.json", observed['collected_at']),
                "backup_approved": fact(False, "POLICY", "policy.json"),
                "restore_connectivity_verified": fact(True, "PROBE", "probe-restored.json", restored_probe['observed_at']),
                "restored_config_verified": fact(True, "FRR_CONFIG", "restored.json", restored['collected_at']),
            } if operation == "add_static_route" else {
                "mtu_required": fact(interfaces[name]["mtu"], "POLICY", "policy.json"),
                "mtu_observed": fact(mtu, "INTERFACE_STATUS", "observed.json", observed['collected_at']),
                "restore_connectivity_verified": fact(True, "PROBE", "probe-restored.json", restored_probe['observed_at']),
                "restored_config_verified": fact(True, "INTERFACE_STATUS", "restored.json", restored['collected_at']),
            } if operation == "set_mtu" else {
                "bgp_preference_required": fact(required, "POLICY", "policy.json"),
                "bgp_preference_observed": fact(preference, "FRR_CONFIG", "observed.json", observed['collected_at']),
                "restore_connectivity_verified": fact(True, "PROBE", "probe-restored.json", restored_probe['observed_at']),
                "restored_config_verified": fact(True, "FRR_CONFIG", "restored.json", restored['collected_at']),
            } if operation == 'set_bgp_preference' else {
                'traffic_policy': fact(flow, 'POLICY', 'policy.json'),
                'traffic_observed': fact(traffic_rule, 'TC_CONFIG', 'observed.json', observed['collected_at']),
                'traffic_blocked': fact(injected_probe['transmitted'] == 3 and injected_probe['received'] == 0, 'PROBE', 'probe-injected.json', injected_probe['observed_at']),
                'traffic_probe_scope': fact(flow, 'PROBE', 'probe-injected.json', injected_probe['observed_at']),
                'restore_connectivity_verified': fact(True, 'PROBE', 'probe-restored.json', restored_probe['observed_at']),
                'restored_config_verified': fact(True, 'TC_CONFIG', 'restored.json', restored['collected_at']),
            }
            if scenario.get('omit_restoration_evidence') is True:
                evidence.pop('restore_connectivity_verified', None)
                evidence.pop('restored_config_verified', None)
            if simulated_context is not None:
                # These are controlled experiment inputs, never live safety evidence.
                for key, kind in [('backup_approved', 'POLICY'), ('primary_reachable', 'PROBE'),
                                  ('backup_reachable', 'PROBE'), ('approval_present', 'APPROVAL_RECORD'),
                                  ('approval_revoked', 'APPROVAL_RECORD')]:
                    if key in simulated_context:
                        evidence[key] = {'value': simulated_context[key], 'source': {'kind': kind,
                            'ref': 'scenario:' + scenario['scenario_id'], 'simulated': True}, 'observed_at': stamp}
                    else:
                        evidence.pop(key, None)
            _save(directory / "policy.json", policy)
            decision = run_pipeline(baseline, observed, policy, classifier,
                scenario_id=scenario["scenario_id"], device=device, evidence=evidence,
                baseline_text=baseline_text, baseline_path=baseline_path)
            _save(directory / "decision.json", decision)
            (directory / "proposal.patch").write_text(decision["proposal"]["patch"], encoding="utf-8")
            record["pipeline_completed"] = decision["error"] is None
            evaluated = decision['validation']['recommendation']
            record["classification"] = evaluated['classification'] if evaluated else None
            record["recommendation"] = evaluated['recommendation'] if evaluated else 'NO_ACTION'
            expected_action = "REVIEW_REQUIRED" if operation in ("set_bgp_preference", "replace_bgp_acl") or scenario.get('omit_restoration_evidence') is True else "PROPOSE_REVERT"
            expected_class = "UNCERTAIN" if operation == "replace_bgp_acl" else "POLICY_VIOLATION"
            if 'ground_truth' in scenario:
                expected_class = scenario['ground_truth']['classification']
                expected_action = scenario['ground_truth']['recommendation']
            record['ground_truth'] = {'classification': expected_class, 'recommendation': expected_action}
            record["ground_truth_match"] = record["classification"] == expected_class and record["recommendation"] == expected_action
            record["proposal_sha256"] = fingerprint(decision["proposal"]["patch"])
        signatures = {(row["classification"], row["recommendation"], row["proposal_sha256"])
                      for row in manifest["runs"]}
        manifest["consistent"] = len(signatures) == 1 if repetitions > 1 else None
        manifest["passed"] = (repetitions == 1 or manifest["consistent"]) and all(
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
