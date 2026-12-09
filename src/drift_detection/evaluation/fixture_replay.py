"""Fixture replay orchestration for research evaluation."""

from datetime import datetime, timezone
import csv
import hashlib
import json
import re
from pathlib import Path
from time import perf_counter
from typing import Any

from ..detector import report
from ..graph import intended_state, wire
from ..decision.engine import ModelError, fingerprint, run_pipeline, validate_recommendation
from .metrics import summarize
from .replay import apply_mutations
from .comparators import blind_gitops_changed, text_diff


def _save(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")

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
                delta = text_diff(raw_before, raw_after)
                base_row = {"scenario_id": sid, "repetition": repetition, "simulated": True,
                    "expected_drift": golden["configuration_drift"],
                    "expected_classification": expected["classification"] if expected else None,
                    "expected_action": expected["recommendation"] if expected else None,
                    "detection_time_ms": None, "recommendation_time_ms": None,
                    "patch_generation_time_ms": None, "pipeline_total_ms": None}
                for method in ("blind_gitops", "text_diff"):
                    changed = blind_gitops_changed(raw_before, raw_after) if method == "blind_gitops" else bool(delta)
                    rows.append({**base_row, "method": method, "detected": changed,
                        "classification": None, "action": "PROPOSE_REVERT" if changed else "NO_ACTION",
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
                    backend = "rules" if classifier.__class__.__name__ == "RuleClassifier" else "ollama"
                else:
                    decision = {"classification": None, "recommendation": "NO_ACTION"}
                    backend = "rules" if classifier.__class__.__name__ == "RuleClassifier" else "ollama"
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


