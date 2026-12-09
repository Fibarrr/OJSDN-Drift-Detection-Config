"""Batch orchestration for bounded live-lab experiments."""

import csv
import json
from pathlib import Path
import re
from typing import Any

from ..evaluation.metrics import summarize


def save(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")

def run_lab_batch(scenarios: list[dict[str, Any]], topologies: list[dict[str, Any]], classifier: Any,
                  output: str | Path, *, repetitions: int = 5, require_complete: bool = True, smoke_runner: Any = None, temporary_route_runner: Any = None) -> dict[str, Any]:
    """Run the complete inventory sequentially; stop if lab execution fails."""
    if smoke_runner is None:
        from .smoke import run_smoke as smoke_runner
    if temporary_route_runner is None:
        from .temporary_route import run_with_temporary_route as temporary_route_runner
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
        save(output / 'summary.json', {'simulated': False, 'mode': 'proposal_only',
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
    save(output / 'manifest.json', batch)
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
                save(output / 'manifest.json', batch)
                try:
                    if 'baseline_route' in scenario:
                        result = temporary_route_runner(topology['baseline'], topology['policy'], scenario,
                            topology['runner'], classifier, run_dir, repetitions=repetitions,
                            baseline_path=topology['baseline_path'])
                    else:
                        result = smoke_runner(topology['baseline'], topology['baseline_text'], topology['policy'], scenario,
                            topology['runner'], classifier, run_dir, repetitions=repetitions,
                            baseline_path=topology['baseline_path'])
                except BaseException as error:
                    row.update(status='error', error=f'{type(error).__name__}: {error}')
                    truth = scenario['ground_truth']
                    for method in ('text_diff', 'blind_gitops', 'graph_rules' if classifier.__class__.__name__ == 'RuleClassifier' else 'graph_slm'):
                        results.append({'topology': name, 'scenario_id': scenario['scenario_id'],
                            'repetition': None, 'method': method,
                            'expected_drift': truth['configuration_drift'],
                            'expected_classification': truth['classification'],
                            'expected_action': truth['recommendation'], 'error': row['error']})
                    save_results()
                    print(f"[{name}] {scenario['scenario_id']} error: {row['error']}", flush=True)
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
                    results.append({**common, 'method': 'graph_rules' if classifier.__class__.__name__ == 'RuleClassifier' else 'graph_slm', 'detected': run['detected'],
                        'classification': run['classification'], 'action': run['recommendation'],
                        'detection_ms': run.get('graph_diff_and_analysis_ms'),
                        'input_tokens': tokens.get('input'), 'output_tokens': tokens.get('output'),
                        'error': decision.get('error')})
                save_results()
                save(output / 'manifest.json', batch)
                completed = len(batch['runs'])
                outcome = 'sesuai ground truth' if result['passed'] else 'selesai; periksa hasil'
                print(f"[{completed}/{len(scenarios) * len(topologies)}] {name} {scenario['scenario_id']} selesai ({outcome})", flush=True)
        batch['status'] = 'completed'
    except BaseException as error:
        batch.update(status='error', error=f'{type(error).__name__}: {error}')
        raise
    finally:
        save(output / 'manifest.json', batch)
    return batch


