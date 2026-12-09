"""Temporary route inject/reset adapter for the live lab."""

from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import re
from typing import Any

import yaml

from ..collector import collect_live_state, monitored_acl_interfaces
from ..detector import report
from ..graph import (build_relationship_graph, intended_state, resolve_next_hop,
                     validate_snapshot)
from ..decision.engine import validate_policy
from .operations import configure


def _save(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")

def run_with_temporary_route(baseline: dict[str, Any], policy: dict[str, Any], scenario: dict[str, Any],
                             runner: Any, classifier: Any, output: str | Path, *, repetitions: int = 2,
                             baseline_path: str = 'intent/ring-6-baseline.yml', smoke_runner: Any = None) -> dict[str, Any]:
    """Add a scoped test route to the clean lab, run the case, then remove it."""
    if smoke_runner is None:
        from .smoke import run_smoke as smoke_runner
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
        configure(runner, device, line)
        result = smoke_runner(amended, yaml.safe_dump(amended, sort_keys=False), policy, scenario,
                           runner, classifier, output / 'scenario', repetitions=repetitions,
                           baseline_path=baseline_path)
    except BaseException as error:
        status['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        configure(runner, device, 'no ' + line)
        restored = collect_live_state(list(baseline['routers']), runner, acl_interfaces=monitored_acl_interfaces(baseline))
        validate_snapshot(restored, baseline)
        status['restored'] = report(baseline, restored)['drift_count'] == 0
        _save(output / 'setup.json', status)
        if not status['restored']:
            raise ValueError('temporary baseline route cleanup did not restore the lab')
    return result


