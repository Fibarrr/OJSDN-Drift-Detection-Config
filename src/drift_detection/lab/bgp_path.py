"""Bounded BGP path experiment adapter for the live lab."""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
from time import sleep
from typing import Any

from ..collector import collect_live_state, monitored_acl_interfaces
from ..detector import report
from ..parsers import extract_json
from ..decision.engine import fingerprint


def _save(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")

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


