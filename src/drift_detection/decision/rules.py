"""Deterministic classifier used for wiring and fixture validation."""

from datetime import datetime, timezone
from typing import Any

from ..decision.engine import IDENTITY, assess_context


class RuleClassifier:
    """Deterministic wiring aid, never an SLM or evidence of model quality."""

    def preflight(self) -> dict[str, Any]:
        return {'backend': 'rules', 'simulated_classifier': True}

    def classify(self, context: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
        assessment = assess_context(
            context,
            policy,
            allow_simulated=policy.get('scope') == 'fixture_only',
            now=(datetime.fromisoformat(context['drift_report']['collected_at'])
                 if policy.get('scope') == 'fixture_only' else datetime.now(timezone.utc)),
        )
        decision = {key: context[key] for key in IDENTITY}
        decision.update(assessment, decision_time_ms=None)
        return {"backend": "rules", "recommendation": decision,
                "tokens": {"input": None, "output": None}}
