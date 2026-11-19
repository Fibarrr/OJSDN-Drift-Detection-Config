"""Version 1 boundary validation; no policy decisions or network actions.

JSON Schema checks structure. Cross-field checks below enforce counts, evidence
references, and decision identity. Valid structure does not imply a safe action.
"""

from __future__ import annotations

from functools import lru_cache
from copy import deepcopy
from datetime import datetime
from importlib.resources import files
import ipaddress
import json
import math
import re
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker


class ContractError(ValueError):
    """A producer supplied data outside the versioned contract."""


FORMATS = FormatChecker()


@FORMATS.checks("date-time", raises=ValueError)
def _timestamp(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    if not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
        value,
    ):
        return False
    return datetime.fromisoformat(value).utcoffset() is not None


@FORMATS.checks("ipv4-interface", raises=ValueError)
def _interface(value: Any) -> bool:
    return not isinstance(value, str) or (
        "/" in value and str(ipaddress.IPv4Interface(value)) == value
    )


@FORMATS.checks("ipv4-prefix", raises=ValueError)
def _prefix(value: Any) -> bool:
    return not isinstance(value, str) or (
        "/" in value and str(ipaddress.IPv4Network(value, strict=True)) == value
    )


@lru_cache(maxsize=1)
def _schema() -> dict[str, Any]:
    schema = json.loads(
        files("drift_detection").joinpath("schemas/contracts-v1.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    return schema


def _json_value(value: Any) -> None:
    """Reject Python-only values before applying JSON Schema semantics."""
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float and math.isfinite(value):
        return
    if type(value) is list:
        for item in value:
            _json_value(item)
        return
    if type(value) is dict and all(type(key) is str for key in value):
        for item in value.values():
            _json_value(item)
        return
    raise ContractError("payload must contain only JSON values with finite numbers")


def contract_schema(kind: str) -> dict[str, Any]:
    if kind not in {"canonical_state", "drift_report", "decision_context", "recommendation"}:
        raise ContractError(f"unknown contract: {kind}")
    schema = _schema()
    return {"$schema": schema["$schema"], "$defs": deepcopy(schema["$defs"]),
            "$ref": f"#/$defs/{kind}"}


def validate_contract(kind: str, payload: dict[str, Any]) -> None:
    """Validate canonical_state, drift_report, decision_context, or recommendation.

    Raises ContractError with a field path. Unknown versions and fields fail
    closed; recommendation validation is separate from policy validation.
    """
    schema = _schema()
    kinds = {"canonical_state", "drift_report", "decision_context", "recommendation"}
    if kind not in kinds:
        raise ContractError(f"unknown contract: {kind}")
    _json_value(payload)
    validator = Draft202012Validator(
        {"$schema": schema["$schema"], "$defs": schema["$defs"],
         "$ref": f"#/$defs/{kind}"},
        format_checker=FORMATS,
    )
    error = next(validator.iter_errors(payload), None)
    if error:
        path = "/" + "/".join(str(part) for part in error.absolute_path)
        raise ContractError(f"{kind}{path}: {error.message}")
    if kind == "drift_report" and payload["drift_count"] != len(payload["drift"]):
        raise ContractError("drift_report/drift_count does not match drift length")
    if kind == "decision_context":
        validate_contract("drift_report", payload["drift_report"])
        device = payload["device"]
        for item in payload["drift_report"]["drift"]:
            objects = item.get("objects", [item.get("object")])
            if any(obj.split("/")[1] != device for obj in objects):
                raise ContractError("decision_context contains drift for another device")


def validate_exchange(context: dict[str, Any], recommendation: dict[str, Any]) -> None:
    """Check a response belongs to its request and cites existing evidence only.

    Missing/contradictory evidence remains a policy-validator responsibility.
    This function does not approve model recommendations.
    """
    validate_contract("decision_context", context)
    validate_contract("recommendation", recommendation)
    for key in ("scenario_id", "drift_id", "device", "policy_id"):
        if context[key] != recommendation[key]:
            raise ContractError(f"recommendation/{key} differs from request")
    unknown = set(recommendation["evidence_refs"]) - set(context["evidence"])
    if unknown:
        raise ContractError(f"unknown evidence_refs: {sorted(unknown)}")
