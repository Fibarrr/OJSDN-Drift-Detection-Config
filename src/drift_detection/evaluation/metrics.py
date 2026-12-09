"""Metric aggregation for fixture and lab evaluation rows."""

from math import ceil
from statistics import mean, median
from typing import Any


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate detection and recommendation metrics by method.

    This function intentionally has no dependency on collectors, runners, or
    decision execution. It operates only on recorded evaluation rows.
    """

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
