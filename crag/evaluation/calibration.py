# crag/evaluation/calibration.py - Threshold calibration from retrieval logs
#
# Adjusts evaluator thresholds based on beta data collected in
# retrieval_eval_logs. Thresholds are experimental defaults until calibrated.
#
# Calibration goal: maximize finding precision at target recall.

import json
import math
import statistics
from typing import Any, Dict, List, Optional, Tuple

from crag.db import CRAGDatabase
from crag.evaluation.states import DEFAULT_THRESHOLDS, RetrievalEvaluator


def load_eval_logs(db: CRAGDatabase, repository_id: Optional[str] = None) -> List[Dict]:
    """Load retrieval evaluation logs from the database."""
    if repository_id:
        rows = db._execute(
            """
            SELECT * FROM retrieval_eval_logs
            WHERE repository_id = ?
            ORDER BY created_at DESC
            """,
            (repository_id,),
        )
    else:
        rows = db._execute(
            """
            SELECT * FROM retrieval_eval_logs
            ORDER BY created_at DESC
            """
        )
    return db._fetchall(rows)


def calibrate_thresholds(
    db: CRAGDatabase,
    repository_id: Optional[str] = None,
    target_recall: float = 0.80,
) -> Dict[str, float]:
    """Calibrate evaluator thresholds from beta evaluation logs.

    Goal: maximize finding precision at target recall by adjusting
    coverage_correct and coverage_ambiguous_min thresholds.

    Returns the calibrated thresholds.
    """
    logs = load_eval_logs(db, repository_id)
    if not logs:
        return dict(DEFAULT_THRESHOLDS)

    # Parse signals and states from logs
    records = []
    for log in logs:
        signals = json.loads(log["signals"]) if log["signals"] else {}
        state = log["state"]
        records.append({
            "state": state,
            "coverage": signals.get("coverage_ratio", 0.0),
            "agreement": signals.get("path_agreement", 0.0),
            "confidence": log["confidence"] or 0.0,
        })

    if not records:
        return dict(DEFAULT_THRESHOLDS)

    # Grid search over coverage thresholds
    best_thresholds = dict(DEFAULT_THRESHOLDS)
    best_score = -1.0

    coverage_values = sorted(set(r["coverage"] for r in records if r["coverage"] > 0))
    if not coverage_values:
        return dict(DEFAULT_THRESHOLDS)

    for cov_correct in coverage_values:
        for cov_amb_min in coverage_values:
            if cov_amb_min >= cov_correct:
                continue

            thresholds = {
                "coverage_correct": cov_correct,
                "coverage_ambiguous_min": cov_amb_min,
                "agreement_correct": DEFAULT_THRESHOLDS["agreement_correct"],
                "agreement_ambiguous_min": DEFAULT_THRESHOLDS["agreement_ambiguous_min"],
                "min_paths_for_correct": DEFAULT_THRESHOLDS["min_paths_for_correct"],
                "has_results_required": DEFAULT_THRESHOLDS["has_results_required"],
            }

            precision, recall = _evaluate_thresholds(records, thresholds)

            # Score: precision at target recall
            if recall >= target_recall:
                score = precision
            else:
                score = precision * (recall / target_recall)

            if score > best_score:
                best_score = score
                best_thresholds = thresholds

    return best_thresholds


def _evaluate_thresholds(
    records: List[Dict],
    thresholds: Dict[str, float],
) -> Tuple[float, float]:
    """Evaluate precision and recall for given thresholds.

    Simulates the evaluator's state routing on historical records.
    """
    true_positives = 0
    false_positives = 0
    false_negatives = 0
    total_relevant = sum(1 for r in records if r["state"] == "CORRECT")

    for r in records:
        coverage = r["coverage"]
        agreement = r["agreement"]
        actual_state = r["state"]

        # Apply routing logic
        has_results = coverage > 0
        provenance = True  # Simplified: assume provenance when coverage > 0

        if coverage >= thresholds["coverage_correct"] and provenance and has_results:
            predicted = "CORRECT"
        elif coverage < thresholds["coverage_ambiguous_min"] and not has_results:
            predicted = "INCORRECT"
        else:
            predicted = "AMBIGUOUS"

        # Map to precision/recall for CORRECT class
        if actual_state == "CORRECT":
            if predicted == "CORRECT":
                true_positives += 1
            else:
                false_negatives += 1
        else:
            if predicted == "CORRECT":
                false_positives += 1

    precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0.0
    recall = true_positives / total_relevant if total_relevant > 0 else 0.0

    return precision, recall


def apply_calibrated_thresholds(
    evaluator: RetrievalEvaluator,
    thresholds: Dict[str, float],
) -> None:
    """Apply calibrated thresholds to an evaluator instance."""
    evaluator.thresholds.update(thresholds)


__all__ = [
    "DEFAULT_THRESHOLDS",
    "load_eval_logs",
    "calibrate_thresholds",
    "apply_calibrated_thresholds",
]
