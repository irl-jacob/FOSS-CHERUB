# crag/evaluation/states.py - 3-state retrieval evaluator
#
# Routes retrieval quality into CORRECT / AMBIGUOUS / INCORRECT states.
#
# Thresholds are EXPERIMENTAL DEFAULTS, not established facts. They must be
# calibrated using retrieval_eval_logs during beta (see calibration.py).
#
# Path agreement is a SIGNAL, not a strict correctness requirement.
# Independent retrieval methods may discover complementary code evidence.

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from crag.schemas import RetrievalCandidate


# ------------------------------------------------------------------
# Experimental default thresholds (subject to calibration)
# ------------------------------------------------------------------
# These are initial values. They must be adjusted based on beta data
# collected in retrieval_eval_logs using calibration.py.
DEFAULT_THRESHOLDS = {
    "coverage_correct": 0.80,     # coverage_ratio >= this for CORRECT
    "coverage_ambiguous_min": 0.40,  # coverage_ratio >= this for AMBIGUOUS
    "agreement_correct": 0.30,     # path_agreement >= this supports CORRECT
    "agreement_ambiguous_min": 0.10,  # path_agreement >= this supports AMBIGUOUS
    "min_paths_for_correct": 1,    # minimum active paths for CORRECT
    "has_results_required": True,  # at least one path must return results
}


@dataclass
class RetrievalEvaluation:
    """3-state retrieval evaluation result."""

    state: str  # CORRECT | AMBIGUOUS | INCORRECT | NOT_RETRIEVED
    confidence: float = 0.0
    rationale: str = ""
    signals: Dict[str, float] = field(default_factory=dict)
    coverage_ratio: float = 0.0
    provenance_complete: bool = False
    recommended_action: str = "proceed"  # proceed | expand | switch | abstain

    def to_dict(self) -> Dict[str, Any]:
        return {
            "state": self.state,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "signals": self.signals,
            "coverage_ratio": self.coverage_ratio,
            "provenance_complete": self.provenance_complete,
            "recommended_action": self.recommended_action,
        }


class RetrievalEvaluator:
    """3-state retrieval quality evaluator.

    Evaluates retrieval quality using signals from independent retrieval
    paths. Path agreement is a signal, not a strict correctness requirement.
    """

    def __init__(self, thresholds: Optional[Dict[str, float]] = None):
        self.thresholds = dict(DEFAULT_THRESHOLDS)
        if thresholds:
            self.thresholds.update(thresholds)

    def evaluate(
        self,
        path_candidates: Dict[str, List[RetrievalCandidate]],
        fused: List[RetrievalCandidate],
        required_symbols: List[str],
        query_type: str = "finding",
    ) -> RetrievalEvaluation:
        """Evaluate retrieval quality and return 3-state result.

        Args:
            path_candidates: Dict[source_path, List[candidates]] from each path
            fused: Fused candidate list (post-RRF)
            required_symbols: Symbols that must be resolved (query-type specific)
            query_type: "diff" or "finding" — affects signal weighting
        """
        from crag.evaluation.signals import compute_all_signals

        signals = compute_all_signals(path_candidates, fused, required_symbols)

        state, confidence, rationale, action = self._route(
            signals, query_type
        )

        return RetrievalEvaluation(
            state=state,
            confidence=confidence,
            rationale=rationale,
            signals=signals,
            coverage_ratio=signals.get("coverage_ratio", 0.0),
            provenance_complete=bool(signals.get("provenance_complete", 0.0)),
            recommended_action=action,
        )

    def _route(
        self,
        signals: Dict[str, float],
        query_type: str,
    ):
        """Route signals to a 3-state decision.

        Query-type-specific weighting:
        - diff queries: weight structural and coverage higher
        - finding queries: weight semantic and provenance higher
        """
        coverage = signals.get("coverage_ratio", 0.0)
        provenance = bool(signals.get("provenance_complete", 0.0))
        agreement = signals.get("path_agreement", 0.0)
        lexical = signals.get("lexical", 0.0)
        semantic = signals.get("semantic", 0.0)
        structural = signals.get("structural", 0.0)

        has_results = any(
            signals.get(k, 0.0) > 0 for k in ("lexical", "semantic", "structural", "historical")
        )

        # Query-type-specific signal emphasis
        if query_type == "diff":
            # Diff queries need structural context (callers/callees)
            coverage_weight = 0.4
            structural_weight = 0.3
            semantic_weight = 0.2
        else:
            # Finding queries need provenance and semantic evidence
            coverage_weight = 0.3
            structural_weight = 0.2
            semantic_weight = 0.3

        # Composite quality score
        composite = (
            coverage * coverage_weight
            + structural * structural_weight
            + semantic * semantic_weight
            + lexical * 0.1
        )

        # CORRECT: high coverage, complete provenance, reasonable agreement
        if (
            coverage >= self.thresholds["coverage_correct"]
            and provenance
            and has_results
        ):
            state = "CORRECT"
            confidence = min(0.95, 0.7 + composite * 0.25)
            rationale = (
                f"Coverage {coverage:.2f} >= threshold, provenance complete, "
                f"{sum(1 for v in signals.values() if v > 0)} signal paths active"
            )
            action = "proceed"

        # INCORRECT: very low coverage AND no results from any path
        elif (
            coverage < self.thresholds["coverage_ambiguous_min"]
            and not has_results
        ):
            state = "INCORRECT"
            confidence = max(0.05, 0.2 - composite * 0.15)
            rationale = (
                f"Coverage {coverage:.2f} below threshold and no results "
                f"from any retrieval path"
            )
            action = "abstain"

        # AMBIGUOUS: middle ground
        else:
            state = "AMBIGUOUS"
            confidence = max(0.1, min(0.7, 0.4 + composite * 0.3))
            rationale = (
                f"Coverage {coverage:.2f} in ambiguous range, "
                f"provenance={'complete' if provenance else 'incomplete'}, "
                f"agreement={agreement:.2f}"
            )
            action = "expand"

        return state, confidence, rationale, action


__all__ = [
    "DEFAULT_THRESHOLDS",
    "RetrievalEvaluation",
    "RetrievalEvaluator",
]
