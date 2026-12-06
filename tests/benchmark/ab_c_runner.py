# tests/benchmark/ab_c_runner.py - A/B/C Evaluation Runner
#
# Compares three configurations on the CRAG-1.5 benchmark:
#   Config A: Scanner + LLM, no retrieval context
#   Config B: Standard hybrid RAG (lexical + semantic, no evaluator/correction)
#   Config C: CRAG (hybrid + evaluator + corrective + refiner)
#
# Retrieval metrics are tracked separately from final review quality metrics.
# Full CRAG (Config C) requires CRAG-3 evaluator to be active.

import json
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline, _build_default_retrievers
from tests.benchmark.harness import RetrievalBenchmark, aggregate_metrics


FIXTURE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "tests", "fixtures")

FIXTURES = [
    "repo_sqli",
    "repo_multilang",
    "repo_multifile",
    "repo_bug",
    "repo_safe",
    "repo_misleading",
    "repo_noevidence",
    "repo_semantic",
    "repo_structural",
]


def load_ground_truth(fixture_name: str) -> Dict:
    """Load ground truth for a fixture."""
    gt_path = os.path.join(FIXTURE_DIR, fixture_name, "ground_truth.json")
    with open(gt_path, "r") as f:
        return json.load(f)


def run_config_a(gt: Dict) -> List[Dict]:
    """Config A: Scanner + LLM, no retrieval context."""
    results = []
    for query in gt.get("queries", []):
        results.append({
            "query_id": query["id"],
            "query_type": query.get("type", "finding"),
            "retrieved_units": [],
            "ground_truth_units": query.get("ground_truth_units", []),
            "ground_truth_paths": query.get("ground_truth_paths", []),
            "config": "A",
        })
    for query in gt.get("diff_queries", []):
        results.append({
            "query_id": query["id"],
            "query_type": query.get("type_override", "diff"),
            "retrieved_units": [],
            "ground_truth_units": query.get("ground_truth_units", []),
            "ground_truth_paths": query.get("ground_truth_paths", []),
            "config": "A",
        })
    return results


def run_config_b(benchmark: RetrievalBenchmark, gt: Dict) -> List[Dict]:
    """Config B: Standard hybrid RAG (lexical + semantic, no evaluator/correction)."""
    results = []

    for query in gt.get("queries", []):
        query_text = " ".join([
            query.get("cwe_id", ""),
            query.get("message", ""),
            query.get("code_snippet", ""),
            query.get("taint_flow", ""),
        ])
        retrieved = benchmark.run_hybrid_rag(query_text, top_k=10)
        results.append({
            "query_id": query["id"],
            "query_type": query.get("type", "finding"),
            "retrieved_units": retrieved,
            "ground_truth_units": query.get("ground_truth_units", []),
            "ground_truth_paths": query.get("ground_truth_paths", []),
            "config": "B",
        })

    for query in gt.get("diff_queries", []):
        query_text = query.get("diff_text", "")
        retrieved = benchmark.run_hybrid_rag(query_text, top_k=10)
        results.append({
            "query_id": query["id"],
            "query_type": query.get("type_override", "diff"),
            "retrieved_units": retrieved,
            "ground_truth_units": query.get("ground_truth_units", []),
            "ground_truth_paths": query.get("ground_truth_paths", []),
            "config": "B",
        })

    return results


def run_config_c(benchmark: RetrievalBenchmark, gt: Dict) -> List[Dict]:
    """Config C: CRAG (hybrid + evaluator + corrective + refiner).

    Uses the full pipeline with all 4 retrieval paths, signal-based
    evaluator, bounded corrective controller, and context refiner.
    """
    results = []
    pipeline = benchmark.pipeline

    for query in gt.get("queries", []):
        # Build finding dict
        finding = {
            "cwe_id": query.get("cwe_id", ""),
            "message": query.get("message", ""),
            "code_snippet": query.get("code_snippet", ""),
            "taint_flow": query.get("taint_flow", ""),
            "file_path": query.get("file_path", ""),
        }

        # Get repo_id
        repo_row = benchmark.db.get_repository_by_path(benchmark.repo_path)
        repo_id = repo_row["id"]

        result = pipeline.review_finding(repo_id, finding)

        # Extract retrieved units from context
        retrieved_units = []
        for ctx in result.get("context", []):
            retrieved_units.append({
                "unit_id": ctx.get("unit_id"),
                "path": ctx.get("path"),
                "start_line": ctx.get("start_line"),
                "end_line": ctx.get("end_line"),
                "unit_type": ctx.get("unit_type"),
                "name": ctx.get("name"),
                "source_path": ctx.get("source_path"),
                "score": ctx.get("rank_rrf", 0.0),
            })

        results.append({
            "query_id": query["id"],
            "query_type": query.get("type", "finding"),
            "retrieved_units": retrieved_units,
            "ground_truth_units": query.get("ground_truth_units", []),
            "ground_truth_paths": query.get("ground_truth_paths", []),
            "config": "C",
            "retrieval_state": result.get("retrieval_state", "NOT_RETRIEVED"),
            "retrieval_score": result.get("retrieval_score", 0.0),
            "correction_rounds": result.get("correction_rounds", 0),
            "evaluation": result.get("evaluation", {}),
        })

    for query in gt.get("diff_queries", []):
        query_text = query.get("diff_text", "")
        # Get repo_id
        repo_row = benchmark.db.get_repository_by_path(benchmark.repo_path)
        repo_id = repo_row["id"]

        result = pipeline.review_diff(repo_id, query_text, query.get("changed_files", []))

        retrieved_units = []
        for ctx in result.get("context", []):
            retrieved_units.append({
                "unit_id": ctx.get("unit_id"),
                "path": ctx.get("path"),
                "start_line": ctx.get("start_line"),
                "end_line": ctx.get("end_line"),
                "unit_type": ctx.get("unit_type"),
                "name": ctx.get("name"),
                "source_path": ctx.get("source_path"),
                "score": ctx.get("rank_rrf", 0.0),
            })

        results.append({
            "query_id": query["id"],
            "query_type": query.get("type_override", "diff"),
            "retrieved_units": retrieved_units,
            "ground_truth_units": query.get("ground_truth_units", []),
            "ground_truth_paths": query.get("ground_truth_paths", []),
            "config": "C",
            "retrieval_state": result.get("retrieval_state", "NOT_RETRIEVED"),
            "retrieval_score": result.get("retrieval_score", 0.0),
            "correction_rounds": result.get("correction_rounds", 0),
            "evaluation": result.get("evaluation", {}),
        })

    return results


def evaluate_results(results: List[Dict]) -> Dict[str, Any]:
    """Compute retrieval metrics for a list of results."""
    benchmark = RetrievalBenchmark.__new__(RetrievalBenchmark)

    metrics = {
        "recall_at_5": [],
        "recall_at_10": [],
        "mrr": [],
        "ndcg_at_5": [],
        "ndcg_at_10": [],
        "context_precision": [],
        "evidence_coverage": [],
    }

    for r in results:
        retrieved = r["retrieved_units"]
        gt_units = r["ground_truth_units"]

        metrics["recall_at_5"].append(
            benchmark.compute_recall_at_k(retrieved, gt_units, 5)
        )
        metrics["recall_at_10"].append(
            benchmark.compute_recall_at_k(retrieved, gt_units, 10)
        )
        metrics["mrr"].append(
            benchmark.compute_mrr(retrieved, gt_units)
        )
        metrics["ndcg_at_5"].append(
            benchmark.compute_ndcg_at_k(retrieved, gt_units, 5)
        )
        metrics["ndcg_at_10"].append(
            benchmark.compute_ndcg_at_k(retrieved, gt_units, 10)
        )
        metrics["context_precision"].append(
            benchmark.compute_context_precision(retrieved, gt_units)
        )
        metrics["evidence_coverage"].append(
            benchmark.compute_evidence_coverage(retrieved, gt_units)
        )

    return aggregate_metrics(metrics)


def run_ab_c_evaluation(db_path: str, output_file: str):
    """Run full A/B/C evaluation on all fixtures."""
    db = CRAGDatabase(db_path=db_path)
    all_results = {"config_a": {}, "config_b": {}, "config_c": {}}

    for fixture_name in FIXTURES:
        print(f"Processing fixture: {fixture_name}")
        gt = load_ground_truth(fixture_name)

        # Index the fixture
        fixture_path = os.path.join(FIXTURE_DIR, fixture_name)
        benchmark = RetrievalBenchmark(db, fixture_path)
        stats = benchmark.index_fixture()
        print(f"  Indexed: {stats['files_indexed']} files, {stats['units_created']} units")

        # Build pipeline for Config C
        benchmark.build_pipeline()

        # Config A
        results_a = run_config_a(gt)
        metrics_a = evaluate_results(results_a)
        all_results["config_a"][fixture_name] = {
            "metrics": metrics_a,
            "query_results": results_a,
        }

        # Config B
        results_b = run_config_b(benchmark, gt)
        metrics_b = evaluate_results(results_b)
        all_results["config_b"][fixture_name] = {
            "metrics": metrics_b,
            "query_results": results_b,
        }

        # Config C
        results_c = run_config_c(benchmark, gt)
        metrics_c = evaluate_results(results_c)
        all_results["config_c"][fixture_name] = {
            "metrics": metrics_c,
            "query_results": results_c,
        }

    # Save results
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    with open(output_file, "w") as f:
        json.dump(all_results, f, indent=2)

    print(f"\nA/B/C evaluation results saved to {output_file}")

    # Print summary
    print("\n=== Retrieval Quality Summary ===")
    print(f"{'Fixture':<20} {'Config':<8} {'R@5':<8} {'MRR':<8} {'CtxPrec':<8} {'EvCov':<8}")
    for fixture_name in FIXTURES:
        for config in ["config_a", "config_b", "config_c"]:
            data = all_results[config][fixture_name]
            m = data["metrics"]
            r5 = m.get("recall_at_5", {}).get("mean", 0.0)
            mrr = m.get("mrr", {}).get("mean", 0.0)
            cp = m.get("context_precision", {}).get("mean", 0.0)
            ec = m.get("evidence_coverage", {}).get("mean", 0.0)
            config_label = config.split("_")[1]
            print(f"{fixture_name:<20} {config_label:<8} {r5:<8.3f} {mrr:<8.3f} {cp:<8.3f} {ec:<8.3f}")

    return all_results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="benchmark_abc.db", help="Database path")
    parser.add_argument("--output", default="tests/benchmark/ab_c_results.json", help="Output file")
    args = parser.parse_args()

    run_ab_c_evaluation(args.db, args.output)
