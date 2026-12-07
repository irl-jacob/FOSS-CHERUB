# tests/benchmark/baselines.py - Baseline runner for Config A and Config B
#
# Runs scanner-only (A) and standard hybrid RAG (B) on all fixtures.
# Results are saved for comparison with CRAG (Config C) in CRAG-3.
#
# Config A: Scanner + LLM, no retrieval context
# Config B: Standard hybrid RAG (lexical + semantic, no evaluator/correction)

import json
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from crag.db import CRAGDatabase
from tests.benchmark.harness import RetrievalBenchmark, aggregate_metrics


FIXTURE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "tests",
    "fixtures",
)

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
    """Config A: Scanner + LLM, no retrieval context.

    Returns empty retrieval results (baseline for comparison).
    """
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


def evaluate_results(results: List[Dict]) -> Dict[str, Any]:
    """Compute metrics for a list of results."""
    # Create a minimal benchmark instance for metric computation
    # (no db/repo_path needed for static metric methods)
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


def run_all_baselines(db_path: str, output_file: str):
    """Run Config A and Config B on all fixtures."""
    db = CRAGDatabase(db_path=db_path)
    all_results = {"config_a": {}, "config_b": {}}

    for fixture_name in FIXTURES:
        print(f"Processing fixture: {fixture_name}")
        gt = load_ground_truth(fixture_name)

        # Index the fixture
        fixture_path = os.path.join(FIXTURE_DIR, fixture_name)
        benchmark = RetrievalBenchmark(db, fixture_path)
        stats = benchmark.index_fixture()
        print(f"  Indexed: {stats['files_indexed']} files, {stats['units_created']} units")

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

    # Save results
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    with open(output_file, "w") as f:
        json.dump(all_results, f, indent=2)

    print(f"\nBaseline results saved to {output_file}")

    # Print summary
    print("\n=== Config A (Scanner + LLM, no retrieval) Summary ===")
    for fixture, data in all_results["config_a"].items():
        m = data["metrics"]
        print(f"  {fixture}: R@5={m.get('recall_at_5', {}).get('mean', 'N/A')}, MRR={m.get('mrr', {}).get('mean', 'N/A')}")

    print("\n=== Config B (Standard Hybrid RAG) Summary ===")
    for fixture, data in all_results["config_b"].items():
        m = data["metrics"]
        print(f"  {fixture}: R@5={m.get('recall_at_5', {}).get('mean', 'N/A')}, MRR={m.get('mrr', {}).get('mean', 'N/A')}")

    return all_results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="benchmark_results.db", help="Database path")
    parser.add_argument("--output", default="tests/benchmark/baseline_results.json", help="Output file")
    args = parser.parse_args()

    run_all_baselines(args.db, args.output)
