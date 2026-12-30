"""Measure exact native scanner findings on the labeled fixture corpus."""

from collections import Counter
from pathlib import Path
import json
import sys

from scanner.foss_scanner import FOSSCHERUBScanner


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
CASES = Path(__file__).with_name("scanner_cases.json")


def evaluate():
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    scanner = FOSSCHERUBScanner(model_path=None, enable_multilang=False)
    expected = Counter()
    actual = Counter()
    engines = {}
    for name, rows in cases.items():
        root = FIXTURES / name
        expected.update((name, row["path"], row["line"], row["cwe"]) for row in rows)
        df = scanner.scan_path(str(root))
        engines[name] = scanner.last_scan_engine
        for row in df.to_dict(orient="records"):
            if row["source"] != "native-python":
                raise ValueError("Unexpected finding provenance")
            path = Path(row["file_path"]).resolve().relative_to(root.resolve()).as_posix()
            actual[(name, path, int(row["line_number"]), row["cwe_id"])] += 1
    tp = expected & actual
    fp = actual - expected
    fn = expected - actual
    by_cwe = {}
    for cwe in sorted({key[-1] for key in expected | actual}):
        hits, extra, missed = (sum(n for key, n in counts.items() if key[-1] == cwe)
                               for counts in (tp, fp, fn))
        by_cwe[cwe] = dict(tp=hits, fp=extra, fn=missed,
                           precision=hits / (hits + extra) if hits + extra else None,
                           recall=hits / (hits + missed) if hits + missed else None)
    return {
        "engine": "native-python",
        "by_cwe": by_cwe,
        "fixtures": len(cases),
        "true_positives": sum(tp.values()),
        "false_positives": sum(fp.values()),
        "false_negatives": sum(fn.values()),
        "precision": sum(tp.values()) / sum(actual.values()) if actual else None,
        "recall": sum(tp.values()) / sum(expected.values()) if expected else None,
        "unexpected": [list(key) for key in sorted(fp.elements())],
        "missed": [list(key) for key in sorted(fn.elements())],
        "engines": engines,
    }


if __name__ == "__main__":
    result = evaluate()
    print(json.dumps(result, indent=2))
    if result["false_positives"] or result["false_negatives"] or any(
        engine != "native-python" for engine in result["engines"].values()
    ):
        sys.exit(1)
