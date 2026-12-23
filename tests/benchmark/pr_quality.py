"""Score independently labeled local PR revisions without executing their code."""
import argparse
from collections import Counter
import json
from pathlib import Path

from app.services.range_review import review_range


def measure(manifest, enable_inference=False):
    expected, actual = Counter(), Counter()
    pairs = json.loads(manifest.read_text())
    incomplete = []
    for case in pairs:
        repo = manifest.parent / case["repository"]
        result = review_range(repo, case["base"], case["head"], enable_inference).to_dict()
        def key(finding):
            return (case["id"], finding["category"], finding["path"], finding["line"])
        expected.update(key(f) for f in case["labels"])
        actual.update(key(f) for f in result["findings"])
        if result["coverage"]["skipped"] or result["coverage"]["inference_errors"]:
            incomplete.append(dict(id=case["id"], skipped=result["coverage"]["skipped"], model_errors=result["coverage"]["inference_errors"]))
    scores = {}
    for category in sorted({key[1] for key in expected | actual}):
        tp, fp, fn = [sum(n for k,n in count.items() if k[1]==category)
                      for count in (expected & actual, actual-expected, expected-actual)]
        scores[category] = dict(tp=tp,fp=fp,fn=fn,precision=tp/(tp+fp) if tp+fp else None,
                                recall=tp/(tp+fn) if tp+fn else None)
    return dict(revisions=len(pairs),scores=scores,incomplete=incomplete)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest",type=Path)
    parser.add_argument("--model",action="store_true")
    args = parser.parse_args()
    print(json.dumps(measure(args.manifest,args.model),indent=2))
