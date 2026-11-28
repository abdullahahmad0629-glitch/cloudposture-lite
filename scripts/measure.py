"""Evaluation metrics for the report: coverage, false positives, false negatives, latency.  OWNER: Abdullah

    python scripts/measure.py

Runs the engine on every fixture and compares the findings with fixtures/expected.json
(the ground truth). Paste the output into docs/test_plan.md, section "Measurements".
Needs Saad's engine; until then it says so and exits.
"""
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FIXTURES = ROOT / "fixtures"
RUNS = 200          # repeat each scan to get a stable median latency


def main() -> int:
    try:
        from app.engine import Snapshot, analyze, build_inventory, default_rule_config
        config = default_rule_config()
        expected = {k: v for k, v in json.loads((FIXTURES / "expected.json").read_text()).items()
                    if not k.startswith("_")}
        rule_ids = set(config)
    except NotImplementedError:
        print("The engine is not written yet (app/engine/). Run this again after Saad's code is merged.")
        return 1

    tp = fp = fn = 0
    rules_proven: set[str] = set()
    print(f"{'fixture':30} {'expected':>8} {'found':>6} {'FP':>3} {'FN':>3} {'median ms':>10}")
    for name, want_list in sorted(expected.items()):
        try:
            snap = Snapshot.model_validate(json.loads((FIXTURES / name).read_text()))
            assets = build_inventory(snap)
            timings = []
            for _ in range(RUNS):
                start = time.perf_counter()
                findings = analyze(assets, config, snap.captured_at)
                timings.append((time.perf_counter() - start) * 1000)
        except NotImplementedError:
            print("The engine is not written yet (app/engine/). Run this again after Saad's code is merged.")
            return 1

        got = {(f["rule_id"], f["asset_id"]) for f in findings}
        want = {tuple(x) for x in want_list}
        f_tp, f_fp, f_fn = len(got & want), len(got - want), len(want - got)
        tp, fp, fn = tp + f_tp, fp + f_fp, fn + f_fn
        rules_proven |= {rule for rule, _ in got & want}
        print(f"{name:30} {len(want):>8} {len(got):>6} {f_fp:>3} {f_fn:>3} {statistics.median(timings):>10.4f}")

    print()
    print(f"Rule coverage: {len(rules_proven)}/{len(rule_ids)} rules proven by a fixture")
    print(f"True positives: {tp}   False positives: {fp}   False negatives: {fn}")
    if tp + fp:
        print(f"Precision: {tp / (tp + fp):.1%}")
    if tp + fn:
        print(f"Recall:    {tp / (tp + fn):.1%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
