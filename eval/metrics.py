import json
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))
from config.settings import EVAL_DIR, LOGS_DIR


def evaluate(batch_file: str = "batch_results.json", gt_file: str = "ground_truth.json"):
    data = json.loads((LOGS_DIR / batch_file).read_text(encoding="utf-8"))
    gt_path = EVAL_DIR / gt_file
    gt = json.loads(gt_path.read_text(encoding="utf-8")) if gt_path.is_file() else {}

    verdict_ok = total = tp = fp = fn = grounded = total_claims = dropped_total = 0
    for item in data.get("results", []):
        if "error" in item:
            continue
        total += 1
        rep = item["report"]
        fname = item["file_name"]
        expected = gt.get(fname, {}).get("verdict", item["ground_truth_verdict"])
        if rep["verdict"] == expected:
            verdict_ok += 1

        dropped_total += int(rep.get("raw_hallucinations_dropped", 0))
        all_claims = rep.get("iocs", []) + rep.get("mitre_techniques", [])
        total_claims += len(all_claims)
        grounded += sum(1 for c in all_claims if c.get("evidence") and c.get("verified", True))

        if fname in gt:
            p_i = {x["value"].lower() for x in rep.get("iocs", [])}
            p_t = {x["value"].upper() for x in rep.get("mitre_techniques", [])}
            g_i = {x.lower() for x in gt[fname].get("iocs", [])}
            g_t = {x.upper() for x in gt[fname].get("mitre", [])}
            tp += len(p_i & g_i) + len(p_t & g_t)
            fp += len(p_i - g_i) + len(p_t - g_t)
            fn += len(g_i - p_i) + len(g_t - p_t)

    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    raw_total = total_claims + dropped_total
    summary = {
        "samples_evaluated": total,
        "verdict_accuracy": round(verdict_ok / total, 4) if total else 0.0,
        "precision": round(p, 4),
        "recall": round(r, 4),
        "f1": round(f1, 4),
        "grounding_rate": round(grounded / total_claims, 4) if total_claims else 1.0,
        "raw_hallucinations_dropped": dropped_total,
        "raw_hallucination_rate": round(dropped_total / raw_total, 4) if raw_total else 0.0,
        "verified_hallucination_rate": round((total_claims - grounded) / total_claims, 4) if total_claims else 0.0,
    }
    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    (EVAL_DIR / "metrics_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    evaluate()
