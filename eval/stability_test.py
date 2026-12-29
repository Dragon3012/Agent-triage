import json
import sys
from collections import Counter
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))
from agent.react_loop import run_triage_agent
from config.settings import BENIGN_DIR, EVAL_DIR, MALWARE_DIR


def run_stability(runs: int = 3, limit_per_class: int = 5, mode: str = "pipeline"):
    targets = sorted(Path(MALWARE_DIR).glob("*.exe"))[:limit_per_class]
    targets += sorted(Path(BENIGN_DIR).glob("*.exe"))[:limit_per_class]
    if not targets:
        print("Chua co file mau de test do on dinh.")
        return
    consistent = 0
    details = []
    for p in targets:
        verdicts = [run_triage_agent(str(p), mode=mode, verbose=False)["report"]["verdict"] for _ in range(runs)]
        ok = len(set(verdicts)) == 1
        consistent += int(ok)
        details.append({"file": p.name, "verdicts": verdicts, "consistent": ok, "counts": dict(Counter(verdicts))})
    res = {"mode": mode, "runs": runs, "total_files": len(targets), "stability_rate": round(consistent / len(targets), 4), "details": details}
    (EVAL_DIR / "stability_summary.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    run_stability()
