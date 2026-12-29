import argparse
import json
import sys
import time
from pathlib import Path

import psutil
from tqdm import tqdm

from agent.react_loop import run_triage_agent
from config.settings import BENIGN_DIR, LOGS_DIR, MALWARE_DIR


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["react", "pipeline"], default="pipeline")
    ap.add_argument("--out", default="batch_results.json")
    ap.add_argument("--limit", type=int, default=0, help="0 = tat ca")
    args = ap.parse_args()

    samples = []
    for label, folder in (("malicious", MALWARE_DIR), ("benign", BENIGN_DIR)):
        for p in sorted(Path(folder).glob("*.exe")):
            samples.append((label, p))
    if args.limit > 0:
        samples = samples[: args.limit]
    if not samples:
        print("Chua co file .exe trong samples/malware/ hoac samples/benign/.")
        sys.exit(1)

    results = []
    t0 = time.perf_counter()
    for label, path in tqdm(samples, desc=f"Triage [{args.mode}]"):
        ram_mb = round(psutil.virtual_memory().used / (1024 ** 2), 1)
        try:
            bundle = run_triage_agent(str(path), mode=args.mode, verbose=False)
            results.append({"file_name": path.name, "ground_truth_verdict": label, "ram_used_mb": ram_mb, **bundle})
        except Exception as exc:
            results.append({"file_name": path.name, "ground_truth_verdict": label, "error": str(exc)})

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = LOGS_DIR / args.out
    out_path.write_text(json.dumps({
        "mode": args.mode,
        "total_samples": len(results),
        "total_elapsed_sec": round(time.perf_counter() - t0, 2),
        "results": results,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Da luu ket qua batch tai: {out_path}")


if __name__ == "__main__":
    main()
