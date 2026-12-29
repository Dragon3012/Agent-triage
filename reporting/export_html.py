import csv
import json
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))
from config.settings import EVAL_DIR, HANDOVER_DIR, LOGS_DIR


def export_handover():
    HANDOVER_DIR.mkdir(parents=True, exist_ok=True)
    batch_path = LOGS_DIR / "batch_results.json"
    if not batch_path.is_file():
        print("Chua co logs/batch_results.json. Hay chay run_batch.py truoc.")
        return
    batch = json.loads(batch_path.read_text(encoding="utf-8"))
    mp = EVAL_DIR / "metrics_summary.json"
    metrics = json.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else {}

    csv_path = HANDOVER_DIR / "summary.csv"
    rows_html = []
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["File", "GroundTruth", "Verdict", "Mode", "Confidence", "IOCs", "MITRE", "Dropped", "Steps", "ElapsedSec", "Tokens"])
        for it in batch.get("results", []):
            if "error" in it:
                continue
            r = it["report"]
            m = it["efficiency_metrics"]
            tok = m.get("prompt_tokens", 0) + m.get("completion_tokens", 0)
            w.writerow([
                it["file_name"], it["ground_truth_verdict"], r["verdict"], r.get("mode", ""),
                r["confidence"], len(r.get("iocs", [])), len(r.get("mitre_techniques", [])),
                r.get("raw_hallucinations_dropped", 0), m.get("steps", 0), m.get("total_elapsed_sec", 0), tok,
            ])
            rows_html.append(
                f"<tr><td>{it['file_name']}</td><td>{it['ground_truth_verdict']}</td>"
                f"<td><b>{r['verdict']}</b></td><td>{r['confidence']}</td>"
                f"<td>{len(r.get('iocs', []))}</td><td>{len(r.get('mitre_techniques', []))}</td>"
                f"<td>{r.get('raw_hallucinations_dropped', 0)}</td><td>{m.get('total_elapsed_sec', 0)}s</td></tr>"
            )

    html = f"""<!doctype html><html lang="vi"><head><meta charset="utf-8">
<title>Bao cao Agent Triage Tinh</title>
<style>body{{font-family:Arial,sans-serif;max-width:1000px;margin:24px auto;padding:0 16px}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ddd;padding:8px;text-align:left}}
th{{background:#0b5394;color:#fff}}.card{{background:#f4f7fb;padding:12px 16px;border-radius:8px;margin-bottom:16px}}</style>
</head><body><h1>Bao cao Tong hop — AgentTinh</h1>
<div class="card"><b>Metrics:</b> {json.dumps(metrics, ensure_ascii=False)}</div>
<table><tr><th>File</th><th>Ground Truth</th><th>Verdict</th><th>Conf</th><th>IOCs</th><th>MITRE</th><th>Dropped</th><th>Time</th></tr>
{''.join(rows_html)}</table></body></html>"""
    html_path = HANDOVER_DIR / "report.html"
    html_path.write_text(html, encoding="utf-8")
    print(f"Da xuat handover tai: {html_path} va {csv_path}")


if __name__ == "__main__":
    export_handover()
