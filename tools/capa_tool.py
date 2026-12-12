import json
import os
import subprocess
import sys
from typing import Any, Dict, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config.settings import CAPA_BIN, CAPA_RULES_DIR


def analyze_capa(file_path: str) -> Dict[str, Any]:
    if not os.path.isfile(file_path):
        return {"error": f"Khong tim thay file: {file_path}"}

    if not CAPA_BIN:
        return {
            "tool": "capa_tool",
            "error": "Chua tim thay binary 'capa' trong tools_bin/ hoac PATH. Hay chep capa.exe va capa-rules vao tools_bin/.",
        }

    cmd = [CAPA_BIN, "-j"]
    if CAPA_RULES_DIR.is_dir():
        cmd.extend(["-r", str(CAPA_RULES_DIR)])
    cmd.append(file_path)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=180,
            encoding="utf-8",
            errors="ignore",
        )
    except subprocess.TimeoutExpired:
        return {"tool": "capa_tool", "error": "capa chay qua thoi gian (timeout 180s)."}

    if proc.returncode != 0 or not proc.stdout.strip():
        return {
            "tool": "capa_tool",
            "error": f"capa loi (code {proc.returncode}): {proc.stderr.strip()[:300]}",
        }

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {"tool": "capa_tool", "error": f"Khong parse duoc JSON tu capa: {exc}"}

    capabilities: List[Dict[str, Any]] = []
    mitre_attack: List[Dict[str, str]] = []
    seen_t_codes = set()

    rules = data.get("rules", {})
    for rule_name, rule_info in rules.items():
        meta = rule_info.get("meta", {})
        namespace = meta.get("namespace", "unknown")
        matches_count = len(rule_info.get("matches", []))

        capabilities.append({
            "capability": rule_name,
            "namespace": namespace,
            "matches_count": matches_count,
        })

        for atk in meta.get("attack", []):
            t_id = atk.get("id", "")
            if not t_id or t_id in seen_t_codes:
                continue
            seen_t_codes.add(t_id)
            mitre_attack.append({
                "id": t_id,
                "tactic": atk.get("tactic", ""),
                "technique": atk.get("technique", ""),
                "subtechnique": atk.get("subtechnique", ""),
                "evidence": f"capa rule '{rule_name}' (namespace: {namespace}, matches: {matches_count})",
            })

    return {
        "tool": "capa_tool",
        "capabilities_count": len(capabilities),
        "mitre_attack": mitre_attack,
        "capabilities": capabilities[:50],
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cach dung: python tools/ <duong_dan_file_exe> - capa_tool.py:88")
        sys.exit(1)
    print(json.dumps(analyze_capa(sys.argv[1]), ensure_ascii=False, indent=2))  