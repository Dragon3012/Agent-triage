import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config.settings import find_tool_binary

try:
    import yara  # type: ignore
    HAS_YARA_PYTHON = True
except ImportError:
    HAS_YARA_PYTHON = False

YARA_BIN = find_tool_binary("yara64") or find_tool_binary("yara")
SAMPLE_EXTS = {".exe", ".dll", ".bin", ".sys"}


def _list_sample_files(folder: str | Path) -> List[Path]:
    p = Path(folder)
    if not p.is_dir():
        return []
    return sorted(
        f for f in p.rglob("*")
        if f.is_file() and not f.name.startswith(".") and f.suffix.lower() in SAMPLE_EXTS
    )


def _scan_with_cli(rule_file: str, target_path: str, recursive: bool = False) -> Dict[str, Any]:
    if not YARA_BIN:
        return {"valid_syntax": False, "error": "Chua tim thay 'yara64.exe' / 'yara'.", "matches": []}
    cmd = [YARA_BIN] + (["-r"] if recursive else []) + [rule_file, target_path]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, encoding="utf-8", errors="ignore")
    except subprocess.TimeoutExpired:
        return {"valid_syntax": True, "error": "YARA scan timeout.", "matches": []}
    if proc.returncode != 0:
        return {"valid_syntax": False, "error": (proc.stderr or proc.stdout).strip()[:300], "matches": []}
    matches = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) == 2:
            fpath = parts[1]
            if not Path(fpath).name.startswith("."):
                matches.append({"rule": parts[0], "file": fpath})
    return {"valid_syntax": True, "error": "", "matches": matches}


def scan_target_with_rule(rule_text: str, target_path: str) -> Dict[str, Any]:
    if not os.path.exists(target_path):
        return {"valid_syntax": False, "error": f"Khong tim thay: {target_path}", "matches": []}
    is_dir = os.path.isdir(target_path)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yar", delete=False, encoding="utf-8") as tmp:
        tmp.write(rule_text)
        tmp_path = tmp.name
    try:
        if HAS_YARA_PYTHON:
            try:
                rules = yara.compile(filepath=tmp_path)
            except yara.SyntaxError as exc:
                return {"valid_syntax": False, "error": str(exc), "matches": []}
            matches = []
            targets = _list_sample_files(target_path) if is_dir else [Path(target_path)]
            for t in targets:
                for m in rules.match(str(t)):
                    matches.append({"rule": m.rule, "file": str(t)})
            return {"valid_syntax": True, "error": "", "matches": matches}
        return _scan_with_cli(tmp_path, target_path, recursive=is_dir)
    finally:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def evaluate_rule_on_sets(rule_text: str, benign_dir: str, malware_dir: str | None = None) -> Dict[str, Any]:
    benign_files = _list_sample_files(benign_dir)
    benign_scan = scan_target_with_rule(rule_text, benign_dir) if benign_files else {"valid_syntax": True, "matches": [], "error": ""}
    if not benign_scan["valid_syntax"]:
        return {"valid_syntax": False, "error": benign_scan["error"], "fpr": None, "tpr": None}

    benign_set = {str(p.resolve()) for p in benign_files}
    fp_files = list(dict.fromkeys(
        m["file"] for m in benign_scan["matches"]
        if str(Path(m["file"]).resolve()) in benign_set
    ))
    total_b = len(benign_files)
    res: Dict[str, Any] = {
        "valid_syntax": True,
        "total_benign": total_b,
        "false_positives_count": len(fp_files),
        "false_positive_files": fp_files[:10],
        "fpr": round(len(fp_files) / total_b, 4) if total_b else 0.0,
        "passed_zero_fp": len(fp_files) == 0,
    }
    if malware_dir and os.path.isdir(malware_dir):
        mal_files = _list_sample_files(malware_dir)
        mal_set = {str(p.resolve()) for p in mal_files}
        mal_scan = scan_target_with_rule(rule_text, malware_dir) if mal_files else {"matches": []}
        tp_files = list(dict.fromkeys(
            m["file"] for m in mal_scan["matches"]
            if str(Path(m["file"]).resolve()) in mal_set
        ))
        total_m = len(mal_files)
        res["total_malware"] = total_m
        res["true_positives_count"] = len(tp_files)
        res["tpr"] = round(len(tp_files) / total_m, 4) if total_m else 0.0
    return res


if __name__ == "__main__":
    rule = "rule Test_MZ { condition: uint16(0) == 0x5A4D }"
    target = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\notepad.exe"
    print(json.dumps(scan_target_with_rule(rule, target), ensure_ascii=False, indent=2))
