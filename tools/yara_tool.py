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


def _scan_with_cli(rule_file: str, target_path: str, recursive: bool = False) -> Dict[str, Any]:
    if not YARA_BIN:
        return {
            "valid_syntax": False,
            "error": "Chua tim thay 'yara64.exe' / 'yara' trong tools_bin/ hoac PATH.",
            "matches": [],
        }

    cmd = [YARA_BIN]
    if recursive:
        cmd.append("-r")
    cmd.extend([rule_file, target_path])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=60,
            encoding="utf-8",
            errors="ignore",
        )
    except subprocess.TimeoutExpired:
        return {"valid_syntax": True, "error": "YARA scan timeout (60s).", "matches": []}

    if proc.returncode != 0:
        err_msg = proc.stderr.strip() or proc.stdout.strip()
        return {"valid_syntax": False, "error": err_msg[:300], "matches": []}

    matches = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(maxsplit=1)
        if len(parts) == 2:
            matches.append({"rule": parts[0], "file": parts[1]})

    return {"valid_syntax": True, "error": "", "matches": matches}


def scan_target_with_rule(rule_text: str, target_path: str) -> Dict[str, Any]:
    """Kiểm tra cú pháp luật YARA và quét trên 1 file hoặc 1 thư mục."""
    if not os.path.exists(target_path):
        return {"valid_syntax": False, "error": f"Khong tim thay: {target_path}", "matches": []}

    is_dir = os.path.isdir(target_path)

    with tempfile.NamedTemporaryFile(mode="w", suffix=".yar", delete=False, encoding="utf-8") as tmp:
        tmp.write(rule_text)
        tmp_path = tmp.name

    try:
        if HAS_YARA_PYTHON and not is_dir:
            try:
                rules = yara.compile(filepath=tmp_path)
                matched = rules.match(target_path)
                return {
                    "valid_syntax": True,
                    "error": "",
                    "matches": [{"rule": m.rule, "file": target_path} for m in matched],
                }
            except yara.SyntaxError as exc:
                return {"valid_syntax": False, "error": str(exc), "matches": []}
            except Exception as exc:
                return {"valid_syntax": True, "error": str(exc), "matches": []}

        return _scan_with_cli(tmp_path, target_path, recursive=is_dir)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def evaluate_rule_on_sets(
    rule_text: str,
    benign_dir: str,
    malware_dir: str | None = None,
) -> Dict[str, Any]:
    """
    Đánh giá luật YARA do Agent sinh ra trên tập file sạch (tính FPR)
    và tập mã độc (tính TPR) nếu có.
    """
    benign_files = [p for p in Path(benign_dir).rglob("*") if p.is_file()] if os.path.isdir(benign_dir) else []
    benign_scan = scan_target_with_rule(rule_text, benign_dir) if benign_files else {"valid_syntax": True, "matches": [], "error": ""}

    if not benign_scan["valid_syntax"]:
        return {"valid_syntax": False, "error": benign_scan["error"], "fpr": None, "tpr": None}

    fp_files = list(dict.fromkeys(m["file"] for m in benign_scan["matches"]))
    total_benign = len(benign_files)
    fpr = round(len(fp_files) / total_benign, 4) if total_benign > 0 else 0.0

    result: Dict[str, Any] = {
        "valid_syntax": True,
        "total_benign": total_benign,
        "false_positives_count": len(fp_files),
        "false_positive_files": fp_files[:10],
        "fpr": fpr,
        "passed_zero_fp": len(fp_files) == 0,
    }

    if malware_dir and os.path.isdir(malware_dir):
        malware_files = [p for p in Path(malware_dir).rglob("*") if p.is_file()]
        mal_scan = scan_target_with_rule(rule_text, malware_dir) if malware_files else {"matches": []}
        tp_files = list(dict.fromkeys(m["file"] for m in mal_scan["matches"]))
        total_mal = len(malware_files)
        result["total_malware"] = total_mal
        result["true_positives_count"] = len(tp_files)
        result["tpr"] = round(len(tp_files) / total_mal, 4) if total_mal > 0 else 0.0

    return result


if __name__ == "__main__":
    # Test nhanh với 1 luật YARA mẫu trên file notepad.exe
    sample_rule = """
rule Test_MZ_Header {
    condition:
        uint16(0) == 0x5A4D
}
"""
    target = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\notepad.exe"
    print(json.dumps(scan_target_with_rule(sample_rule, target), ensure_ascii=False, indent=2))