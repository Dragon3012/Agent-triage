import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import List, Set

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config.settings import BENIGN_DIR, MALWARE_DIR, RULES_DIR
from tools.floss_tool import analyze_floss
from tools.yara_tool import evaluate_rule_on_sets

IGNORE = {
    "this program cannot be run in dos mode", "kernel32.dll", "user32.dll",
    "advapi32.dll", "ntdll.dll", ".text", ".rdata", ".data", ".rsrc", ".reloc",
}


def _collect(file_path: str) -> Set[str]:
    res = analyze_floss(file_path, max_strings=1000, include_all_strings=True)
    raw = res.get("all_strings") or (res.get("decoded_strings_sample", []) + res.get("static_strings_sample", []))
    return {
        s.strip() for s in raw
        if 6 <= len(s.strip()) <= 80 and s.strip().isascii()
        and s.strip().lower() not in IGNORE
        and "[REDACTED_INJECTION]" not in s
    }


def build_family_yara_rule(
    malware_dir: str = str(MALWARE_DIR),
    benign_dir: str = str(BENIGN_DIR),
    rule_name: str = "Triage_Family_Rule",
    min_ratio: float = 0.90,
) -> dict:
    mal_files = [str(p) for p in Path(malware_dir).glob("*.exe")]
    ben_files = [str(p) for p in Path(benign_dir).glob("*.exe")]
    if not mal_files:
        return {"error": f"Chua co file .exe trong {malware_dir}"}

    benign_strs: Set[str] = set()
    for i, bf in enumerate(ben_files, 1):
        print(f"[Benign {i}/{len(ben_files)}] {bf}", flush=True); benign_strs.update(_collect(bf))

    counter: Counter[str] = Counter()
    max_size = 0
    for i, mf in enumerate(mal_files, 1):
        max_size = max(max_size, os.path.getsize(mf))
        print(f"[Malware {i}/{len(mal_files)}] {mf}", flush=True); counter.update(_collect(mf))

    needed = max(1, int(len(mal_files) * min_ratio))
    candidates: List[str] = [s for s, c in counter.most_common() if c >= needed and s not in benign_strs][:6]
    if not candidates:
        return {"error": "Khong tim thay chuoi chung dat TPR>=90% va FPR=0."}

    str_lines = []
    for i, s in enumerate(candidates):
        esc = s.replace("\\", "\\\\").replace('"', '\\"')
        str_lines.append(f'        $s{i} = "{esc}" ascii wide')

    size_kb = max(40, (max_size // 1024) + 20)
    rule_text = f"""rule {re.sub(r'[^A-Za-z0-9_]', '_', rule_name)} {{
    meta:
        description = "Auto-generated family rule (target TPR>=90%, FPR=0)"
    strings:
{chr(10).join(str_lines)}
    condition:
        uint16(0) == 0x5A4D and filesize < {size_kb}KB and 2 of them
}}
"""
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    rule_path = RULES_DIR / "family_triage.yar"
    rule_path.write_text(rule_text, encoding="utf-8")
    ev = evaluate_rule_on_sets(rule_text, benign_dir=benign_dir, malware_dir=malware_dir)
    return {"rule_path": str(rule_path), "strings_used": candidates, "evaluation": ev}


if __name__ == "__main__":
    print(json.dumps(build_family_yara_rule(), ensure_ascii=False, indent=2))

