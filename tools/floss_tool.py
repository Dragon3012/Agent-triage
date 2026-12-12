import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config.settings import FLOSS_BIN
from security.sanitizer import sanitize_strings_list

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
REG_RE = re.compile(r"(?:HKEY_|HKLM\\|HKCU\\|Software\\Microsoft\\Windows)[^\s'\"]+", re.IGNORECASE)
PATH_RE = re.compile(r"[A-Za-z]:\\[^\s'\"]{3,}", re.IGNORECASE)


def _fallback_ascii_strings(file_path: str, min_len: int = 5) -> List[str]:
    """Dự phòng khi chưa chép binary floss vào tools_bin/."""
    with open(file_path, "rb") as f:
        data = f.read()
    ascii_strs = [s.decode("ascii", errors="ignore") for s in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    utf16_strs = [
        s.decode("utf-16le", errors="ignore")
        for s in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)
    ]
    return list(dict.fromkeys(ascii_strs + utf16_strs))


def _extract_str_val(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("string", ""))
    return str(item)


def analyze_floss(file_path: str, max_strings: int = 200) -> Dict[str, Any]:
    if not os.path.isfile(file_path):
        return {"error": f"Khong tim thay file: {file_path}"}

    raw_static: List[str] = []
    raw_decoded: List[str] = []
    mode = "floss_cli"

    if FLOSS_BIN:
        try:
            proc = subprocess.run(
                [FLOSS_BIN, "-j", "--no", "tight", file_path],
                capture_output=True,
                text=True,
                timeout=120,
                encoding="utf-8",
                errors="ignore",
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                strings_block = data.get("strings", {})
                raw_static = [_extract_str_val(x) for x in strings_block.get("static_strings", [])]
                raw_decoded = (
                    [_extract_str_val(x) for x in strings_block.get("decoded_strings", [])]
                    + [_extract_str_val(x) for x in strings_block.get("stack_strings", [])]
                )
            else:
                mode = "python_fallback"
                raw_static = _fallback_ascii_strings(file_path)
        except Exception:
            mode = "python_fallback"
            raw_static = _fallback_ascii_strings(file_path)
    else:
        mode = "python_fallback"
        raw_static = _fallback_ascii_strings(file_path)

    # Lọc Prompt Injection cho toàn bộ chuỗi trước khi trích xuất IOC
    sanitized_decoded = sanitize_strings_list(raw_decoded, max_items=100)
    sanitized_static = sanitize_strings_list(raw_static, max_items=max_strings)

    combined = sanitized_decoded["strings"] + sanitized_static["strings"]
    iocs: Dict[str, List[str]] = {"urls": [], "ips": [], "registry_keys": [], "file_paths": []}

    for s in combined:
        iocs["urls"].extend(URL_RE.findall(s))
        iocs["ips"].extend(IP_RE.findall(s))
        iocs["registry_keys"].extend(REG_RE.findall(s))
        iocs["file_paths"].extend(PATH_RE.findall(s))

    for k in iocs:
        iocs[k] = list(dict.fromkeys(iocs[k]))[:30]

    return {
        "tool": "floss_tool",
        "mode": mode,
        "injection_guard": {
            "injection_detected": sanitized_decoded["injection_detected"] or sanitized_static["injection_detected"],
            "blocked_count": sanitized_decoded["blocked_count"] + sanitized_static["blocked_count"],
        },
        "iocs_extracted": iocs,
        "decoded_strings_sample": sanitized_decoded["strings"][:40],
        "static_strings_sample": sanitized_static["strings"][:60],
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cach dung: python tools/ <duong_dan_file_exe> - floss_tool.py:103")
        sys.exit(1)
    print(json.dumps(analyze_floss(sys.argv[1]), ensure_ascii=False, indent=2))