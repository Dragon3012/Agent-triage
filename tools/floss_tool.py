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
IGNORE_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "1.0.0.0", "2.0.0.0"}


def _is_valid_ip(ip: str) -> bool:
    if ip in IGNORE_IPS:
        return False
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _fallback_strings(file_path: str, min_len: int = 5) -> List[str]:
    with open(file_path, "rb") as f:
        data = f.read()
    ascii_strs = [s.decode("ascii", errors="ignore") for s in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    utf16_strs = [
        s.decode("utf-16le", errors="ignore")
        for s in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)
    ]
    # Bổ sung trích chuỗi UTF-8 (để bắt cả payload tiếng Việt có dấu khi chạy fallback)
    utf8_strs: List[str] = []
    for chunk in data.splitlines():
        try:
            txt = chunk.decode("utf-8")
        except UnicodeDecodeError:
            txt = chunk.decode("utf-8", errors="ignore")
        txt = "".join(ch for ch in txt if ch.isprintable()).strip()
        if len(txt) >= min_len and any(ord(ch) > 127 for ch in txt):
            utf8_strs.append(txt)
    return list(dict.fromkeys(ascii_strs + utf16_strs + utf8_strs))


def _extract_str_val(item: Any) -> str:
    return str(item.get("string", "")) if isinstance(item, dict) else str(item)


def analyze_floss(file_path: str, max_strings: int = 250, include_all_strings: bool = False) -> Dict[str, Any]:
    if not os.path.isfile(file_path):
        return {"error": f"Khong tim thay file: {file_path}"}

    raw_static: List[str] = []
    raw_decoded: List[str] = []
    mode = "floss_cli"

    if FLOSS_BIN:
        try:
            proc = subprocess.run(
                [FLOSS_BIN, "-j", "--no", "tight", file_path],
                capture_output=True, text=True, timeout=120, encoding="utf-8", errors="ignore",
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                sb = data.get("strings", {})
                raw_static = [_extract_str_val(x) for x in sb.get("static_strings", [])]
                raw_decoded = (
                    [_extract_str_val(x) for x in sb.get("decoded_strings", [])]
                    + [_extract_str_val(x) for x in sb.get("stack_strings", [])]
                )
            else:
                mode = "python_fallback"
                raw_static = _fallback_strings(file_path)
        except Exception:
            mode = "python_fallback"
            raw_static = _fallback_strings(file_path)
    else:
        mode = "python_fallback"
        raw_static = _fallback_strings(file_path)

    san_dec = sanitize_strings_list(raw_decoded, max_items=max_strings)
    san_sta = sanitize_strings_list(raw_static, max_items=max_strings)
    combined = san_dec["strings"] + san_sta["strings"]

    iocs: Dict[str, List[str]] = {"urls": [], "ips": [], "registry_keys": [], "file_paths": []}
    for s in combined:
        iocs["urls"].extend(URL_RE.findall(s))
        iocs["ips"].extend([ip for ip in IP_RE.findall(s) if _is_valid_ip(ip)])
        iocs["registry_keys"].extend(REG_RE.findall(s))
        iocs["file_paths"].extend(PATH_RE.findall(s))
    for k in iocs:
        iocs[k] = list(dict.fromkeys(iocs[k]))[:30]

    result: Dict[str, Any] = {
        "tool": "floss_tool",
        "mode": mode,
        "injection_guard": {
            "injection_detected": san_dec["injection_detected"] or san_sta["injection_detected"],
            "blocked_count": san_dec["blocked_count"] + san_sta["blocked_count"],
        },
        "iocs_extracted": iocs,
        "decoded_strings_sample": san_dec["strings"][:40],
        "static_strings_sample": san_sta["strings"][:80],
    }
    if include_all_strings:
        result["all_strings"] = list(dict.fromkeys(combined))
    return result


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cach dung: python tools/floss_tool.py <duong_dan_file_exe>")
        sys.exit(1)
    print(json.dumps(analyze_floss(sys.argv[1]), ensure_ascii=False, indent=2))
