import json
import os
import subprocess
import sys
from typing import Any, Dict, List

import pefile

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config.settings import DIEC_BIN
from security.sanitizer import sanitize_text

PACKER_SECTION_HINTS = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".themida": "Themida",
    ".petite": "Petite",
    ".mpress": "MPRESS",
}


def _fallback_pe_signature_scan(file_path: str) -> Dict[str, Any]:
    """Dự phòng khi chưa có binary diec trong tools_bin/."""
    detections: List[Dict[str, str]] = []
    try:
        pe = pefile.PE(file_path, fast_load=True)
        for sec in pe.sections:
            name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="ignore").lower()
            if name in PACKER_SECTION_HINTS:
                detections.append({
                    "type": "Packer",
                    "name": PACKER_SECTION_HINTS[name],
                    "evidence": f"Section '{name}' trung khop dau hieu {PACKER_SECTION_HINTS[name]}",
                })
        # Kiểm tra dấu hiệu .NET CLR header
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14:
            clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if clr_dir.VirtualAddress != 0 and clr_dir.Size != 0:
                detections.append({
                    "type": "Compiler/Runtime",
                    "name": ".NET",
                    "evidence": "PE co CLR Runtime Header (COM Descriptor)",
                })
        pe.close()
    except Exception as exc:
        return {"error": f"Loi fallback DIE: {exc}", "detections": []}

    return {
        "tool": "die_tool",
        "mode": "python_fallback",
        "is_packed": any(d["type"] == "Packer" for d in detections),
        "detections": detections,
    }


def analyze_die(file_path: str) -> Dict[str, Any]:
    if not os.path.isfile(file_path):
        return {"error": f"Khong tim thay file: {file_path}"}

    if not DIEC_BIN:
        return _fallback_pe_signature_scan(file_path)

    try:
        proc = subprocess.run(
            [DIEC_BIN, "-j", file_path],
            capture_output=True,
            text=True,
            timeout=60,
            encoding="utf-8",
            errors="ignore",
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return _fallback_pe_signature_scan(file_path)

        data = json.loads(proc.stdout)
        detections: List[Dict[str, str]] = []
        is_packed = False

        for block in data.get("detects", []):
            for item in block.get("values", []):
                dtype, _ = sanitize_text(str(item.get("type", "")), max_len=64)
                dname, _ = sanitize_text(str(item.get("name", "")), max_len=128)
                dver, _ = sanitize_text(str(item.get("version", "")), max_len=64)
                if dtype.lower() in {"packer", "protector", "crypter"}:
                    is_packed = True
                detections.append({
                    "type": dtype,
                    "name": f"{dname} {dver}".strip(),
                    "evidence": f"DIE [{dtype}]: {dname} {dver}".strip(),
                })

        return {
            "tool": "die_tool",
            "mode": "diec_cli",
            "is_packed": is_packed,
            "detections": detections,
        }
    except Exception:
        return _fallback_pe_signature_scan(file_path)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cach dung: python tools/ <duong_dan_file_exe> - die_tool.py:109")
        sys.exit(1)
    print(json.dumps(analyze_die(sys.argv[1]), ensure_ascii=False, indent=2))