import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List

import pefile

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from security.sanitizer import sanitize_text

SUSPICIOUS_API_GROUPS: Dict[str, List[str]] = {
    "process_injection": [
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
        "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
    ],
    "network_c2": [
        "InternetOpen", "InternetOpenUrl", "InternetReadFile", "HttpOpenRequest",
        "HttpSendRequest", "URLDownloadToFile", "WSAStartup", "connect", "send", "recv",
    ],
    "execution": ["CreateProcess", "ShellExecute", "WinExec", "LoadLibrary", "GetProcAddress"],
    "persistence_registry": ["RegSetValue", "RegCreateKey", "CreateService", "StartService"],
    "anti_analysis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "GetTickCount", "NtQueryInformationProcess"],
    "crypto_ransomware": ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptGenKey"],
}


def _compute_hashes(data: bytes) -> Dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _match_api_group(api_name: str) -> str | None:
    low = api_name.lower()
    for group, keywords in SUSPICIOUS_API_GROUPS.items():
        if any(kw.lower() in low for kw in keywords):
            return group
    return None


def analyze_pe(file_path: str) -> Dict[str, Any]:
    if not os.path.isfile(file_path):
        return {"error": f"Khong tim thay file: {file_path}"}

    with open(file_path, "rb") as f:
        raw_data = f.read()

    if not raw_data.startswith(b"MZ"):
        return {"error": "File khong phai dinh dang PE hop le (thieu header MZ)."}

    hashes = _compute_hashes(raw_data)
    try:
        pe = pefile.PE(data=raw_data, fast_load=False)
    except pefile.PEFormatError as exc:
        return {"error": f"Loi phan tich PE header: {exc}", "hashes": hashes}

    try:
        imphash = pe.get_imphash()
    except Exception:
        imphash = ""

    header_info = {
        "machine": hex(pe.FILE_HEADER.Machine),
        "compile_timestamp_utc": datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc).isoformat(),
        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "number_of_sections": pe.FILE_HEADER.NumberOfSections,
        "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
    }

    sections_info: List[Dict[str, Any]] = []
    anomalies: List[str] = []
    injection_detected = False

    for sec in pe.sections:
        raw_name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="ignore")
        sec_name, injected = sanitize_text(raw_name, max_len=32)
        if injected:
            injection_detected = True
            anomalies.append(f"Phat hien injection trong ten section '{sec_name}'.")
        entropy = round(sec.get_entropy(), 2)
        chars = sec.Characteristics
        is_rwx = bool((chars & 0x20000000) and (chars & 0x80000000))
        if entropy >= 7.0:
            anomalies.append(f"Section '{sec_name}' co entropy cao ({entropy}).")
        if is_rwx:
            anomalies.append(f"Section '{sec_name}' co quyen RWX.")
        sections_info.append({
            "name": sec_name,
            "virtual_size": sec.Misc_VirtualSize,
            "raw_size": sec.SizeOfRawData,
            "entropy": entropy,
            "is_rwx": is_rwx,
        })

    imported_dlls: List[str] = []
    suspicious_imports: List[Dict[str, str]] = []
    total_imports = 0

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name, _ = sanitize_text(entry.dll.decode("utf-8", errors="ignore"), max_len=64)
            imported_dlls.append(dll_name)
            for imp in entry.imports:
                total_imports += 1
                if imp.name:
                    api_name, _ = sanitize_text(imp.name.decode("utf-8", errors="ignore"), max_len=128)
                    group = _match_api_group(api_name)
                    if group:
                        suspicious_imports.append({
                            "group": group,
                            "dll": dll_name,
                            "api": api_name,
                            "evidence": f"{dll_name}!{api_name}",
                        })

    if total_imports < 5:
        anomalies.append(f"Rat it ham Import ({total_imports} ham) - nghi ngo packer.")

    pe.close()

    return {
        "tool": "pe_tool",
        "file_name": os.path.basename(file_path),
        "file_size_bytes": len(raw_data),
        "hashes": {**hashes, "imphash": imphash},
        "header": header_info,
        "sections": sections_info,
        "imported_dlls_count": len(imported_dlls),
        "total_imports_count": total_imports,
        "suspicious_imports": suspicious_imports,
        "anomalies": anomalies,
        "injection_detected": injection_detected,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cach dung: python tools/pe_tool.py <duong_dan_file_exe>")
        sys.exit(1)
    print(json.dumps(analyze_pe(sys.argv[1]), ensure_ascii=False, indent=2))
