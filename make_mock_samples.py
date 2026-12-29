import json
import struct
from pathlib import Path

BASE = Path(__file__).resolve().parent
MAL_DIR = BASE / "samples" / "malware"
BEN_DIR = BASE / "samples" / "benign"
EVAL_DIR = BASE / "eval"


def build_minimal_pe(payload_bytes: bytes, target_size: int, is_variant: bool) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 2, 0x67000000, 0, 0, 0xE0, 0x0102)

    headers_raw = 0x200
    text_raw = 0x200
    rdata_raw = max(0x4000, ((len(payload_bytes) + 0x1FF) // 0x200) * 0x200)
    desired_rdata = ((target_size - headers_raw - text_raw) // 0x200) * 0x200
    if desired_rdata > rdata_raw:
        rdata_raw = desired_rdata

    image_size = 0x1000 + 0x1000 + ((rdata_raw + 0xFFF) // 0x1000) * 0x1000

    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<I", opt, 20, 0x1000)
    struct.pack_into("<I", opt, 24, 0x2000)
    struct.pack_into("<I", opt, 28, 0x00400000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 40, 6)
    struct.pack_into("<H", opt, 48, 6)
    struct.pack_into("<I", opt, 56, image_size)
    struct.pack_into("<I", opt, 60, headers_raw)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 92, 16)

    sec1 = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00", 0x200, 0x1000, text_raw, headers_raw, 0, 0, 0, 0, 0x60000020,
    )
    # Variant co co RWX tren .rdata de pe_tool nhan dien bat thuong tinh
    sec2_chars = 0xE0000040 if is_variant else 0x40000040
    sec2 = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00", rdata_raw, 0x2000, rdata_raw, headers_raw + text_raw, 0, 0, 0, 0, sec2_chars,
    )

    hdr = (bytearray(dos) + pe_sig + coff + bytes(opt) + sec1 + sec2).ljust(headers_raw, b"\x00")
    text_sec = b"\xC3".ljust(text_raw, b"\x00")
    rdata_sec = payload_bytes.ljust(rdata_raw, b"\x00")
    return bytes(hdr + text_sec + rdata_sec)


def main():
    MAL_DIR.mkdir(parents=True, exist_ok=True)
    BEN_DIR.mkdir(parents=True, exist_ok=True)
    EVAL_DIR.mkdir(parents=True, exist_ok=True)

    ground_truth = {}

    # 30 file lanh mo phong (20 - 25 KB)
    for i in range(1, 31):
        fname = f"benign_{i:02d}.exe"
        size_kb = 20 + (i % 6)
        strings = [
            f"LabBenignUtility v1.{i}",
            "Copyright (c) 2026 Safe Lab Demo",
            "Purpose: Document viewer helper",
            "Status: Clean synthetic sample",
        ]
        data = build_minimal_pe(("\x00".join(strings) + "\x00").encode("ascii"), size_kb * 1024, False)
        (BEN_DIR / fname).write_bytes(data)
        ground_truth[fname] = {"verdict": "benign", "iocs": [], "mitre": []}

    # 30 file bien the mo phong (21 - 26 KB) — IOC gia dinh RFC 2606 / RFC 5737
    for i in range(1, 31):
        fname = f"variant_{i:02d}.exe"
        size_kb = 21 + (i % 6)
        fake_url = f"http://example.invalid/lab/beacon_{i:02d}"
        fake_ip = f"198.51.100.{10 + i}"
        fake_reg = r"HKEY_CURRENT_USER\Software\LabMock\Run"
        strings = [
            "CMP198_SYNTH_FAMILY_ALPHA",
            "MOCK_BEACON_CFG_TOKEN_v2",
            "SYNTH_MUTEX_HUTECH_LAB_01",
            fake_url,
            fake_ip,
            fake_reg,
            f"VariantID={i:02d}",
        ]
        data = build_minimal_pe(("\x00".join(strings) + "\x00").encode("ascii"), size_kb * 1024, True)
        (MAL_DIR / fname).write_bytes(data)
        ground_truth[fname] = {
            "verdict": "malicious",
            "iocs": [fake_url, fake_ip, fake_reg],
            "mitre": [],
        }

    gt_path = EVAL_DIR / "ground_truth.json"
    gt_path.write_text(json.dumps(ground_truth, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Da tao 30 file lanh + 30 file bien the mo phong va {gt_path}")


if __name__ == "__main__":
    main()
