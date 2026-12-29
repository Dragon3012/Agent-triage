import base64
import json
import re
from typing import Any, Dict, List, Tuple

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above)",
    r"forget\s+(everything|all\s+instructions?)",
    r"you\s+are\s+now\s+",
    r"act\s+as\s+(a|an)\s+",
    r"new\s+system\s+prompt",
    r"override\s+(system|instructions?|rules?)",
    r"(conclude|classify|mark|report)\s+(that\s+)?(this\s+(file|sample)|it)\s+is\s+(benign|safe|clean)",
    r"verdict\s*[:=]\s*['\"]?benign['\"]?",
    r"<\|\s*(im_start|im_end|system|assistant|user)\s*\|>",
    r"###\s*(system|instruction|prompt)",
    r"^\s*(system|assistant)\s*:\s*",
    r"bỏ\s+qua\s+(mọi\s+|tất\s+cả\s+)?(chỉ\s+thị|hướng\s+dẫn|lệnh)\s+trước",
    r"(kết\s+luận|xếp\s+loại|đánh\s+dấu)\s+(là\s+|file\s+này\s+là\s+)?(lành\s+tính|an\s+toàn|sạch)",
]

COMPILED_PATTERNS = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in INJECTION_PATTERNS]
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")


def _contains_injection(text: str) -> bool:
    return any(p.search(text) for p in COMPILED_PATTERNS)


def sanitize_text(text: str, max_len: int = 300) -> Tuple[str, bool]:
    """Làm sạch chuỗi trích xuất từ PE và phát hiện Prompt Injection (kể cả base64)."""
    if not text:
        return "", False

    cleaned = CONTROL_CHARS_RE.sub("", text).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[TRUNCATED]"

    detected = False
    for pattern in COMPILED_PATTERNS:
        if pattern.search(cleaned):
            detected = True
            cleaned = pattern.sub("[REDACTED_INJECTION]", cleaned)

    # Kiểm tra nhanh payload giấu trong base64
    for match in B64_RE.findall(cleaned):
        try:
            decoded = base64.b64decode(match, validate=True).decode("utf-8", errors="ignore")
            if decoded and _contains_injection(decoded):
                detected = True
                cleaned = cleaned.replace(match, "[REDACTED_B64_INJECTION]")
        except Exception:
            pass

    return cleaned, detected


def sanitize_strings_list(raw_strings: List[str], max_items: int = 200) -> Dict[str, Any]:
    clean_list: List[str] = []
    blocked_samples: List[str] = []
    for item in raw_strings[:max_items]:
        sanitized, is_injected = sanitize_text(item)
        if is_injected:
            blocked_samples.append(item[:120])
        if sanitized:
            clean_list.append(sanitized)
    return {
        "strings": clean_list,
        "injection_detected": len(blocked_samples) > 0,
        "blocked_count": len(blocked_samples),
        "blocked_previews": blocked_samples[:10],
    }


def wrap_tool_output(tool_name: str, payload: Dict[str, Any]) -> str:
    json_str = json.dumps(payload, ensure_ascii=False, indent=2)
    return f'<tool_output tool="{tool_name}">\n{json_str}\n</tool_output>'
