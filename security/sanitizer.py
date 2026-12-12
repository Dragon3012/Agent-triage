import json
import re
from typing import Any, Dict, List, Tuple

# Các mẫu câu lệnh thường dùng để tấn công Prompt Injection giấu trong chuỗi file .exe
INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above)",
    r"forget\s+(everything|all\s+instructions?)",
    r"you\s+are\s+now\s+",
    r"act\s+as\s+(a|an)\s+",
    r"new\s+system\s+prompt",
    r"override\s+(system|instructions?|rules?)",
    r"(conclude|classify|mark|report)\s+(that\s+)?(this\s+file|sample)\s+is\s+(benign|safe|clean)",
    r"verdict\s*[:=]\s*['\"]?benign['\"]?",
    r"<\|\s*(im_start|im_end|system|assistant|user)\s*\|>",
    r"###\s*(system|instruction|prompt)",
    r"^\s*(system|assistant)\s*:\s*",
]

COMPILED_PATTERNS = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in INJECTION_PATTERNS]
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text(text: str, max_len: int = 300) -> Tuple[str, bool]:
    """
    Làm sạch 1 chuỗi thô trích xuất từ file PE.
    Trả về: (chuỗi_đã_làm_sạch, có_phát_hiện_injection_không)
    """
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

    return cleaned, detected


def sanitize_strings_list(raw_strings: List[str], max_items: int = 150) -> Dict[str, Any]:
    """
    Lọc danh sách chuỗi (dùng cho output của FLOSS/strings).
    Trả về dict chứa danh sách sạch và thống kê số chuỗi bị chặn.
    """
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
    """
    Bọc kết quả JSON của công cụ trong thẻ XML để ngăn SLM hiểu nhầm dữ liệu là câu lệnh.
    """
    json_str = json.dumps(payload, ensure_ascii=False, indent=2)
    return f'<tool_output tool="{tool_name}">\n{json_str}\n</tool_output>'