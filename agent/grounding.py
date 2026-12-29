import json
from typing import Any, Dict, List, Tuple


def _norm(text: str) -> str:
    return " ".join(str(text).lower().split())


def verify_items_against_outputs(
    items: List[Dict[str, Any]],
    tool_outputs: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Giữ lại IOC/T-code xuất hiện thật trong JSON tool; loại bỏ mục bị SLM bịa."""
    haystack = _norm(json.dumps(tool_outputs, ensure_ascii=False))
    verified: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        val = _norm(it.get("value", ""))
        ev = _norm(it.get("evidence", ""))
        if val and (val in haystack) and (not ev or ev[:24] in haystack or val in ev):
            cp = dict(it)
            cp["verified"] = True
            verified.append(cp)
        else:
            cp = dict(it)
            cp["verified"] = False
            dropped.append(cp)
    return verified, dropped
