import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Tuple

import requests

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config.settings import LLM_TEMPERATURE, OLLAMA_BASE_URL, OLLAMA_MODEL


def _safe_parse_json(raw_text: str) -> Dict[str, Any]:
    """Parse JSON an toàn ngay cả khi mô hình lỡ bọc thêm markdown ```json."""
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return json.loads(text)


class OllamaClient:
    def __init__(
        self,
        base_url: str = OLLAMA_BASE_URL,
        model: str = OLLAMA_MODEL,
        temperature: float = LLM_TEMPERATURE,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.temperature = temperature

    def chat_json(self, messages: List[Dict[str, str]], timeout: int = 120) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Gửi hội thoại tới Ollama và ép trả về JSON.
        Trả về: (parsed_json, metrics_dict)
        """
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.temperature,
                "num_ctx": 8192,
            },
        }

        start = time.perf_counter()
        resp = requests.post(url, json=payload, timeout=timeout)
        elapsed = round(time.perf_counter() - start, 2)
        resp.raise_for_status()

        data = resp.json()
        content = data.get("message", {}).get("content", "{}")

        metrics = {
            "elapsed_sec": elapsed,
            "prompt_tokens": data.get("prompt_eval_count", 0),
            "completion_tokens": data.get("eval_count", 0),
        }

        try:
            parsed = _safe_parse_json(content)
        except json.JSONDecodeError as exc:
            parsed = {
                "thought": f"Loi parse JSON tu mo hinh: {exc}",
                "action": "parse_error",
                "action_input": {},
                "raw_content": content[:500],
            }

        return parsed, metrics