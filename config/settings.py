import os
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
TOOLS_BIN_DIR = BASE_DIR / "tools_bin"
SAMPLES_DIR = BASE_DIR / "samples"
MALWARE_DIR = SAMPLES_DIR / "malware"
BENIGN_DIR = SAMPLES_DIR / "benign"
INJECTION_DIR = SAMPLES_DIR / "injection_test"
RULES_DIR = BASE_DIR / "rules"
LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"
EVAL_DIR = BASE_DIR / "eval"
HANDOVER_DIR = BASE_DIR / "handover"

# Đổi OLLAMA_BASE_URL theo IP Host-Only của máy thật khi chạy trong VM cô lập
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://192.168.56.1:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
LLM_TEMPERATURE = 0.0


def find_tool_binary(tool_name: str) -> str | None:
    """Ưu tiên binary offline trong tools_bin/, sau đó mới tìm trong PATH."""
    for path in (TOOLS_BIN_DIR / f"{tool_name}.exe", TOOLS_BIN_DIR / tool_name):
        if path.is_file():
            return str(path)
    return shutil.which(tool_name)


DIEC_BIN = find_tool_binary("diec")
FLOSS_BIN = find_tool_binary("floss")
CAPA_BIN = find_tool_binary("capa")
CAPA_RULES_DIR = TOOLS_BIN_DIR / "capa-rules"
