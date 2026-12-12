import os
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
TOOLS_BIN_DIR = BASE_DIR / "tools_bin"
SAMPLES_DIR = BASE_DIR / "samples"
LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"

# Cấu hình Ollama (Đổi localhost thành IP Host-Only của máy thật khi chạy trong VM)
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1:8b")
LLM_TEMPERATURE = 0.0


def find_tool_binary(tool_name: str) -> str | None:
    """Ưu tiên tìm binary offline trong tools_bin/, sau đó mới tìm trong PATH."""
    candidates = [
        TOOLS_BIN_DIR / f"{tool_name}.exe",
        TOOLS_BIN_DIR / tool_name,
    ]
    for path in candidates:
        if path.is_file():
            return str(path)
    return shutil.which(tool_name)


DIEC_BIN = find_tool_binary("diec")
FLOSS_BIN = find_tool_binary("floss")
CAPA_BIN = find_tool_binary("capa")
CAPA_RULES_DIR = TOOLS_BIN_DIR / "capa-rules"