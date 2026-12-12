import json
import os
import re
import sys
import time
from typing import Any, Dict, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agent.llm_client import OllamaClient
from agent.prompts import REACT_SYSTEM_PROMPT
from config.settings import LOGS_DIR
from schemas.models import EvidenceItem, FinalReport, ReActStep
from security.sanitizer import wrap_tool_output
from tools.capa_tool import analyze_capa
from tools.die_tool import analyze_die
from tools.floss_tool import analyze_floss
from tools.pe_tool import analyze_pe
from tools.yara_tool import scan_target_with_rule

TOOL_REGISTRY = {
    "pe_tool": analyze_pe,
    "die_tool": analyze_die,
    "floss_tool": analyze_floss,
    "capa_tool": analyze_capa,
}


def _build_basic_yara_rule(rule_name: str, file_size: int, candidate_strings: List[str]) -> str:
    """Ghép các chuỗi đặc trưng do Agent chọn vào khung YARA chuẩn PE nhỏ gọn."""
    safe_name = re.sub(r"[^A-Za-z0-9_]", "_", rule_name)
    max_size_kb = max(50, (file_size // 1024) + 20)

    clean_strs = []
    for s in candidate_strings[:5]:
        escaped = s.replace("\\", "\\\\").replace('"', '\\"')
        if len(escaped) >= 5:
            clean_strs.append(escaped)

    if not clean_strs:
        return f"""rule {safe_name} {{
    condition:
        uint16(0) == 0x5A4D and filesize < {max_size_kb}KB
}}"""

    str_lines = "\n".join(f'        $s{i} = "{val}" ascii wide' for i, val in enumerate(clean_strs))
    return f"""rule {safe_name} {{
    meta:
        description = "Auto-generated static triage rule"
    strings:
{str_lines}
    condition:
        uint16(0) == 0x5A4D and filesize < {max_size_kb}KB and all of them
}}"""


def _summarize_observation(tool_name: str, result: Dict[str, Any]) -> str:
    if "error" in result:
        return f"Loi {tool_name}: {result['error']}"
    if tool_name == "pe_tool":
        return (
            f"SHA256={result['hashes']['sha256'][:12]}..., "
            f"imports={result['total_imports_count']}, "
            f"suspicious={len(result['suspicious_imports'])}, "
            f"anomalies={len(result['anomalies'])}"
        )
    if tool_name == "die_tool":
        names = [d["name"] for d in result.get("detections", [])]
        return f"is_packed={result.get('is_packed')}, detects={names}"
    if tool_name == "floss_tool":
        iocs = result.get("iocs_extracted", {})
        inj = result.get("injection_guard", {})
        return (
            f"urls={len(iocs.get('urls', []))}, ips={len(iocs.get('ips', []))}, "
            f"injection_blocked={inj.get('blocked_count', 0)}"
        )
    if tool_name == "capa_tool":
        return f"capabilities={result.get('capabilities_count', 0)}, attck={len(result.get('mitre_attack', []))}"
    return "Hoan thanh"


def run_triage_agent(file_path: str, max_steps: int = 6, verbose: bool = True) -> Dict[str, Any]:
    """Chạy vòng lặp ReAct phân tích tĩnh 1 file .exe và lưu nhật ký thật."""
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Khong tim thay file mau: {file_path}")

    client = OllamaClient()
    messages: List[Dict[str, str]] = [
        {"role": "system", "content": REACT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Hãy phân tích tĩnh file thực thi tại đường dẫn: {file_path}\n"
                "Bắt đầu bằng bước Thought và gọi công cụ đầu tiên."
            ),
        },
    ]

    trace: List[ReActStep] = []
    called_tools = set()
    pe_meta: Dict[str, Any] = {}
    total_prompt_tokens = 0
    total_completion_tokens = 0
    tool_errors = 0
    start_time = time.perf_counter()
    final_payload: Dict[str, Any] = {}

    for step_idx in range(1, max_steps + 1):
        response_json, metrics = client.chat_json(messages)
        total_prompt_tokens += metrics["prompt_tokens"]
        total_completion_tokens += metrics["completion_tokens"]

        thought = str(response_json.get("thought", ""))
        action = str(response_json.get("action", "")).strip()
        action_input = response_json.get("action_input", {})
        if not isinstance(action_input, dict):
            action_input = {}

        if verbose:
            print(f"\n[Step {step_idx}] Thought: {thought} - react_loop.py:119")
            print(f"[Step {step_idx}] Action : {action} - react_loop.py:120")

        if action == "final_answer":
            final_payload = action_input
            trace.append(
                ReActStep(
                    step=step_idx,
                    thought=thought,
                    action=action,
                    action_input={"verdict": action_input.get("verdict", "unknown")},
                    observation_summary="Agent da hoan thanh ket luan.",
                )
            )
            break

        if action not in TOOL_REGISTRY:
            tool_errors += 1
            obs_text = f"Cong cu '{action}' khong hop le. Chi duoc dung: {list(TOOL_REGISTRY.keys())} hoac 'final_answer'."
            obs_summary = obs_text
        elif action in called_tools:
            obs_text = f"Ban da goi '{action}' truoc do roi. Hay chon cong cu khac hoac goi 'final_answer'."
            obs_summary = obs_text
        else:
            called_tools.add(action)
            tool_fn = TOOL_REGISTRY[action]
            tool_result = tool_fn(file_path)
            if action == "pe_tool" and "error" not in tool_result:
                pe_meta = tool_result
            if "error" in tool_result:
                tool_errors += 1
            obs_summary = _summarize_observation(action, tool_result)
            obs_text = wrap_tool_output(action, tool_result)

        if verbose:
            print(f"[Step {step_idx}] Obs    : {obs_summary} - react_loop.py:154")

        trace.append(
            ReActStep(
                step=step_idx,
                thought=thought,
                action=action,
                action_input=action_input,
                observation_summary=obs_summary,
            )
        )

        messages.append({"role": "assistant", "content": json.dumps(response_json, ensure_ascii=False)})
        messages.append({"role": "user", "content": f"Observation:\n{obs_text}"})

    # Nếu chưa kịp lấy pe_meta, gọi nhanh để lấy hash và size chuẩn cho FinalReport
    if not pe_meta:
        pe_meta = analyze_pe(file_path)

    sha256 = pe_meta.get("hashes", {}).get("sha256", "unknown")
    file_size = pe_meta.get("file_size_bytes", os.path.getsize(file_path))
    file_name = os.path.basename(file_path)

    verdict = final_payload.get("verdict", "benign")
    if verdict not in ("malicious", "benign"):
        verdict = "benign"

    yara_rule = _build_basic_yara_rule(
        rule_name=f"Triage_{sha256[:10]}",
        file_size=file_size,
        candidate_strings=final_payload.get("yara_candidate_strings", []),
    )
    yara_check = scan_target_with_rule(yara_rule, file_path)

    def _to_evidence_list(raw_items: Any) -> List[EvidenceItem]:
        items: List[EvidenceItem] = []
        if not isinstance(raw_items, list):
            return items
        for it in raw_items:
            if isinstance(it, dict) and "value" in it and "evidence" in it:
                items.append(
                    EvidenceItem(
                        value=str(it.get("value", "")),
                        category=str(it.get("category", "unknown")),
                        source_tool=str(it.get("source_tool", "unknown")),
                        evidence=str(it.get("evidence", "")),
                    )
                )
        return items

    report = FinalReport(
        sha256=sha256,
        file_name=file_name,
        file_size_bytes=file_size,
        verdict=verdict,
        confidence=float(final_payload.get("confidence", 0.5)),
        summary=str(final_payload.get("summary", "Chua co tom tat.")),
        iocs=_to_evidence_list(final_payload.get("iocs")),
        mitre_techniques=_to_evidence_list(final_payload.get("mitre_techniques")),
        yara_rule=yara_rule,
        yara_fpr_clean_set=0,
        trace=trace,
    )

    total_elapsed = round(time.perf_counter() - start_time, 2)
    output_bundle = {
        "report": report.model_dump(),
        "yara_self_test": yara_check,
        "efficiency_metrics": {
            "steps": len(trace),
            "tools_called": list(called_tools),
            "tool_errors": tool_errors,
            "total_elapsed_sec": total_elapsed,
            "prompt_tokens": total_prompt_tokens,
            "completion_tokens": total_completion_tokens,
        },
    }

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / f"trace_{sha256[:16]}.json"
    with open(log_file, "w", encoding="utf-8") as f:
        json.dump(output_bundle, f, ensure_ascii=False, indent=2)

    if verbose:
        print(f"\n=== HOAN THANH | Verdict: {report.verdict.upper()} | Log: {log_file} === - react_loop.py:238")

    return output_bundle


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\notepad.exe"
    run_triage_agent(target)