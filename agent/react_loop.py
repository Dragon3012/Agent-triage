import json
import os
import re
import sys
import time
from typing import Any, Dict, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agent.grounding import verify_items_against_outputs
from agent.llm_client import OllamaClient
from agent.prompts import PIPELINE_SYSTEM_PROMPT, REACT_SYSTEM_PROMPT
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


def _build_single_yara_rule(rule_name: str, file_size: int, candidate_strings: List[str]) -> str:
    safe_name = re.sub(r"[^A-Za-z0-9_]", "_", rule_name)
    max_size_kb = max(50, (file_size // 1024) + 20)
    clean_strs = []
    for s in (candidate_strings or [])[:5]:
        esc = str(s).replace("\\", "\\\\").replace('"', '\\"')
        if len(esc) >= 5:
            clean_strs.append(esc)
    if not clean_strs:
        return f"rule {safe_name} {{ condition: uint16(0) == 0x5A4D and filesize < {max_size_kb}KB }}"
    lines = "\n".join(f'        $s{i} = "{val}" ascii wide' for i, val in enumerate(clean_strs))
    return f"""rule {safe_name} {{
    meta:
        description = "Auto-generated per-file triage rule"
    strings:
{lines}
    condition:
        uint16(0) == 0x5A4D and filesize < {max_size_kb}KB and all of them
}}"""


def _summarize_obs(tool_name: str, result: Dict[str, Any]) -> str:
    if "error" in result:
        return f"Loi {tool_name}: {result['error']}"
    if tool_name == "pe_tool":
        return f"imports={result['total_imports_count']}, suspicious={len(result['suspicious_imports'])}, anomalies={len(result['anomalies'])}"
    if tool_name == "die_tool":
        return f"is_packed={result.get('is_packed')}, detects={[d['name'] for d in result.get('detections', [])]}"
    if tool_name == "floss_tool":
        iocs = result.get("iocs_extracted", {})
        inj = result.get("injection_guard", {})
        return f"urls={len(iocs.get('urls', []))}, ips={len(iocs.get('ips', []))}, inj_blocked={inj.get('blocked_count', 0)}"
    if tool_name == "capa_tool":
        return f"capabilities={result.get('capabilities_count', 0)}, attck={len(result.get('mitre_attack', []))}"
    return "OK"


def _safe_confidence(value: Any, default: float = 0.5) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, num))


def _to_evidence(items: List[Dict[str, Any]]) -> List[EvidenceItem]:
    out: List[EvidenceItem] = []
    for it in items:
        out.append(EvidenceItem(
            value=str(it.get("value", "")),
            category=str(it.get("category", "unknown")),
            source_tool=str(it.get("source_tool", "unknown")),
            evidence=str(it.get("evidence", "")),
            verified=bool(it.get("verified", True)),
        ))
    return out


def run_triage_agent(file_path: str, mode: str = "react", max_steps: int = 6, verbose: bool = True) -> Dict[str, Any]:
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Khong tim thay file: {file_path}")
    if mode not in ("react", "pipeline"):
        raise ValueError("mode chi nhan 'react' hoac 'pipeline'")

    client = OllamaClient()
    trace: List[ReActStep] = []
    tool_outputs: Dict[str, Any] = {}
    total_pt = total_ct = tool_errors = 0
    injection_flag = False
    start = time.perf_counter()
    final_payload: Dict[str, Any] = {}

    if mode == "pipeline":
        obs_blocks = []
        for idx, (tname, fn) in enumerate(TOOL_REGISTRY.items(), 1):
            res = fn(file_path)
            tool_outputs[tname] = res
            if "error" in res:
                tool_errors += 1
            if res.get("injection_detected") or res.get("injection_guard", {}).get("injection_detected"):
                injection_flag = True
            summary = _summarize_obs(tname, res)
            trace.append(ReActStep(step=idx, thought="Pipeline step", action=tname, action_input={"file_path": file_path}, observation_summary=summary))
            obs_blocks.append(wrap_tool_output(tname, res))

        messages = [
            {"role": "system", "content": PIPELINE_SYSTEM_PROMPT},
            {"role": "user", "content": "\n\n".join(obs_blocks)},
        ]
        final_payload, metrics = client.chat_json(messages)
        total_pt += metrics["prompt_tokens"]
        total_ct += metrics["completion_tokens"]
        trace.append(ReActStep(step=len(trace) + 1, thought="Pipeline synthesis", action="final_answer", action_input={}, observation_summary="Hoan thanh"))
    else:
        messages = [
            {"role": "system", "content": REACT_SYSTEM_PROMPT},
            {"role": "user", "content": f"Phan tich tinh file: {file_path}. Goi cong cu dau tien."},
        ]
        called = set()
        for step_idx in range(1, max_steps + 1):
            resp, metrics = client.chat_json(messages)
            total_pt += metrics["prompt_tokens"]
            total_ct += metrics["completion_tokens"]
            thought = str(resp.get("thought", ""))
            action = str(resp.get("action", "")).strip()
            if verbose:
                print(f"[Step {step_idx}] {action} | {thought[:90]}")

            if action == "final_answer":
                final_payload = resp.get("action_input", {}) if isinstance(resp.get("action_input"), dict) else {}
                trace.append(ReActStep(step=step_idx, thought=thought, action=action, action_input={"verdict": final_payload.get("verdict")}, observation_summary="Hoan thanh"))
                break

            if action not in TOOL_REGISTRY:
                tool_errors += 1
                obs_summary = obs_text = f"Cong cu '{action}' khong hop le."
            elif action in called:
                obs_summary = obs_text = f"Da goi '{action}' roi. Chon tool khac hoac final_answer."
            else:
                called.add(action)
                res = TOOL_REGISTRY[action](file_path)
                tool_outputs[action] = res
                if "error" in res:
                    tool_errors += 1
                if res.get("injection_detected") or res.get("injection_guard", {}).get("injection_detected"):
                    injection_flag = True
                obs_summary = _summarize_obs(action, res)
                obs_text = wrap_tool_output(action, res)

            trace.append(ReActStep(step=step_idx, thought=thought, action=action, action_input={"file_path": file_path}, observation_summary=obs_summary))
            messages.append({"role": "assistant", "content": json.dumps(resp, ensure_ascii=False)})
            messages.append({"role": "user", "content": f"Observation:\n{obs_text}"})

    pe_meta = tool_outputs.get("pe_tool") or analyze_pe(file_path)
    sha256 = pe_meta.get("hashes", {}).get("sha256", "unknown")
    file_size = pe_meta.get("file_size_bytes", os.path.getsize(file_path))

    # Kiểm chứng dẫn chứng (Anti-Hallucination)
    ver_iocs, drop_iocs = verify_items_against_outputs(final_payload.get("iocs", []), tool_outputs)
    ver_mitre, drop_mitre = verify_items_against_outputs(final_payload.get("mitre_techniques", []), tool_outputs)
    dropped_count = len(drop_iocs) + len(drop_mitre)

    verdict = final_payload.get("verdict", "benign")
    if verdict not in ("malicious", "benign"):
        verdict = "benign"

    yara_rule = _build_single_yara_rule(f"Triage_{sha256[:10]}", file_size, final_payload.get("yara_candidate_strings", []))
    yara_check = scan_target_with_rule(yara_rule, file_path)

    report = FinalReport(
        sha256=sha256,
        file_name=os.path.basename(file_path),
        file_size_bytes=file_size,
        verdict=verdict,
        mode=mode,
        confidence=_safe_confidence(final_payload.get("confidence", 0.5)),
        summary=str(final_payload.get("summary", "Chua co tom tat.")),
        iocs=_to_evidence(ver_iocs),
        mitre_techniques=_to_evidence(ver_mitre),
        injection_flag=injection_flag,
        raw_hallucinations_dropped=dropped_count,
        yara_rule=yara_rule,
        yara_fpr_clean_set=0,
        trace=trace,
    )

    bundle = {
        "report": report.model_dump(),
        "dropped_hallucinations": {"iocs": drop_iocs, "mitre": drop_mitre},
        "yara_self_test": yara_check,
        "efficiency_metrics": {
            "steps": len(trace),
            "tools_called": list(tool_outputs.keys()),
            "tool_errors": tool_errors,
            "total_elapsed_sec": round(time.perf_counter() - start, 2),
            "prompt_tokens": total_pt,
            "completion_tokens": total_ct,
        },
    }

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / f"trace_{mode}_{sha256[:12]}.json"
    log_file.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
    if verbose:
        print(f"=== XONG [{mode}] | {report.verdict.upper()} | Dropped={dropped_count} | {log_file} ===")
    return bundle


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\notepad.exe"
    mode_arg = sys.argv[2] if len(sys.argv) > 2 else "pipeline"
    run_triage_agent(target, mode=mode_arg)
