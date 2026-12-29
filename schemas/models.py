from typing import List, Literal
from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    value: str = Field(..., description="Giá trị IOC hoặc mã MITRE ATT&CK (VD: T1055)")
    category: str = Field(..., description="Loại: url, ip, registry, path, mitre_attack")
    source_tool: str = Field(..., description="Tên công cụ: pefile, die, floss, capa")
    evidence: str = Field(..., description="Trích nguyên văn từ tool output")
    verified: bool = Field(True, description="Đã được grounding.py xác thực hay chưa")


class ReActStep(BaseModel):
    step: int
    thought: str
    action: str
    action_input: dict
    observation_summary: str


class FinalReport(BaseModel):
    sha256: str
    file_name: str
    file_size_bytes: int
    verdict: Literal["malicious", "benign"]
    mode: Literal["react", "pipeline"] = "react"
    confidence: float = Field(..., ge=0.0, le=1.0)
    summary: str
    iocs: List[EvidenceItem] = []
    mitre_techniques: List[EvidenceItem] = []
    injection_flag: bool = False
    raw_hallucinations_dropped: int = 0
    yara_rule: str = ""
    yara_fpr_clean_set: int = 0
    trace: List[ReActStep] = []
