from typing import List, Literal
from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    value: str = Field(..., description="Giá trị IOC hoặc mã MITRE ATT&CK (VD: T1055)")
    category: str = Field(..., description="Loại: url, ip, domain, registry, path, mitre_attack")
    source_tool: str = Field(..., description="Tên công cụ trích xuất: pefile, die, floss, capa")
    evidence: str = Field(..., description="Dòng output nguyên văn từ công cụ để đối chiếu")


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
    confidence: float = Field(..., ge=0.0, le=1.0)
    summary: str
    iocs: List[EvidenceItem] = []
    mitre_techniques: List[EvidenceItem] = []
    yara_rule: str
    yara_fpr_clean_set: int = Field(0, description="Số file sạch bị báo nhầm (bắt buộc = 0)")
    trace: List[ReActStep] = []