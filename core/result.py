import re
from dataclasses import dataclass, asdict
from typing import Optional

@dataclass
class Vulnerability:
    rule_id: str
    name: str
    severity: str
    description: str
    line: int
    code: str

    file_path: Optional[str] = None
    language: Optional[str] = None

    col: Optional[int] = None
    end_line: Optional[int] = None
    end_col: Optional[int] = None

    ai_explanation: Optional[str] = None
    cwe: Optional[str] = None
    confidence: Optional[float] = None

    def __post_init__(self):
        # Rules write "CWE 89", "CWE-89" or "89"; every output shows one form
        digits = re.sub(r"\D", "", self.cwe or "")
        self.cwe = f"CWE-{digits}" if digits else self.cwe

    def to_dict(self):
        return asdict(self)
