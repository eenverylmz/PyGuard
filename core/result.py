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

    def to_dict(self):
        return asdict(self)
