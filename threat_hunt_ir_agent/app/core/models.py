from enum import Enum
from typing import Any, Dict, List
from dataclasses import dataclass, field
from pydantic import BaseModel, Field

class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

class AlertIn(BaseModel):
    alert_id: str
    source: str
    severity: Severity
    ioc: Dict[str, Any] = Field(default_factory=dict)
    event_type: str
    raw: Dict[str, Any] = Field(default_factory=dict)

@dataclass
class Evidence:
    logs: List[Dict[str, Any]] = field(default_factory=list)
    traffic: List[Dict[str, Any]] = field(default_factory=list)
