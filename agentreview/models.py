"""Shared data structures: findings, the review context and the agent message trace."""
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Optional

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}


@dataclass
class Finding:
    agent: str
    rule: str
    severity: str
    line: int
    title: str
    detail: str = ""
    snippet: str = ""
    confidence: float = 0.8
    cwe: str = ""
    why: str = ""
    suggestion: str = ""
    corroborated_by: list = field(default_factory=list)
    end_line: int = 0                                  # last line of a multi-line finding (0 = unset)
    col: int = 0                                       # start column (1-based, 0 = unset)
    end_col: int = 0                                   # end column (1-based, 0 = unset)
    library: dict = field(default_factory=dict)        # {"name", "kind": stdlib|third-party, "install"}

    def to_dict(self):
        return asdict(self)


@dataclass
class Context:
    """Everything an agent needs; built once by the orchestrator and shared read-only."""
    code: str
    filename: str
    language: str
    tree: Optional[object] = None          # parsed ast.Module for Python, else None
    syntax_error: Optional[tuple] = None   # (line, message) if parsing failed
    lines: list = field(default_factory=list)

    def __post_init__(self):
        self.lines = self.code.splitlines()

    def line_text(self, lineno):
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()[:160]
        return ""


@dataclass
class Message:
    t_ms: float
    sender: str
    recipient: str
    kind: str
    content: str


class Trace:
    """Thread-safe log of the messages agents exchange; shown in the UI as the 'conversation'."""

    def __init__(self):
        self._start = time.perf_counter()
        self._lock = threading.Lock()
        self._messages = []

    def send(self, sender, recipient, kind, content):
        elapsed = round((time.perf_counter() - self._start) * 1000, 1)
        with self._lock:
            self._messages.append(Message(elapsed, sender, recipient, kind, content))

    def to_list(self):
        with self._lock:
            return [asdict(m) for m in self._messages]
