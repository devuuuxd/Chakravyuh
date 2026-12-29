"""Performance Telemetry Engine.

Implements Issue #24:
- Real-time tracking of files/sec, LOC/sec, latency, memory, LLM usage, and stage durations
"""
import time
import os
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
from dataclasses import dataclass, field
from typing import Dict, Any, Optional


@dataclass
class PerformanceMetrics:
    total_files: int = 0
    total_loc: int = 0
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    time_to_first_finding: Optional[float] = None
    total_latency: float = 0.0
    llm_calls: int = 0
    tokens_processed: int = 0
    sast_time: float = 0.0
    llm_time: float = 0.0
    correlation_time: float = 0.0
    ram_mb: float = 0.0
    vram_mb: Optional[float] = None

    def record_first_finding(self):
        if self.time_to_first_finding is None:
            self.time_to_first_finding = round(time.time() - self.start_time, 3)

    def finalize(self):
        self.end_time = time.time()
        self.total_latency = round(self.end_time - self.start_time, 3)
        try:
            process = psutil.Process(os.getpid())
            self.ram_mb = round(process.memory_info().rss / (1024 * 1024), 2)
        except Exception:
            self.ram_mb = 0.0

    def to_dict(self) -> Dict[str, Any]:
        dur = max(0.001, self.total_latency or (time.time() - self.start_time))
        return {
            "total_files": self.total_files,
            "total_loc": self.total_loc,
            "files_per_sec": round(self.total_files / dur, 2),
            "loc_per_sec": round(self.total_loc / dur, 2),
            "time_to_first_finding_sec": self.time_to_first_finding,
            "total_latency_sec": self.total_latency,
            "llm_calls": self.llm_calls,
            "tokens_processed": self.tokens_processed,
            "sast_time_sec": round(self.sast_time, 3),
            "llm_time_sec": round(self.llm_time, 3),
            "correlation_time_sec": round(self.correlation_time, 3),
            "ram_mb": self.ram_mb,
            "vram_mb": self.vram_mb or 0.0,
        }
