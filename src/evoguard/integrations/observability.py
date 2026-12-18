"""Open-Source Ecosystem Integration: OpenTelemetry GenAI Semantic Span & JSONL Exporter.

Formats every EvoGuard step into W3C / OpenTelemetry GenAI standard span records
(`trace_id`, `span_id`, `gen_ai.system`, `evoguard.stage`, `evoguard.mode`, `attributes`)
so enterprises can ingest traces directly into Arize Phoenix, Langfuse, Datadog, or EvoStudio.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Optional

from evoguard.core.interfaces import BaseTraceExporter
from evoguard.core.schemas import StepAuditRecord


class JSONLTraceExporter(BaseTraceExporter):
    """Appends structured step audit records to an in-memory buffer and optional JSONL file."""

    origin = "open_source_ecosystem"

    def __init__(self, log_path: Optional[Path] = None) -> None:
        self.log_path = Path(log_path) if log_path is not None else None
        self.buffer: list[dict[str, Any]] = []

    def export_step(self, record: StepAuditRecord) -> None:
        payload = record.to_dict()
        self.buffer.append(payload)
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(payload, ensure_ascii=False) + "\n")


class OTelGenAISpanExporter(BaseTraceExporter):
    """Exports W3C OpenTelemetry GenAI standard span dictionaries for observability backends."""

    origin = "open_source_ecosystem"

    def __init__(self, span_log_path: Optional[Path] = None, trace_id: Optional[str] = None) -> None:
        self.span_log_path = Path(span_log_path) if span_log_path is not None else None
        self.trace_id = trace_id or uuid.uuid4().hex
        self.spans: list[dict[str, Any]] = []

    def export_step(self, record: StepAuditRecord) -> None:
        span = {
            "trace_id": self.trace_id,
            "span_id": uuid.uuid4().hex[:16],
            "name": f"evoguard.step.{record.domain}",
            "timestamp": record.timestamp_utc,
            "duration_ms": record.total_overhead_ms,
            "status": "OK" if (not record.intervened or record.rescued) else "INTERVENED_FALLBACK",
            "attributes": {
                "gen_ai.system": "evoguard_runtime_harness",
                "evoguard.domain": record.domain,
                "evoguard.step": record.step,
                "evoguard.execution_mode": record.mode,
                "evoguard.hygiene.clean": record.hygiene.get("clean", True),
                "evoguard.hygiene.threats": record.hygiene.get("threat_tags", []),
                "evoguard.risk.triggered": record.risk.get("triggered", False),
                "evoguard.risk.score": record.risk.get("risk_score", 0.0),
                "evoguard.risk.reasons": record.risk.get("reason_codes", []),
                "evoguard.risk.latency_us": record.risk.get("monitor_latency_us", 0.0),
                "evoguard.skill.intervened": record.intervened,
                "evoguard.skill.rescued": record.rescued,
            },
        }
        self.spans.append(span)
        if self.span_log_path is not None:
            self.span_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.span_log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(span, ensure_ascii=False) + "\n")
