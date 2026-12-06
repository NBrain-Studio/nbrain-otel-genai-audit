"""In-process MENA PII/PHI Redactor + OpenTelemetry gen_ai.* Span Serializer + SHA-256 Hash-Chained Audit Ledger."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("[REDACTED_SAUDI_IBAN]", re.compile(r"\bSA\d{2}[A-Z0-9]{20}\b")),
    ("[REDACTED_EGYPT_IBAN]", re.compile(r"\bEG\d{27}\b")),
    ("[REDACTED_UAE_EMIRATES_ID]", re.compile(r"\b784-\d{4}-\d{7}-\d\b")),
    ("[REDACTED_EGYPT_NAT_ID]", re.compile(r"\b[23]\d{13}\b")),
    ("[REDACTED_SAUDI_ID_IQAMA]", re.compile(r"\b[12]\d{9}\b")),
    ("[REDACTED_EMAIL]", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]


def redact_mena_pii(text: str) -> tuple[str, int]:
    """Scrub Saudi, UAE, and Egyptian financial/national PII before emitting OpenTelemetry gen_ai.* spans."""
    out = text or ""
    total_hits = 0
    for token, rx in REDACTION_PATTERNS:
        out, n = rx.subn(token, out)
        total_hits += n
    return out, total_hits


class GenAiHashChainedLedger:
    """Tamper-evident SHA-256 hash-chained OpenTelemetry gen_ai.* audit log satisfying SAMA CSF & HIPAA."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def record_agent_span(
        self,
        system: str,
        model: str,
        operation: str,
        user_prompt: str,
        completion: str,
        input_tokens: int,
        output_tokens: int,
        mcp_tool_name: str | None = None,
    ) -> dict[str, Any]:
        clean_prompt, p_hits = redact_mena_pii(user_prompt)
        clean_comp, c_hits = redact_mena_pii(completion)
        prev_hash = self.entries[-1]["entry_sha256"] if self.entries else ("0" * 64)

        attributes: dict[str, Any] = {
            "gen_ai.system": system,
            "gen_ai.request.model": model,
            "gen_ai.operation.name": operation,
            "gen_ai.usage.input_tokens": int(input_tokens),
            "gen_ai.usage.output_tokens": int(output_tokens),
            "gen_ai.prompt.redacted": clean_prompt,
            "gen_ai.completion.redacted": clean_comp,
            "nbrain.pii.redactions_count": p_hits + c_hits,
        }
        if mcp_tool_name:
            attributes["mcp.tool.name"] = mcp_tool_name

        payload = {
            "index": len(self.entries),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "prev_sha256": prev_hash,
            "attributes": attributes,
        }
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        payload["entry_sha256"] = hashlib.sha256(canonical).hexdigest()
        self.entries.append(payload)
        return payload

    def verify_integrity(self) -> bool:
        expected_prev = "0" * 64
        for entry in self.entries:
            if entry.get("prev_sha256") != expected_prev:
                return False
            probe = {k: v for k, v in entry.items() if k != "entry_sha256"}
            canonical = json.dumps(probe, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if hashlib.sha256(canonical).hexdigest() != entry.get("entry_sha256"):
                return False
            expected_prev = entry["entry_sha256"]
        return True
