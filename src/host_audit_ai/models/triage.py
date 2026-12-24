"""Triage and LLM collaboration contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class LLMConfig(BaseModel):
    """Configuration options for local or hosted BYOM LLM inference."""

    model_config = ConfigDict(extra="forbid")

    model: str = (
        "ollama/hf.co/mradermacher/DeepSeek-V4-Pro-Qwen3.5-4B-UNCENSORED-heretic-GGUF:Q4_K_M"
    )
    base_url: str | None = "http://127.0.0.1:11434"
    api_key: str | None = None
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    stream: bool = False
    max_iter: int = Field(default=3, ge=1)
    allow_delegation: bool = False
    reasoning_effort: Literal["none", "low", "medium", "high"] | None = None

    @field_validator("model")
    @classmethod
    def validate_model_non_empty(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("LLM model must not be empty")
        return cleaned

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        return cleaned


class SanitizedQueryItem(BaseModel):
    """Sanitized query item for upstream vulnerability/advisory lookup."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    package_version: str
    os_distro: str
    kernel_version: str
    rule_id: str
    cwe_id: str | None = None


class VerifiedEvidence(BaseModel):
    """Active verification observation confirming or refuting finding reachability."""

    model_config = ConfigDict(extra="forbid")

    finding_fingerprint: str
    verified: bool
    live_observation: str
    confidence: Literal["high", "medium", "low"]


class AdvisoryMatch(BaseModel):
    """External vulnerability advisory match."""

    model_config = ConfigDict(extra="forbid")

    cve_id: str | None
    reference_url: str
    summary: str
    fixed_version: str | None = None


class RemediationArtifact(BaseModel):
    """Generated script or documentation artifact for vulnerability remediation."""

    model_config = ConfigDict(extra="forbid")

    filename: str
    language: Literal["bash", "python", "ansible", "markdown"]
    summary: str
    approved: bool = False
    sha256: str | None = None

    @field_validator("filename")
    @classmethod
    def validate_safe_filename(cls, v: str) -> str:
        cleaned = v.strip()
        if (
            not cleaned
            or "\x00" in cleaned
            or "/" in cleaned
            or "\\" in cleaned
            or ".." in cleaned
            or cleaned.startswith(".")
        ):
            raise ValueError(f"Unsafe remediation artifact filename: '{v}'")
        return cleaned


class VerifiedEvidenceBundle(BaseModel):
    """Structured Stage 1 output wrapping verified evidence observations."""

    model_config = ConfigDict(extra="forbid")

    items: list[VerifiedEvidence] = Field(default_factory=list)


class AdvisoryBundle(BaseModel):
    """Structured Stage 2 output wrapping sanitized advisory matches."""

    model_config = ConfigDict(extra="forbid")

    items: list[AdvisoryMatch] = Field(default_factory=list)


class Stage3Plan(BaseModel):
    """Structured Stage 3 synthesis output wrapping executive summary and artifact plans."""

    model_config = ConfigDict(extra="forbid")

    executive_summary: str
    artifacts: list[RemediationArtifact] = Field(default_factory=list)


class TriageReport(BaseModel):
    """Automated AI triage and correlation report."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0.0"
    run_id: str
    llm_model: str
    created_at: datetime
    executive_summary: str
    verified_evidence: list[VerifiedEvidence] = Field(default_factory=list)
    advisories: list[AdvisoryMatch] = Field(default_factory=list)
    artifacts: list[RemediationArtifact] = Field(default_factory=list)

    @field_validator("created_at")
    @classmethod
    def validate_utc(cls, v: datetime) -> datetime:
        """Enforce timezone awareness in UTC."""
        if v.tzinfo is None:
            raise ValueError("created_at must be a timezone-aware datetime")
        return v.astimezone(UTC)
