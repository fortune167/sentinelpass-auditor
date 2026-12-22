"""Validated API schemas for SentinelPass."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AuditRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    password: str = Field(max_length=128)


class PatternFinding(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    code: str
    label: str
    detail: str


class Recommendation(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    priority: Literal["high", "medium", "low"]
    title: str
    detail: str


class AuditResponse(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    score: int = Field(ge=0, le=4)
    strength: Literal["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    entropy_bits: float = Field(ge=0)
    length: int = Field(ge=0, le=128)
    crack_time_offline: str
    crack_time_online: str
    character_sets: list[str]
    patterns: list[PatternFinding]
    breached: bool | None
    breach_count: int | None
    breach_status: Literal["checked", "unavailable", "skipped"]
    recommendations: list[Recommendation]
