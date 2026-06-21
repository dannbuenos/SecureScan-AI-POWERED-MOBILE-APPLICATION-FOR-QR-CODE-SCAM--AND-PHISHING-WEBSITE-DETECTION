"""Pydantic request and response schemas for the phishing API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["safe", "low", "medium", "high"]


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048,
                     description="The raw URL extracted from the QR code.")


class PredictResponse(BaseModel):
    url: str
    is_phishing: bool
    confidence: float = Field(..., ge=0.0, le=1.0,
                              description="Probability that the URL is phishing.")
    risk_level: RiskLevel
    flagged_features: list[str] = Field(
        default_factory=list,
        description="Names of the features that most pushed the prediction "
                    "toward phishing (top 3).",
    )


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    model_loaded: bool
    model_version: str
