"""Standalone FastAPI Random Forest URL Classification Microservice.

Runs independently (default port 8001) and classifies submitted URLs into
'Benign' or 'Potentially Malicious' using static structural features only.
Never visits, resolves, or fetches submitted URLs.
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from feature_extractor import (
    FEATURE_NAMES,
    extract_url_features,
    features_to_vector,
    normalize_url_input,
)


BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = Path(os.getenv("ML_MODEL_PATH", str(BASE_DIR / "model" / "url_rf_model.joblib")))
METADATA_PATH = Path(os.getenv("ML_METADATA_PATH", str(BASE_DIR / "model" / "model_metadata.json")))

MODEL_STATE: Dict[str, Any] = {
    "loaded": False,
    "artifact": None,
    "metadata": None,
    "error": None,
}


def load_model_artifact() -> None:
    try:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(f"Model artifact not found at {MODEL_PATH}. Run train_model.py first.")
        artifact = joblib.load(MODEL_PATH)
        metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8")) if METADATA_PATH.exists() else {}
        MODEL_STATE["artifact"] = artifact
        MODEL_STATE["metadata"] = metadata
        MODEL_STATE["loaded"] = True
        MODEL_STATE["error"] = None
    except Exception as exc:
        MODEL_STATE["artifact"] = None
        MODEL_STATE["loaded"] = False
        MODEL_STATE["error"] = str(exc)


@asynccontextmanager
async def lifespan(_: FastAPI):
    load_model_artifact()
    yield


app = FastAPI(
    title="CyberSentinel ML URL Classifier",
    description="Standalone Random Forest Classifier for static URL structural analysis",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return normalize_url_input(value)


class PredictResponse(BaseModel):
    available: bool = True
    url: str
    classification: str
    probabilities: Dict[str, float]
    confidence: float
    model_version: str
    model_status: str
    features: Dict[str, int]
    explanation: str
    limitations: List[str]


def _build_explanation(classification: str, probs: Dict[str, float], features: Dict[str, int]) -> str:
    mal_pct = round(probs.get("Potentially Malicious", 0.0) * 100.0, 1)
    ben_pct = round(probs.get("Benign", 0.0) * 100.0, 1)
    signals: List[str] = []
    if features["is_https"] == 0:
        signals.append("non-HTTPS scheme")
    else:
        signals.append("HTTPS scheme")
    if features["has_ip_hostname"] == 1:
        signals.append("IP-address hostname")
    if features["has_at_symbol"] == 1:
        signals.append("'@' symbol present")
    if features["num_subdomains"] >= 2:
        signals.append(f"{features['num_subdomains']} subdomains")
    if features["num_hyphens"] >= 2:
        signals.append(f"{features['num_hyphens']} hyphens")
    if features["query_param_count"] > 0:
        signals.append(f"{features['query_param_count']} query parameter(s)")
    signals.append(f"URL length {features['url_length']}")

    return (
        f"Random Forest classified URL structure as {classification} "
        f"(Potentially Malicious: {mal_pct}%, Benign: {ben_pct}%) based on static lexical traits: "
        + ", ".join(signals)
        + "."
    )


@app.get("/health")
async def health() -> Dict[str, Any]:
    if not MODEL_STATE["loaded"]:
        load_model_artifact()
    metadata = MODEL_STATE.get("metadata") or {}
    dataset_meta = metadata.get("dataset") or {}
    sources_list = dataset_meta.get("sources") or []
    license_str = dataset_meta.get("license") or ", ".join(
        str(s.get("license")) for s in sources_list if s.get("license")
    ) or None
    return {
        "status": "healthy" if MODEL_STATE["loaded"] else "degraded",
        "service": "CyberSentinel ML URL Classifier",
        "model_loaded": MODEL_STATE["loaded"],
        "model_version": (MODEL_STATE["artifact"] or {}).get("model_version", "unknown"),
        "feature_names": FEATURE_NAMES,
        "evaluation_metrics": metadata.get("evaluation_metrics"),
        "dataset": {
            "name": dataset_meta.get("name"),
            "license": license_str,
            "sources": sources_list,
        },
        "error": MODEL_STATE["error"],
    }


@app.post("/predict", response_model=PredictResponse)
async def predict(request: PredictRequest) -> PredictResponse:
    if not MODEL_STATE["loaded"] or MODEL_STATE["artifact"] is None:
        load_model_artifact()
    if not MODEL_STATE["loaded"] or MODEL_STATE["artifact"] is None:
        raise HTTPException(
            status_code=503,
            detail=f"ML model unavailable: {MODEL_STATE['error'] or 'artifact not loaded'}",
        )

    artifact = MODEL_STATE["artifact"]
    model = artifact["model"]
    class_labels = artifact.get("class_labels", {0: "Benign", 1: "Potentially Malicious"})
    model_version = str(artifact.get("model_version", "1.0.0"))

    features = extract_url_features(request.url)
    vector = np.asarray([features_to_vector(features)], dtype=np.float32)

    proba_row = model.predict_proba(vector)[0]
    classes = list(model.classes_)
    probabilities: Dict[str, float] = {}
    for cls_idx, prob in zip(classes, proba_row):
        label_name = class_labels.get(int(cls_idx), str(cls_idx))
        probabilities[label_name] = round(float(prob), 4)

    pred_idx = int(classes[int(np.argmax(proba_row))])
    classification = class_labels.get(pred_idx, str(pred_idx))
    confidence = round(float(np.max(proba_row)), 4)

    return PredictResponse(
        available=True,
        url=request.url,
        classification=classification,
        probabilities=probabilities,
        confidence=confidence,
        model_version=model_version,
        model_status="ready",
        features=features,
        explanation=_build_explanation(classification, probabilities, features),
        limitations=[
            "Statistical prediction based on static URL lexical/structural features only — not a definitive security verdict and does not inspect live webpage content or detect active network attacks.",
            "Trained on combined public URL corpora: PhiUSIIL Phishing URL Dataset (CC BY 4.0) and ealvaradob/phishing-dataset (Apache-2.0); unseen legitimate URLs with atypical paths, URL shorteners, or compromised trusted domains may be misclassified.",
            "Kept independent from CyberSentinel's CVSS and evidence-based risk score and must not be treated as sole proof of safety or compromise.",
        ],
    )
