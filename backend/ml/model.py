"""
Model loader and inference module.

Exposes a singleton EnsembleModel that is loaded once at startup and
used for all /predict calls.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Dict, Optional

import joblib
import numpy as np

from ml.features import flow_dict_to_features

log = logging.getLogger(__name__)

MODEL_PATH = os.getenv("MODEL_PATH", "/data/models/ensemble_model.joblib")

# Anomaly score threshold from IsolationForest (negative = anomalous)
ISO_THRESHOLD = -0.1

# RF confidence threshold below which we escalate to agent
LOW_CONFIDENCE_THRESHOLD = 0.6


@dataclass
class PredictionResult:
    label: str           # e.g. "BENIGN", "DoS Hulk", "PortScan"
    is_attack: bool
    confidence: float    # RF max class probability
    anomaly_score: float # IsolationForest decision_function score
    is_anomaly: bool     # True if iso score < ISO_THRESHOLD
    top_features: Dict[str, float]


class EnsembleModel:
    """Wraps the RF + IsolationForest ensemble loaded from disk."""

    def __init__(self, model_path: str = MODEL_PATH):
        self._path = model_path
        self._bundle: Optional[Dict] = None
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self._path):
            log.warning("Model not found at %s — predictions will return placeholder", self._path)
            return
        log.info("Loading model from %s", self._path)
        self._bundle = joblib.load(self._path)
        log.info(
            "Model loaded. Classes: %s | Training macro-F1: %.4f",
            list(self._bundle["label_encoder"].classes_),
            self._bundle.get("macro_f1", 0.0),
        )

    def is_loaded(self) -> bool:
        return self._bundle is not None

    def predict(self, flow: Dict) -> PredictionResult:
        if not self.is_loaded():
            return self._placeholder(flow)

        bundle = self._bundle
        rf = bundle["rf"]
        iso = bundle["iso"]
        scaler = bundle["scaler"]
        le = bundle["label_encoder"]
        feat_cols = bundle["feature_columns"]

        X = flow_dict_to_features(flow)
        X_scaled = scaler.transform(X)

        # RF prediction
        proba = rf.predict_proba(X_scaled)[0]
        class_idx = int(np.argmax(proba))
        label = le.inverse_transform([class_idx])[0]
        confidence = float(proba[class_idx])

        # IsolationForest anomaly score
        anomaly_score = float(iso.decision_function(X_scaled)[0])
        is_anomaly = anomaly_score < ISO_THRESHOLD

        # Feature importance for top-5 contributing features
        importances = rf.feature_importances_
        top_idx = np.argsort(importances)[-5:][::-1]
        top_features = {feat_cols[i]: float(importances[i]) for i in top_idx}

        return PredictionResult(
            label=label,
            is_attack=(label != "BENIGN"),
            confidence=confidence,
            anomaly_score=anomaly_score,
            is_anomaly=is_anomaly,
            top_features=top_features,
        )

    @staticmethod
    def _placeholder(flow: Dict) -> PredictionResult:
        """Return a safe default when the model file is missing."""
        return PredictionResult(
            label="UNKNOWN",
            is_attack=False,
            confidence=0.0,
            anomaly_score=0.0,
            is_anomaly=False,
            top_features={},
        )


# Module-level singleton — imported by main.py and tools.py
_model_instance: Optional[EnsembleModel] = None


def get_model() -> EnsembleModel:
    global _model_instance
    if _model_instance is None:
        _model_instance = EnsembleModel()
    return _model_instance
