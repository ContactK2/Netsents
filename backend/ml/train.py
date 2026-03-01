"""
Train the NetSentinel ML ensemble on CICIDS2017 data.

Usage (inside Docker or venv):
    python -m ml.train --data /data/cicids2017/ --output /data/models/

The ensemble combines:
  - RandomForestClassifier  (supervised, multi-class)
  - IsolationForest         (unsupervised anomaly, catches zero-day)

Final saved artefacts:
  ensemble_model.joblib  — dict with keys: rf, iso, scaler, label_encoder
"""

from __future__ import annotations

import argparse
import glob
import logging
import os
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from ml.features import (
    FEATURE_COLUMNS,
    clean_dataset,
    extract_features,
    normalise_columns,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

BENIGN_LABEL = "BENIGN"
RANDOM_STATE = 42


def load_cicids2017(data_dir: str) -> pd.DataFrame:
    """Load all CSV files from data_dir into a single DataFrame."""
    pattern = os.path.join(data_dir, "**/*.csv")
    files = glob.glob(pattern, recursive=True)
    if not files:
        pattern = os.path.join(data_dir, "*.csv")
        files = glob.glob(pattern)
    if not files:
        log.error("No CSV files found in %s", data_dir)
        sys.exit(1)

    log.info("Found %d CSV file(s): %s", len(files), files)
    dfs = []
    for f in files:
        log.info("Loading %s ...", f)
        chunk = pd.read_csv(f, low_memory=False)
        dfs.append(chunk)
    return pd.concat(dfs, ignore_index=True)


def prepare(df: pd.DataFrame):
    """Normalise, clean, extract features and encode labels."""
    df = normalise_columns(df)

    # Detect label column
    label_col = None
    for candidate in [" Label", "Label", "label"]:
        if candidate in df.columns:
            label_col = candidate
            break
    if label_col is None:
        raise ValueError("Could not find 'Label' column in dataset")

    labels_raw = df[label_col].str.strip()
    df = clean_dataset(df)
    labels_raw = labels_raw.loc[df.index]

    X = extract_features(df)

    # Encode labels
    le = LabelEncoder()
    y = le.fit_transform(labels_raw)

    log.info("Classes: %s", list(le.classes_))
    log.info("Label distribution:\n%s", labels_raw.value_counts())

    return X, y, le


def train(data_dir: str, output_dir: str) -> None:
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    # ── Load data ────────────────────────────────────────────────────────────
    raw = load_cicids2017(data_dir)
    X, y, le = prepare(raw)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_STATE, stratify=y
    )

    # ── Scale ────────────────────────────────────────────────────────────────
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # ── Random Forest (supervised) ───────────────────────────────────────────
    log.info("Training RandomForestClassifier ...")
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        n_jobs=-1,
        random_state=RANDOM_STATE,
        class_weight="balanced",
    )
    rf.fit(X_train_scaled, y_train)

    y_pred = rf.predict(X_test_scaled)
    macro_f1 = f1_score(y_test, y_pred, average="macro")
    log.info("RF macro-F1: %.4f", macro_f1)
    log.info("\n%s", classification_report(y_test, y_pred, target_names=le.classes_))

    # ── Isolation Forest (unsupervised anomaly) ──────────────────────────────
    log.info("Training IsolationForest ...")
    benign_idx = np.where(y_train == le.transform([BENIGN_LABEL])[0])[0]
    X_benign = X_train_scaled[benign_idx]
    iso = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    iso.fit(X_benign)

    # ── Save ensemble ────────────────────────────────────────────────────────
    model_path = os.path.join(output_dir, "ensemble_model.joblib")
    bundle = {
        "rf": rf,
        "iso": iso,
        "scaler": scaler,
        "label_encoder": le,
        "feature_columns": FEATURE_COLUMNS,
        "macro_f1": macro_f1,
    }
    joblib.dump(bundle, model_path)
    log.info("Model saved → %s  (macro-F1=%.4f)", model_path, macro_f1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train NetSentinel ML ensemble")
    parser.add_argument("--data", default="/data/cicids2017/", help="Path to CICIDS2017 CSVs")
    parser.add_argument("--output", default="/data/models/", help="Directory to save model")
    args = parser.parse_args()
    train(args.data, args.output)
