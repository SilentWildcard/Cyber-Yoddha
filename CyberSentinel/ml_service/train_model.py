"""Training and evaluation pipeline for the CyberSentinel Random Forest URL classifier.

Datasets Combined (Publicly Available, Openly Licensed):
  1. PhiUSIIL Phishing URL Dataset
     - Source: UCI Machine Learning Repository (ID 967) / Mendeley Data (DOI: 10.17632/shwpxscxy2.2)
     - Authors: Arvind Prasad, Shalini Chandra
     - License: Creative Commons Attribution 4.0 International (CC BY 4.0)
     - Note: In PhiUSIIL, label == 1 -> Benign, label == 0 -> Potentially Malicious
  2. Phishing URLs Dataset (ealvaradob/phishing-dataset - urls.json)
     - Source: Hugging Face (`ealvaradob/phishing-dataset`, aggregating ISCX-URL2016, PhishTank, JPCERT, etc.)
     - License: Apache License 2.0
     - Note: label == 0 -> Benign, label == 1 -> Potentially Malicious

Combining both datasets balances modern HTTPS root URLs (PhiUSIIL) with benign URLs
containing multi-segment paths (ealvaradob) so the classifier does not overfit on
single-dataset scheme or homepage artifacts.

All features are extracted strictly from URL strings using feature_extractor.py
(identical to live inference) with zero network access or webpage fetching.
"""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import httpx
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from feature_extractor import FEATURE_NAMES, extract_url_features, features_to_vector, normalize_url_input


PHIUSIIL_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
EALVARADOB_URL = "https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/urls.json"
MODEL_VERSION = "1.0.0"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "model"
PHIUSIIL_ZIP = DATA_DIR / "phiusiil.zip"
EALVARADOB_JSON = DATA_DIR / "ealvaradob_urls.json"
MODEL_PATH = MODEL_DIR / "url_rf_model.joblib"
METADATA_PATH = MODEL_DIR / "model_metadata.json"

CLASS_LABELS = {0: "Benign", 1: "Potentially Malicious"}
MAX_ROWS_PER_SOURCE_CLASS = 80000


def ensure_datasets_downloaded() -> Tuple[Path, Path]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not PHIUSIIL_ZIP.exists():
        print(f"Downloading PhiUSIIL dataset from {PHIUSIIL_URL} ...")
        r = httpx.get(PHIUSIIL_URL, follow_redirects=True, timeout=120.0)
        r.raise_for_status()
        PHIUSIIL_ZIP.write_bytes(r.content)
    if not EALVARADOB_JSON.exists():
        print(f"Downloading ealvaradob/phishing-dataset from {EALVARADOB_URL} ...")
        r = httpx.get(EALVARADOB_URL, follow_redirects=True, timeout=180.0)
        r.raise_for_status()
        EALVARADOB_JSON.write_bytes(r.content)
    return PHIUSIIL_ZIP, EALVARADOB_JSON


def _clean_source_df(urls: pd.Series, targets: pd.Series, source_name: str) -> pd.DataFrame:
    df = pd.DataFrame({"raw_url": urls, "target": targets}).dropna(subset=["raw_url", "target"]).copy()
    df["raw_url"] = df["raw_url"].astype(str).str.strip()
    df = df[df["raw_url"] != ""]
    df = df[df["target"].isin([0, 1])].copy()

    norm_list: List[str] = []
    valid_idx: List[int] = []
    for idx, val in zip(df.index, df["raw_url"]):
        try:
            norm_list.append(normalize_url_input(val))
            valid_idx.append(idx)
        except ValueError:
            continue

    cleaned = df.loc[valid_idx].copy()
    cleaned["normalized_url"] = norm_list
    cleaned["target"] = cleaned["target"].astype(int)
    cleaned["source"] = source_name

    # Deterministic balanced subsample per source/class so neither dataset dominates
    parts = []
    for cls_val in (0, 1):
        sub = cleaned[cleaned["target"] == cls_val]
        if len(sub) > MAX_ROWS_PER_SOURCE_CLASS:
            sub = sub.sample(n=MAX_ROWS_PER_SOURCE_CLASS, random_state=42)
        parts.append(sub)
    return pd.concat(parts, ignore_index=True)


def load_and_clean_datasets(phi_zip: Path, ealv_json: Path) -> Tuple[pd.DataFrame, Dict[str, int]]:
    with zipfile.ZipFile(phi_zip) as zf:
        csv_members = [name for name in zf.namelist() if name.lower().endswith(".csv")]
        with zf.open(csv_members[0]) as fh:
            phi_raw = pd.read_csv(fh, usecols=["URL", "label"])
    phi_targets = phi_raw["label"].map({1: 0, 0: 1})
    phi_clean = _clean_source_df(phi_raw["URL"], phi_targets, "PhiUSIIL")

    ealv_raw = pd.read_json(ealv_json)
    ealv_clean = _clean_source_df(ealv_raw["text"], ealv_raw["label"], "ealvaradob")

    combined = pd.concat([phi_clean, ealv_clean], ignore_index=True)
    raw_combined_rows = int(len(phi_raw) + len(ealv_raw))
    after_valid_rows = int(len(combined))

    # Prevent data leakage: remove conflicting labels and deduplicate normalized URLs
    label_nunique = combined.groupby("normalized_url")["target"].nunique()
    conflicting_urls = set(label_nunique[label_nunique > 1].index)
    if conflicting_urls:
        combined = combined[~combined["normalized_url"].isin(conflicting_urls)]
    combined = combined.drop_duplicates(subset=["normalized_url"], keep="first").reset_index(drop=True)

    stats = {
        "raw_total_rows": raw_combined_rows,
        "after_source_sampling_and_validation": after_valid_rows,
        "conflicting_urls_removed": len(conflicting_urls),
        "after_deduplication": int(len(combined)),
        "benign_count": int((combined["target"] == 0).sum()),
        "malicious_count": int((combined["target"] == 1).sum()),
    }
    return combined, stats


def build_feature_matrix(urls: pd.Series) -> np.ndarray:
    vectors = [features_to_vector(extract_url_features(u)) for u in urls]
    return np.asarray(vectors, dtype=np.float32)


def train_and_evaluate() -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    phi_zip, ealv_json = ensure_datasets_downloaded()
    df, cleaning_stats = load_and_clean_datasets(phi_zip, ealv_json)
    print("Dataset cleaning summary:", json.dumps(cleaning_stats, indent=2))

    # Stratified split on unique deduplicated URLs BEFORE feature extraction (no leakage)
    train_df, test_df = train_test_split(
        df,
        test_size=0.20,
        random_state=42,
        stratify=df["target"],
    )

    print(f"Extracting URL features for {len(train_df):,} train and {len(test_df):,} test URLs...")
    X_train = build_feature_matrix(train_df["normalized_url"])
    y_train = train_df["target"].to_numpy(dtype=np.int64)

    X_test = build_feature_matrix(test_df["normalized_url"])
    y_test = test_df["target"].to_numpy(dtype=np.int64)

    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=24,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    print("Training RandomForestClassifier...")
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    accuracy = float(accuracy_score(y_test, y_pred))
    precision = float(precision_score(y_test, y_pred, pos_label=1))
    recall = float(recall_score(y_test, y_pred, pos_label=1))
    f1 = float(f1_score(y_test, y_pred, pos_label=1))
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist()
    report_text = classification_report(
        y_test,
        y_pred,
        target_names=[CLASS_LABELS[0], CLASS_LABELS[1]],
        digits=4,
    )

    print("\nHeld-out Test Evaluation (20% stratified split):")
    print(f"  Accuracy : {accuracy:.4f}")
    print(f"  Precision: {precision:.4f} (Potentially Malicious)")
    print(f"  Recall   : {recall:.4f} (Potentially Malicious)")
    print(f"  F1-score : {f1:.4f} (Potentially Malicious)")
    print(f"  Confusion Matrix [rows=actual (Benign, Malicious), cols=predicted]: {cm}")
    print("\nClassification Report:\n" + report_text)

    feature_importances = {
        name: round(float(imp), 4)
        for name, imp in sorted(
            zip(FEATURE_NAMES, clf.feature_importances_),
            key=lambda x: x[1],
            reverse=True,
        )
    }

    artifact = {
        "model": clf,
        "feature_names": FEATURE_NAMES,
        "class_labels": CLASS_LABELS,
        "model_version": MODEL_VERSION,
    }
    joblib.dump(artifact, MODEL_PATH, compress=3)
    model_size_mb = round(MODEL_PATH.stat().st_size / (1024 * 1024), 2)

    metadata = {
        "model_name": "RandomForestClassifier (Scikit-learn)",
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "dataset": {
            "name": "PhiUSIIL (UCI 967, CC BY 4.0) + ealvaradob/phishing-dataset (Apache-2.0)",
            "sources": [
                {
                    "name": "PhiUSIIL Phishing URL Dataset",
                    "url": PHIUSIIL_URL,
                    "license": "CC BY 4.0",
                },
                {
                    "name": "ealvaradob/phishing-dataset (urls.json)",
                    "url": EALVARADOB_URL,
                    "license": "Apache-2.0",
                },
            ],
            **cleaning_stats,
            "train_samples": int(len(train_df)),
            "test_samples": int(len(test_df)),
        },
        "hyperparameters": {
            "n_estimators": 150,
            "max_depth": 24,
            "min_samples_leaf": 2,
            "class_weight": "balanced",
            "random_state": 42,
        },
        "feature_names": FEATURE_NAMES,
        "feature_importances": feature_importances,
        "evaluation_metrics": {
            "positive_class": "Potentially Malicious",
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "confusion_matrix": {
                "labels": ["Benign", "Potentially Malicious"],
                "matrix": cm,
            },
        },
        "artifact_path": str(MODEL_PATH.name),
        "artifact_size_mb": model_size_mb,
    }
    METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Saved model ({model_size_mb} MB) to {MODEL_PATH}")
    print(f"Saved metadata to {METADATA_PATH}")


if __name__ == "__main__":
    train_and_evaluate()
