"""
Train and evaluate the OminiShield URL phishing detection model on real labelled URLs.
Outputs phishing_url_model.pkl and model_metrics.json with Precision, Recall, F1,
ROC-AUC, False Positive Rate, and inference latency metrics.
"""

from __future__ import annotations

import argparse
import json
import os
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

from .url_utils import FEATURE_NAMES, extract_url_features


def train_or_retrain_model(csv_path: str = "phishing_data.csv", retrain: bool = False) -> dict:
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isabs(csv_path):
        csv_path = os.path.join(base_dir, csv_path)
    model_path = os.path.join(base_dir, "phishing_url_model.pkl")
    metrics_path = os.path.join(base_dir, "model_metrics.json")

    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found: {csv_path}")

    df = pd.read_csv(csv_path).dropna(subset=["url", "label"]).drop_duplicates(subset=["url"])
    required_cols = {"url", "label"}
    if not required_cols.issubset(df.columns):
        raise ValueError(f"CSV missing required columns: {required_cols - set(df.columns)}")

    X = np.array(df["url"].apply(extract_url_features).tolist(), dtype=float)
    y = df["label"].astype(int).values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    base_rf = RandomForestClassifier(
        n_estimators=180,
        max_depth=16,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=1,
    )
    model = CalibratedClassifierCV(base_rf, method="isotonic", cv=5)
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = float(fp / max(1, fp + tn))

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1 = cross_val_score(base_rf, X, y, cv=cv, scoring="f1")

    # Measure inference latency (single URL feature extraction + predict_proba)
    sample_urls = df["url"].iloc[:100].tolist()
    t0 = time.perf_counter()
    for u in sample_urls:
        feats = [extract_url_features(u)]
        model.predict_proba(feats)
    elapsed_ms = ((time.perf_counter() - t0) / len(sample_urls)) * 1000.0

    metrics = {
        "dataset_size": int(len(df)),
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "benign_count": int((y == 0).sum()),
        "phishing_count": int((y == 1).sum()),
        "feature_count": len(FEATURE_NAMES),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "false_positive_rate": round(fpr, 4),
        "cv_f1_mean": round(float(cv_f1.mean()), 4),
        "cv_f1_std": round(float(cv_f1.std()), 4),
        "avg_inference_latency_ms": round(elapsed_ms, 3),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }

    joblib.dump(model, model_path)
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    print("\nModel Evaluation Report:\n")
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Phishing (1)"]))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))
    print("Metrics Summary:", json.dumps(metrics, indent=2))
    print(f"\nModel saved at: {model_path}")
    return metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train or retrain phishing detection model")
    parser.add_argument("--csv", type=str, default="phishing_data.csv", help="Path to CSV dataset")
    parser.add_argument("--retrain", action="store_true", help="Retrain model")
    args = parser.parse_args()
    train_or_retrain_model(csv_path=args.csv, retrain=args.retrain)
