"""Train a Random Forest phishing URL classifier.

Usage:
    python -m src.train --data data/PhiUSIIL_Phishing_URL_Dataset.csv --out models/

The script derives features from each URL via ``feature_extractor`` (it does
NOT trust the pre-computed feature columns in PhiUSIIL) so training and
inference see an identical feature vector.
"""

from __future__ import annotations

import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import roc_curve, auc

import argparse
import json
import sys
import time
from pathlib import Path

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

from src.feature_extractor import FEATURE_NAMES, extract_features

MODEL_VERSION = "rf-v1"


def _find_columns(df: pd.DataFrame) -> tuple[str, str]:
    """Locate URL and label columns case-insensitively."""
    url_col = next(
        (c for c in df.columns if c.lower() in {"url", "urls"}), None
    )
    label_col = next(
        (c for c in df.columns if c.lower() in {"label", "class", "result"}),
        None,
    )
    if url_col is None or label_col is None:
        raise ValueError(
            f"Could not locate URL and label columns in CSV. "
            f"Found columns: {list(df.columns)}"
        )
    return url_col, label_col


def _build_feature_matrix(urls: list[str]) -> np.ndarray:
    rows = []
    for i, u in enumerate(urls):
        if i and i % 20000 == 0:
            print(f"  extracted {i}/{len(urls)}", flush=True)
        f = extract_features(str(u))
        rows.append([f[name] for name in FEATURE_NAMES])
    return np.asarray(rows, dtype=np.float64)

def generate_modern_visuals(y_test, y_pred, y_probs, out_path):
    import pandas as pd
    sns.set_theme(style="whitegrid")
    
    # --- 1. Precision, Recall, F1 Bar Chart ---
    # Create a dictionary of the metrics
    report = classification_report(y_test, y_pred, target_names=['Legit', 'Phishing'], output_dict=True)
    
    # Format the data for plotting
    data = []
    for label in ['Legit', 'Phishing']:
        for metric in ['precision', 'recall', 'f1-score']:
            data.append({
                'Class': label,
                'Metric': metric,
                'Score': report[label][metric]
            })
    df_metrics = pd.DataFrame(data)

    plt.figure(figsize=(10, 6))
    ax = sns.barplot(x='Class', y='Score', hue='Metric', data=df_metrics, palette='viridis')
    plt.ylim(0, 1.1)
    plt.title('Precision, Recall, and F1-Score per Class', fontsize=14)
    plt.legend(loc='lower center', ncol=3)
    
    # Save the Precision image
    plt.savefig(out_path / "modern_precision_metrics.png", dpi=300)
    plt.close()

    # --- 2. Confusion Matrix ---
    plt.figure(figsize=(7, 5))
    cm = confusion_matrix(y_test, y_pred)
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=['Legit', 'Phishing'], yticklabels=['Legit', 'Phishing'])
    plt.title('Confusion Matrix Heatmap')
    plt.savefig(out_path / "modern_confusion_matrix.png", dpi=300)
    plt.close()

    # --- 3. ROC Curve ---
    fpr, tpr, _ = roc_curve(y_test, y_probs)
    roc_auc = auc(fpr, tpr)
    plt.figure(figsize=(7, 6))
    plt.plot(fpr, tpr, color='darkorange', lw=3, label=f'ROC curve (AUC = {roc_auc:.4f})')
    plt.plot([0, 1], [0, 1], color='navy', linestyle='--')
    plt.title('Receiver Operating Characteristic (ROC)')
    plt.legend(loc="lower right")
    plt.savefig(out_path / "modern_roc_curve.png", dpi=300)
    plt.close()

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path,
                        help="Path to PhiUSIIL CSV")
    parser.add_argument("--out", required=True, type=Path,
                        help="Output directory for model + metrics")
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument(
        "--sample", type=int, default=None,
        help="Optional: train on a random sample of N rows (for quick runs)",
    )
    args = parser.parse_args()

    if not args.data.exists():
        print(f"ERROR: dataset not found: {args.data}", file=sys.stderr)
        print("See backend/README.md for download instructions.", file=sys.stderr)
        return 1

    args.out.mkdir(parents=True, exist_ok=True)

    print(f"Loading {args.data} ...")
    df = pd.read_csv(args.data)
    url_col, label_col = _find_columns(df)
    print(f"  rows={len(df)}  url_col={url_col!r}  label_col={label_col!r}")

    if args.sample and args.sample < len(df):
        df = df.sample(n=args.sample, random_state=args.random_state)
        print(f"  sampled down to {len(df)} rows")

    df = df.dropna(subset=[url_col, label_col]).reset_index(drop=True)

    # PhiUSIIL ships with label=1 meaning "legitimate".
    # Our convention: label=1 means phishing. Flip it.
    raw_labels = df[label_col].astype(int).to_numpy()
    y = 1 - raw_labels

    print("Extracting features ...")
    t0 = time.time()
    X = _build_feature_matrix(df[url_col].tolist())
    print(f"  feature matrix shape={X.shape}  took {time.time() - t0:.1f}s")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=args.test_size,
        stratify=y,
        random_state=args.random_state,
    )
    print(f"  train={len(X_train)}  test={len(X_test)}")

    print("Training Random Forest ...")
    t0 = time.time()
    model = RandomForestClassifier(
        n_estimators=args.n_estimators,
        max_depth=15,
        min_samples_leaf=5,
        n_jobs=-1,
        random_state=args.random_state,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)
    print(f"  training took {time.time() - t0:.1f}s")

    y_pred = model.predict(X_test)
    y_probs = model.predict_proba(X_test)[:, 1] 
    generate_modern_visuals(y_test, y_pred, y_probs, args.out)
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred).tolist()

    print("\n=== Evaluation ===")
    print(f"Accuracy : {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print(f"F1       : {f1:.4f}")
    print("\nClassification report:")
    print(classification_report(
        y_test, y_pred, target_names=["legit", "phishing"]
    ))
    print("Confusion matrix (rows=true, cols=pred):")
    print(cm)

    importances = sorted(
        zip(FEATURE_NAMES, model.feature_importances_.tolist()),
        key=lambda kv: kv[1],
        reverse=True,
    )
    print("\nTop 10 feature importances:")
    for name, imp in importances[:10]:
        print(f"  {name:28s} {imp:.4f}")

    # Persist artefacts.
    model_path = args.out / "rf_phishing_model.joblib"
    joblib.dump(
        {
            "model": model,
            "feature_names": FEATURE_NAMES,
            "model_version": MODEL_VERSION,
        },
        model_path,
    )
    print(f"\nSaved model -> {model_path}")

    metrics = {
        "model_version": MODEL_VERSION,
        "n_train": int(len(X_train)),
        "n_test": int(len(X_test)),
        "accuracy": float(acc),
        "precision": float(prec),
        "recall": float(rec),
        "f1": float(f1),
        "confusion_matrix": cm,
        "feature_importances": [
            {"name": n, "importance": float(i)} for n, i in importances
        ],
        "hyperparameters": {
            "n_estimators": args.n_estimators,
            "random_state": args.random_state,
            "test_size": args.test_size,
            "class_weight": "balanced",
        },
    }
    metrics_path = args.out / "metrics.json"
    metrics_path.write_text(json.dumps(metrics, indent=2))
    print(f"Saved metrics -> {metrics_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
