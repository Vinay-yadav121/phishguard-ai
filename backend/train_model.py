
"""Train and evaluate an experimental phishing URL classifier.

Dataset format:
    url,label
    https://example.com,0
    http://suspicious-example.test/login,1

Labels:
    0 = benign
    1 = phishing

This model is experimental. It is not automatically used by main.py.
"""

from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json

import joblib
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import (
    train_test_split,
    StratifiedKFold,
    cross_val_score,
)
from sklearn.pipeline import Pipeline


# --------------------------------------------------
# 1. Project paths and configuration
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR.parent / "dataset" / "urls.csv"
MODEL_PATH = BASE_DIR / "phishing_model.pkl"
METRICS_PATH = BASE_DIR / "model_metrics.json"

MINIMUM_ROWS = 500
TEST_SIZE = 0.20
RANDOM_STATE = 42
CV_FOLDS = 5


# --------------------------------------------------
# 2. Validate and load dataset
# --------------------------------------------------

def load_dataset():
    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATA_PATH}"
        )

    df = pd.read_csv(DATA_PATH)

    required_columns = {"url", "label"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            "Dataset must contain url and label columns."
        )

    df = df[["url", "label"]].copy()

    df = df.dropna(subset=["url", "label"])

    df["url"] = df["url"].astype(str).str.strip()

    df = df[df["url"].str.len() > 5]

    # Labels must be numeric and must be 0 or 1.
    df["label"] = pd.to_numeric(
        df["label"], errors="coerce"
    )

    df = df.dropna(subset=["label"])

    if not df["label"].isin([0, 1]).all():
        raise ValueError(
            "Labels must contain only 0 (benign) "
            "or 1 (phishing)."
        )

    df["label"] = df["label"].astype(int)

    # Remove duplicate URLs.
    df["normalized_url"] = df["url"].str.lower()
    df = df.drop_duplicates(
        subset=["normalized_url"]
    )
    df = df.drop(columns=["normalized_url"])

    if len(df) < MINIMUM_ROWS:
        raise ValueError(
            f"Training stopped: need at least "
            f"{MINIMUM_ROWS} unique labelled URLs. "
            f"Found only {len(df)}."
        )

    if df["label"].nunique() != 2:
        raise ValueError(
            "Both benign and phishing classes are required."
        )

    class_counts = df["label"].value_counts()

    X = df["url"]
    y = df["label"]

    return X, y, class_counts


# --------------------------------------------------
# 3. Build ML pipeline
# --------------------------------------------------

def build_model():

    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char",
                ngram_range=(3, 5),
                min_df=2,
                max_features=250000,
                sublinear_tf=True,
            ),
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=1500,
                class_weight="balanced",
                random_state=RANDOM_STATE,
            ),
        ),
    ])


# --------------------------------------------------
# 4. Train and evaluate model
# --------------------------------------------------

def main():

    print("Loading phishing URL dataset...")

    X, y, class_counts = load_dataset()

    print(f"Total URLs: {len(X)}")
    print(f"Benign URLs: {class_counts.get(0, 0)}")
    print(f"Phishing URLs: {class_counts.get(1, 0)}")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    minimum_training_class = y_train.value_counts().min()

    if minimum_training_class < CV_FOLDS:
        raise ValueError(
            "Not enough examples per class for "
            f"{CV_FOLDS}-fold cross-validation."
        )

    model = build_model()

    print("\nRunning stratified cross-validation...")

    cv = StratifiedKFold(
        n_splits=CV_FOLDS,
        shuffle=True,
        random_state=RANDOM_STATE,
    )

    cv_scores = cross_val_score(
        model,
        X_train,
        y_train,
        cv=cv,
        scoring="f1_macro",
        n_jobs=-1,
    )

    print(
        "Cross-validation macro F1:",
        cv_scores.round(4).tolist(),
    )

    print(
        "Mean cross-validation macro F1:",
        round(float(cv_scores.mean()), 4),
    )

    print("\nTraining final model...")

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    metrics = {
        "accuracy": float(
            accuracy_score(y_test, predictions)
        ),
        "precision": float(
            precision_score(
                y_test, predictions,
                zero_division=0
            )
        ),
        "recall": float(
            recall_score(
                y_test, predictions,
                zero_division=0
            )
        ),
        "f1_score": float(
            f1_score(
                y_test, predictions,
                zero_division=0
            )
        ),
        "confusion_matrix": confusion_matrix(
            y_test, predictions
        ).tolist(),
        "classification_report": classification_report(
            y_test,
            predictions,
            target_names=["Benign", "Phishing"],
            output_dict=True,
            zero_division=0,
        ),
        "cross_validation_macro_f1": float(
            cv_scores.mean()
        ),
        "dataset_rows": int(len(X)),
        "training_rows": int(len(X_train)),
        "testing_rows": int(len(X_test)),
        "class_distribution": {
            "benign": int(class_counts.get(0, 0)),
            "phishing": int(class_counts.get(1, 0)),
        },
        "dataset_sha256": hashlib.sha256(
            DATA_PATH.read_bytes()
        ).hexdigest(),
        "random_state": RANDOM_STATE,
        "trained_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "model_type": "TF-IDF + Logistic Regression",
        "status": "experimental",
    }

    print("\nTest results:")
    print(f"Accuracy: {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall: {metrics['recall']:.4f}")
    print(f"F1 score: {metrics['f1_score']:.4f}")

    print("\nConfusion matrix:")
    print(metrics["confusion_matrix"])

    # Save the model and its evaluation metadata.
    joblib.dump(model, MODEL_PATH)

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=4),
        encoding="utf-8",
    )

    print(f"\nModel saved to: {MODEL_PATH}")
    print(f"Metrics saved to: {METRICS_PATH}")


if __name__ == "__main__":
    main()
