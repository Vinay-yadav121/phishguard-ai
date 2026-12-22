
"""Evaluate URL classification using registrable-domain-separated data.

This is an evaluation-only script. It does not overwrite the trained model
or the existing model_metrics.json file.
"""

import json
import ipaddress
from urllib.parse import urlparse
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd
import tldextract

from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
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

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR.parent / "dataset" / "urls.csv"
OUTPUT_PATH = BASE_DIR / "domain_evaluation_metrics.json"

RANDOM_STATE = 42
TEST_SIZE = 0.20

# Avoid downloading or updating the Public Suffix List at runtime.
# Use the package's locally bundled suffix data.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())


def get_registrable_domain(url):
    value = str(url).strip()

    if "://" not in value:
        value = "https://" + value

    parsed = urlparse(value)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError(f"Could not identify hostname: {url}")

    hostname = hostname.lower().rstrip(".")

    # IP addresses do not have registrable domains.
    # Group by the exact IP address instead.
    try:
        ip = ipaddress.ip_address(hostname)
        return f"ip:{ip.compressed}"
    except ValueError:
        pass

    # Group subdomains under their registrable domain.
    extracted = extract_domain(hostname)
    domain = extracted.top_domain_under_public_suffix

    if domain:
        return domain.lower()

    # Handle hostnames without a recognized public suffix.
    return f"host:{hostname}"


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


def main():
    print("Loading prepared dataset...")

    if not DATA_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATA_PATH}")

    df = pd.read_csv(DATA_PATH)

    if not {"url", "label"}.issubset(df.columns):
        raise ValueError("Dataset must contain url and label columns.")

    df = df.dropna(subset=["url", "label"]).copy()
    df["url"] = df["url"].astype(str).str.strip()
    df["label"] = pd.to_numeric(df["label"], errors="raise").astype(int)

    if not set(df["label"].unique()).issubset({0, 1}):
        raise ValueError("Labels must be 0 (benign) or 1 (phishing).")

    df = df[df["url"].str.len() > 5]
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    if df["label"].nunique() != 2:
        raise ValueError("Both classes must be present.")

    print(f"Total URLs: {len(df)}")
    print("\nExtracting registrable domains...")

    df["domain"] = df["url"].apply(get_registrable_domain)

    print(f"Unique registrable domains: {df['domain'].nunique()}")

    # GroupShuffleSplit ensures that a registrable domain cannot occur
    # in both the training and test partitions.
    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
    )

    train_idx, test_idx = next(
        splitter.split(df["url"], df["label"], groups=df["domain"])
    )

    train_df = df.iloc[train_idx]
    test_df = df.iloc[test_idx]

    train_domains = set(train_df["domain"])
    test_domains = set(test_df["domain"])
    overlap = train_domains.intersection(test_domains)

    print("\nDOMAIN SPLIT CHECK")
    print("------------------")
    print(f"Training URLs: {len(train_df)}")
    print(f"Testing URLs: {len(test_df)}")
    print(f"Training domains: {len(train_domains)}")
    print(f"Testing domains: {len(test_domains)}")
    print(f"Domains shared across splits: {len(overlap)}")

    if overlap:
        raise RuntimeError("Domain leakage detected. Evaluation stopped.")

    if train_df["label"].nunique() != 2 or test_df["label"].nunique() != 2:
        raise RuntimeError(
            "One split does not contain both classes. "
            "A valid two-class evaluation cannot be reported."
        )

    print("\nTraining model on training domains only...")
    model = build_model()

    model.fit(train_df["url"], train_df["label"])

    predictions = model.predict(test_df["url"])
    actual = test_df["label"]

    metrics = {
        "evaluation_type": "registrable-domain-separated holdout",
        "status": "experimental",
        "accuracy": accuracy_score(actual, predictions),
        "precision": precision_score(actual, predictions, zero_division=0),
        "recall": recall_score(actual, predictions, zero_division=0),
        "f1_score": f1_score(actual, predictions, zero_division=0),
        "confusion_matrix": confusion_matrix(
            actual, predictions, labels=[0, 1]
        ).tolist(),
        "classification_report": classification_report(
            actual,
            predictions,
            labels=[0, 1],
            target_names=["Benign", "Phishing"],
            output_dict=True,
            zero_division=0,
        ),
        "dataset_rows": len(df),
        "training_rows": len(train_df),
        "testing_rows": len(test_df),
        "training_domains": len(train_domains),
        "testing_domains": len(test_domains),
        "shared_domains": len(overlap),
        "random_state": RANDOM_STATE,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    OUTPUT_PATH.write_text(
        json.dumps(metrics, indent=4),
        encoding="utf-8",
    )

    print("\nDOMAIN-SEPARATED TEST RESULTS")
    print("-----------------------------")
    print(f"Accuracy: {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall: {metrics['recall']:.4f}")
    print(f"F1 score: {metrics['f1_score']:.4f}")
    print("\nConfusion matrix:")
    print(metrics["confusion_matrix"])

    print("\nClassification report:")
    print(classification_report(
        actual,
        predictions,
        labels=[0, 1],
        target_names=["Benign", "Phishing"],
        zero_division=0,
    ))

    print(f"\nMetrics saved to: {OUTPUT_PATH}")
    print("\nExisting model and random-split metrics were not modified.")


if __name__ == "__main__":
    main()
