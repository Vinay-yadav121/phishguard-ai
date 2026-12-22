import ipaddress
from pathlib import Path
from urllib.parse import urlparse
import hashlib
import json

import pandas as pd


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent

SOURCE_FILE = PROJECT_DIR / "dataset" / "legitphish_original.csv"
OUTPUT_FILE = PROJECT_DIR / "dataset" / "urls.csv"
REPORT_FILE = PROJECT_DIR / "dataset" / "cleaning_report.json"


# --------------------------------------------------
# URL VALIDATION
# --------------------------------------------------


def normalize_and_validate_url(value):
    """
    Validate HTTP/HTTPS URLs.
    Add https:// when a URL has no scheme.
    Reject invalid URLs and unsupported schemes.
    """

    try:
        value = str(value).strip()

        if not value or any(c.isspace() for c in value):
            return None

        # Reject explicitly unsupported schemes.
        if "://" in value:
            if not value.lower().startswith(("http://", "https://")):
                return None
            candidate = value
        else:
            # Dataset URLs often omit their scheme.
            candidate = "https://" + value

        parsed = urlparse(candidate)

        if parsed.scheme not in {"http", "https"}:
            return None

        hostname = parsed.hostname

        if not hostname:
            return None

        # Require a domain name or IP address.
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            if "." not in hostname:
                return None

        # Validate the port if provided.
        _ = parsed.port

        return candidate

    except (ValueError, TypeError):
        return None



# --------------------------------------------------
# DATASET PREPARATION
# --------------------------------------------------

def main():

    if not SOURCE_FILE.exists():
        raise FileNotFoundError(
            f"Original dataset not found: {SOURCE_FILE}"
        )

    print("Reading original dataset...")

    df = pd.read_csv(SOURCE_FILE)

    required_columns = {"URL", "ClassLabel"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            f"Dataset must contain columns: {required_columns}"
        )

    original_rows = len(df)

    print(f"Original rows: {original_rows}")

    # --------------------------------------------------
    # REMOVE MISSING VALUES
    # --------------------------------------------------

    missing_rows = int(
        df[["URL", "ClassLabel"]].isna().any(axis=1).sum()
    )

    df = df.dropna(
        subset=["URL", "ClassLabel"]
    ).copy()

    df["URL"] = df["URL"].astype(str).str.strip()

    # Remove empty URLs.
    empty_mask = df["URL"].str.len() == 0
    empty_urls_removed = int(empty_mask.sum())

    df = df[~empty_mask].copy()

    # --------------------------------------------------
    # VALIDATE LABELS
    # --------------------------------------------------

    df["ClassLabel"] = pd.to_numeric(
        df["ClassLabel"],
        errors="raise"
    )

    valid_labels = {0, 1}

    if not set(df["ClassLabel"].unique()).issubset(valid_labels):
        raise ValueError(
            "Unexpected ClassLabel values found. "
            "Only 0 and 1 are allowed."
        )
  # --------------------------------------------------
    # VALIDATE AND NORMALIZE URLS
    # --------------------------------------------------

    print("Validating and normalizing URLs...")

    df["normalized_valid_url"] = df["URL"].apply(
        normalize_and_validate_url
    )

    invalid_mask = df["normalized_valid_url"].isna()

    invalid_urls_removed = int(invalid_mask.sum())

    df = df[~invalid_mask].copy()

    # Store normalized URLs, including the added scheme.
    df["URL"] = df["normalized_valid_url"]

    df.drop(
        columns=["normalized_valid_url"],
        inplace=True
    )

    # --------------------------------------------------
    # CHECK CONFLICTING LABELS
    # --------------------------------------------------

    df["normalized_url"] = df["URL"].str.lower()

    conflicts = (
        df.groupby("normalized_url")["ClassLabel"].nunique() > 1
    )

    if conflicts.any():
        raise ValueError(
            f"Found {int(conflicts.sum())} URLs "
            "with conflicting labels."
        )


    # --------------------------------------------------
    # REMOVE DUPLICATES
    # --------------------------------------------------

    before_deduplication = len(df)

    df = df.drop_duplicates(
        subset=["normalized_url"],
        keep="first"
    ).copy()

    duplicates_removed = before_deduplication - len(df)

    # --------------------------------------------------
    # MAP LEGITPHISH LABELS
    # --------------------------------------------------

    # Original LegitPhish labels:
    # 0 = Phishing
    # 1 = Legitimate
    #
    # PhishGuard labels:
    # 0 = Benign
    # 1 = Phishing

    df["label"] = df["ClassLabel"].map({
        0: 1,
        1: 0
    })

    df["label"] = df["label"].astype(int)

    # --------------------------------------------------
    # PREPARE FINAL DATASET
    # --------------------------------------------------

    prepared = df[["URL", "label"]].rename(
        columns={"URL": "url"}
    )

    if prepared.empty:
        raise ValueError(
            "No valid URLs remain after dataset cleaning."
        )

    if prepared["label"].nunique() != 2:
        raise ValueError(
            "Prepared dataset must contain both classes."
        )

    # Save prepared dataset.
    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    prepared.to_csv(
        OUTPUT_FILE,
        index=False
    )

    # --------------------------------------------------
    # DATASET STATISTICS
    # --------------------------------------------------

    distribution = {
        str(int(label)): int(count)
        for label, count in (
            prepared["label"].value_counts().items()
        )
    }

    # Calculate SHA-256 hash of prepared dataset.
    dataset_hash = hashlib.sha256(
        OUTPUT_FILE.read_bytes()
    ).hexdigest()

    # --------------------------------------------------
    # CLEANING REPORT
    # --------------------------------------------------

    report = {
        "source_file": SOURCE_FILE.name,
        "original_rows": original_rows,
        "missing_rows_removed": missing_rows,
        "empty_urls_removed": empty_urls_removed,
        "invalid_urls_removed": invalid_urls_removed,
        "duplicates_removed": duplicates_removed,
        "final_rows": len(prepared),
        "class_distribution": distribution,
        "label_mapping": {
            "0": "Benign / legitimate",
            "1": "Phishing"
        },
        "dataset_sha256": dataset_hash,
        "output_file": str(OUTPUT_FILE)
    }

    REPORT_FILE.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    # --------------------------------------------------
    # DISPLAY RESULTS
    # --------------------------------------------------

    print("\n" + "=" * 45)
    print("DATASET PREPARATION COMPLETED")
    print("=" * 45)

    print(f"Original rows:          {original_rows}")
    print(f"Missing rows removed:   {missing_rows}")
    print(f"Empty URLs removed:     {empty_urls_removed}")
    print(f"Invalid URLs removed:   {invalid_urls_removed}")
    print(f"Duplicates removed:     {duplicates_removed}")
    print(f"Final rows:             {len(prepared)}")

    print("\nClass distribution:")

    print(
        prepared["label"]
        .value_counts()
        .sort_index()
        .rename(index={
            0: "Benign",
            1: "Phishing"
        })
    )

    print(f"\nDataset SHA-256: {dataset_hash}")
    print(f"\nPrepared dataset: {OUTPUT_FILE}")
    print(f"Cleaning report:  {REPORT_FILE}")


if __name__ == "__main__":
    main()
