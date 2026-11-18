from pathlib import Path
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR.parent / "dataset" / "urls.csv"
MODEL_PATH = BASE_DIR / "phishing_model.pkl"

data = pd.read_csv(DATA_PATH)
required = {"url", "label"}
if not required.issubset(data.columns):
    raise ValueError(f"Dataset must contain columns: {sorted(required)}")
if data["label"].nunique() < 2:
    raise ValueError("Training data must contain at least two classes.")

model = Pipeline([
    ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5))),
    ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
])
model.fit(data["url"].astype(str), data["label"])
joblib.dump(model, MODEL_PATH)
print(f"Model trained on {len(data)} rows and saved to {MODEL_PATH}")
print("Note: a larger, representative dataset and held-out evaluation are required before real-world use.")
