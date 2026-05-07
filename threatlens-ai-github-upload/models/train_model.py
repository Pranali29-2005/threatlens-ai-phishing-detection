import json
from pathlib import Path
import sys

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, precision_score, recall_score
from sklearn.model_selection import train_test_split

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT_DIR))

from config import DATASET_PATH, METRICS_PATH, MODEL_PATH
from utils.feature_extractor import extract_features, feature_names


LABEL_MAP = {
    "safe": 0,
    "legitimate": 0,
    "benign": 0,
    "good": 0,
    "0": 0,
    0: 0,
    "phishing": 1,
    "malicious": 1,
    "bad": 1,
    "1": 1,
    1: 1,
}


def find_dataset():
    csv_files = list((ROOT_DIR / "datasets").glob("*.csv"))
    return csv_files[0] if csv_files else DATASET_PATH


def detect_columns(df):
    columns = {column.lower(): column for column in df.columns}
    url_col = columns.get("url") or columns.get("urls") or columns.get("link")
    label_col = columns.get("label") or columns.get("type") or columns.get("status") or columns.get("class")
    if not url_col or not label_col:
        raise ValueError("Dataset must include URL and label columns.")
    return url_col, label_col


def normalize_label(value):
    key = str(value).strip().lower()
    if key not in LABEL_MAP:
        raise ValueError(f"Unsupported label value: {value}")
    return LABEL_MAP[key]


def load_and_preprocess(dataset_path):
    df = pd.read_csv(dataset_path)
    url_col, label_col = detect_columns(df)
    df = df[[url_col, label_col]].dropna()
    df["target"] = df[label_col].apply(normalize_label)

    features = df[url_col].apply(extract_features).apply(pd.Series)
    labels = df["target"]
    return features[feature_names()], labels


def train():
    dataset_path = find_dataset()
    X, y = load_and_preprocess(dataset_path)
    stratify = y if y.nunique() > 1 and y.value_counts().min() >= 2 else None
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=stratify,
    )

    model = RandomForestClassifier(
        n_estimators=180,
        max_depth=12,
        min_samples_split=2,
        random_state=42,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    metrics = {
        "dataset": str(dataset_path),
        "samples": int(len(X)),
        "accuracy": round(accuracy_score(y_test, predictions), 4),
        "precision": round(precision_score(y_test, predictions, zero_division=0), 4),
        "recall": round(recall_score(y_test, predictions, zero_division=0), 4),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "features": feature_names(),
    }

    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    print(json.dumps(train(), indent=2))

