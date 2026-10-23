"""Train an educational text baseline; this is not production ransomware detection."""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "powershell_training.csv"
MODEL_PATH = ROOT / "models" / "powershell_baseline.joblib"
REPORT_PATH = ROOT / "models" / "evaluation_report.json"


def main() -> None:
    data = pd.read_csv(DATASET)
    if not {"command", "label"}.issubset(data.columns):
        raise ValueError("Dataset must contain command,label columns")
    if data["label"].nunique() < 2 or data["label"].value_counts().min() < 2:
        raise ValueError("Need at least two examples per class")
    x_train, x_test, y_train, y_test = train_test_split(
        data["command"].astype(str), data["label"].astype(str),
        test_size=0.25, random_state=42, stratify=data["label"],
    )
    model = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=1, sublinear_tf=True)),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
    ])
    model.fit(x_train, y_train)
    predictions = model.predict(x_test)
    report = classification_report(y_test, predictions, output_dict=True, zero_division=0)
    report["confusion_matrix_labels"] = sorted(data["label"].unique().tolist())
    report["confusion_matrix"] = confusion_matrix(y_test, predictions, labels=report["confusion_matrix_labels"]).tolist()
    report["dataset_rows"] = int(len(data))
    report["train_rows"] = int(len(x_train))
    report["test_rows"] = int(len(x_test))
    report["dataset_note"] = "Small synthetic educational dataset; metrics are illustrative and not representative of real-world performance."
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"model_path": str(MODEL_PATH), "report_path": str(REPORT_PATH), "evaluation": report}, indent=2))


if __name__ == "__main__":
    main()
