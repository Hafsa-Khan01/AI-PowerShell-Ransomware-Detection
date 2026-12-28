import json

from ml import train_model


def test_synthetic_ml_baseline_trains_and_writes_evaluation_artifacts(tmp_path, monkeypatch):
    model_path = tmp_path / "powershell_baseline.joblib"
    report_path = tmp_path / "evaluation_report.json"
    monkeypatch.setattr(train_model, "MODEL_PATH", model_path)
    monkeypatch.setattr(train_model, "REPORT_PATH", report_path)

    train_model.main()

    assert model_path.is_file()
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["dataset_rows"] > 0
    assert report["train_rows"] > 0
    assert report["test_rows"] > 0
    assert "synthetic educational dataset" in report["dataset_note"]
