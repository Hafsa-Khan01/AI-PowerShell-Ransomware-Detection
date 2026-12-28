import json
import os

os.environ["SENTINELPS_API_TOKEN"] = "test-token"

from fastapi.testclient import TestClient
from app import main
from ml import train_model

client = TestClient(main.app)
AUTH = {"Authorization": "Bearer test-token"}


def test_synthetic_ml_baseline_trains_and_writes_evaluation_artifacts(tmp_path, monkeypatch):
    model_path = tmp_path / "powershell_baseline.joblib"
    report_path = tmp_path / "evaluation_report.json"
    monkeypatch.setattr(train_model, "MODEL_PATH", model_path)
    monkeypatch.setattr(train_model, "REPORT_PATH", report_path)
    monkeypatch.setattr(main, "MODEL_PATH", model_path)

    train_model.main()

    assert model_path.is_file()
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["dataset_rows"] > 0
    assert report["train_rows"] > 0
    assert report["test_rows"] > 0
    assert "synthetic educational dataset" in report["dataset_note"]

    response = client.post(
        "/api/ml/analyze",
        headers=AUTH,
        json={"command": "Get-Service"},
    )
    assert response.status_code == 200
    result = response.json()
    assert result["prediction"] in {"benign", "suspicious"}
    assert result["model_confidence"] is not None
    assert result["confidence_is_calibrated"] is False
    assert result["command_executed"] is False
