# Optional ML baseline

Run from the backend directory after installing requirements:

```powershell
python -m ml.train_model
```

This trains a character n-gram TF-IDF + logistic regression text classifier on a small **synthetic** CSV included for reproducibility. It saves `models/powershell_baseline.joblib` and `models/evaluation_report.json`. The API's `POST /api/ml/analyze` endpoint is available only after the model artifact exists.

Do not interpret this tiny dataset or its test metrics as validated ransomware detection. Real use requires a representative, legally sourced and carefully labeled dataset, leakage-resistant splits (preferably by host/campaign/time), calibration, false-positive analysis, drift monitoring, and independent validation. The ML result is advisory and does not execute commands or trigger containment.
