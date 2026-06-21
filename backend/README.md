# Phishing URL Detector — Backend

FastAPI service that serves a Random Forest classifier trained on the
[PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset).
The Flutter app (`fyp_draft`) POSTs a URL to `/predict` after scanning a QR code
and receives a risk verdict.

## 1. Setup

From `backend/`:

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

## 2. Download the dataset

1. Go to the UCI page: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
2. Download the ZIP and extract `PhiUSIIL_Phishing_URL_Dataset.csv`.
3. Place it at `backend/data/PhiUSIIL_Phishing_URL_Dataset.csv`.

The CSV has ~235k rows with a `URL` column and a `label` column
(`1 = legitimate, 0 = phishing`). Our training script normalises the label so
`1 = phishing` and ignores the pre-computed feature columns — features are
re-derived from the raw URL by `feature_extractor.py`, so training and
inference use identical code.

## 3. Train the model

```bash
python -m src.train --data data/PhiUSIIL_Phishing_URL_Dataset.csv --out models/
```

Produces:
- `models/rf_phishing_model.joblib` — the trained classifier
- `models/metrics.json` — accuracy, precision, recall, F1, confusion matrix,
  top 10 feature importances

## 4. Run the API

```bash
uvicorn src.main:app --host 0.0.0.0 --port 8000 --reload
```

`--host 0.0.0.0` is required so a phone on the same Wi-Fi can reach the API
via the laptop's LAN IP (find it with `ipconfig` on Windows or `ifconfig` on
macOS/Linux).

### Endpoints

`GET /health`
```json
{ "status": "ok", "model_loaded": true, "model_version": "rf-v1" }
```

`POST /predict`
```bash
curl -X POST http://localhost:8000/predict ^
  -H "Content-Type: application/json" ^
  -d "{\"url\":\"http://paypa1-login.verify-account.tk/signin\"}"
```
```json
{
  "url": "http://paypa1-login.verify-account.tk/signin",
  "is_phishing": true,
  "confidence": 0.93,
  "risk_level": "high",
  "flagged_features": ["suspicious_tld", "suspicious_keyword_count", "num_hyphens"]
}
```

Risk level buckets: `confidence >= 0.8` high, `>= 0.5` medium, `>= 0.3` low,
otherwise safe.

## 5. Tests

```bash
pytest tests/
```

## Project layout

```
backend/
├── data/            dataset (gitignored)
├── models/          trained artefacts (gitignored)
├── src/
│   ├── feature_extractor.py  URL -> 20 lexical features
│   ├── train.py              training CLI
│   ├── schemas.py            Pydantic request/response
│   └── main.py               FastAPI app
├── tests/
│   └── test_feature_extractor.py
└── requirements.txt
```
