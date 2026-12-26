# CyberSentinel ML Service — Random Forest URL Classifier

Standalone Python microservice that classifies submitted URLs into **Benign** or **Potentially Malicious** using a trained `scikit-learn` Random Forest Classifier on static URL structural features.

> **Important Scope Note:** This service performs **URL-based statistical prediction only** without visiting, resolving, or opening submitted URLs. It is **not a definitive security verdict**, does **not** detect live network attacks or inspect webpage payloads, and its output is kept strictly separate from CyberSentinel's CVSS/evidence risk score.

---

## 1. Model Architecture

- **Algorithm:** `sklearn.ensemble.RandomForestClassifier` (`v1.1.0`)
- **Hyperparameters:** `n_estimators=150`, `max_depth=24`, `min_samples_leaf=2`, `class_weight="balanced"`, `random_state=42`
- **Target Classes:**
  - `0` → `Benign`
  - `1` → `Potentially Malicious`
- **Artifact Format:** Saved via `joblib` (`compress=3`) at `ml_service/model/url_rf_model.joblib` (`35.47 MB`) with reproducible metadata at `ml_service/model/model_metadata.json` (previous `v1.0.0` backed up under `ml_service/model/backup_v1/`).

---

## 2. Dataset Sources & Licences

Training combines two publicly available, openly licensed URL datasets (filtered to URLs with an explicit `http://` or `https://` scheme, balanced at up to `80,000` per source/class, and deduplicated before splitting):

1. **PhiUSIIL Phishing URL Dataset**
   - **Authors:** Arvind Prasad, Shalini Chandra
   - **Source:** UCI Machine Learning Repository (ID 967) / Mendeley Data (DOI: `10.17632/shwpxscxy2.2`)
   - **Archive URL:** `https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip`
   - **Licence:** Creative Commons Attribution 4.0 International (**CC BY 4.0**)
2. **Phishing URLs Dataset (`ealvaradob/phishing-dataset` — `urls.json`)**
   - **Source:** Hugging Face (`https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/urls.json`)
   - **Licence:** **Apache-2.0**

---

## 3. Feature Extraction (`feature_extractor.py`)

Both training (`train_model.py`) and live prediction (`app.py`) invoke the exact same `normalize_url_input()` and `extract_url_features()` functions with **zero network calls**:

- **Canonical Normalization:** Defaults bare domain/path inputs to `https://` (matching `backend/models.py` and `frontend/script.js`) and strips optional leading `www.` on domain hostnames so equivalent apex and `www.` URLs produce identical feature vectors.
- **13 Static Features (`FEATURE_NAMES`):** `url_length`, `hostname_length`, `path_length`, `num_dots`, `num_subdomains`, `num_hyphens`, `num_digits`, `num_special_chars`, `is_https`, `query_param_count`, `has_ip_hostname`, `has_at_symbol`, `path_depth`.

---

## 4. Training Procedure & Actual Evaluation Results (`v1.1.0`)

1. **Cleaning & Leakage Prevention:** Filtered to explicit `http://`/`https://` URLs, removed missing/invalid entries via `normalize_url_input()`, removed conflicting labels (`0`) and duplicate canonical URLs → **`279,675` unique URLs** across **`178,409` unique registered domains** (`122,257` Benign, `157,418` Potentially Malicious).
2. **Registered-Domain-Grouped Split:** `GroupShuffleSplit(test_size=0.20, random_state=42)` grouped by registered domain → **`221,676` train / `57,999` held-out test URLs** with **`0` registered domain overlap**.
3. **Imbalance Handling:** `class_weight="balanced"`.

### Observed Held-Out Test Metrics (`model_metadata.json`, `v1.1.0`)

| Metric | Observed Value |
| --- | --- |
| **Accuracy** | `0.9074` (`90.74%`) |
| **Precision** (`Potentially Malicious`) | `0.9214` (`92.14%`) |
| **Recall** (`Potentially Malicious`) | `0.9183` (`91.83%`) |
| **F1-score** (`Potentially Malicious`) | `0.9199` (`91.99%`) |
| **False-Positive Rate (FPR)** | `0.1075` (`10.75%`) |

**Confusion Matrix** (rows = actual `[Benign, Potentially Malicious]`, cols = predicted):
```text
[[21810,  2628],
 [ 2742, 30819]]
```

---

## 5. Installation & Running the ML Service

```powershell
cd CyberSentinel\ml_service
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Optional: re-train model
.\.venv\Scripts\python.exe train_model.py

# Start ML microservice on port 8001
.\.venv\Scripts\uvicorn.exe app:app --host 127.0.0.1 --port 8001
```

---

## 6. API Endpoints & Testing

### Health Check
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8001/health"
```

### Direct Prediction (`POST /predict`)
```powershell
$body = @{ url = "https://github.com" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8001/predict" -Method Post -ContentType "application/json" -Body $body
```

### Integrated Backend Route (`POST /api/ml/predict` on port `8000`)
The main CyberSentinel FastAPI backend (`127.0.0.1:8000`) forwards URL predictions to `ML_SERVICE_URL` (`http://127.0.0.1:8001`) via `httpx` and degrades gracefully if the ML service is unavailable.
