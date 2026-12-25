# CyberSentinel ML Service — Random Forest URL Classifier

Standalone Python microservice that classifies submitted URLs into **Benign** or **Potentially Malicious** using a trained `scikit-learn` Random Forest Classifier on static URL structural features.

> **Important Scope Note:** This service performs **URL-based statistical classification only** without visiting, resolving, or opening submitted URLs. It does **not** detect live network attacks or inspect webpage payloads, and its output is kept separate from CyberSentinel's CVSS/evidence risk score.

---

## 1. Model Architecture

- **Algorithm:** `sklearn.ensemble.RandomForestClassifier`
- **Hyperparameters:** `n_estimators=150`, `max_depth=24`, `min_samples_leaf=2`, `class_weight="balanced"`, `random_state=42`
- **Target Classes:**
  - `0` → `Benign`
  - `1` → `Potentially Malicious`
- **Artifact Format:** Saved via `joblib` (`compress=3`) at `ml_service/model/url_rf_model.joblib` (`41.12 MB`) with reproducible metadata at `ml_service/model/model_metadata.json`.

---

## 2. Dataset Sources & Licences

To avoid single-dataset homepage or scheme overfitting, training combines two publicly available, openly licensed URL datasets using balanced sampling (`max 80,000` per source/class) and full deduplication before splitting:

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

Both training (`train_model.py`) and live prediction (`app.py`) invoke the exact same `extract_url_features()` function with **zero network calls**:

| Feature | Description |
| --- | --- |
| `url_length` | Total character length of normalized URL |
| `hostname_length` | Character length of parsed hostname |
| `path_length` | Character length of URL path |
| `num_dots` | Count of `.` characters in URL |
| `num_subdomains` | Leading hostname labels beyond registered domain + TLD |
| `num_hyphens` | Count of `-` characters in URL |
| `num_digits` | Count of numeric digits in URL |
| `num_special_chars` | Count of non-alphanumeric characters |
| `is_https` | `1` if `https://`, `0` if `http://` |
| `query_param_count` | Number of parsed query string parameters |
| `has_ip_hostname` | `1` if hostname is an IPv4/IPv6 literal, else `0` |
| `has_at_symbol` | `1` if `@` appears in URL, else `0` |
| `path_depth` | Number of non-empty path segments |

---

## 4. Training Procedure & Actual Evaluation Results

1. **Cleaning & Leakage Prevention:** Dropped missing values, filtered invalid URLs via `normalize_url_input()`, harmonized class labels (`0` Benign, `1` Potentially Malicious), sampled up to `80,000` per source/class (`320,000` rows), removed conflicting labels (`0`) and duplicate normalized URLs → **`318,862` unique URLs** (`159,638` Benign, `159,224` Potentially Malicious).
2. **Stratified Split:** `80%` train (`255,089` URLs) / `20%` held-out test (`63,773` URLs), `stratify=y`, `random_state=42`.
3. **Imbalance Handling:** `class_weight="balanced"`.

### Observed Held-Out Test Metrics (`model_metadata.json`)

| Metric | Observed Value |
| --- | --- |
| **Accuracy** | `0.9270` (`92.70%`) |
| **Precision** (`Potentially Malicious`) | `0.9441` (`94.41%`) |
| **Recall** (`Potentially Malicious`) | `0.9076` (`90.76%`) |
| **F1-score** (`Potentially Malicious`) | `0.9255` (`92.55%`) |

**Confusion Matrix** (rows = actual `[Benign, Potentially Malicious]`, cols = predicted):
```text
[[30216,  1712],
 [ 2943, 28902]]
```

---

## 5. Installation & Running the ML Service

```powershell
cd CyberSentinel\ml_service
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Optional: re-download datasets and re-train model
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
$body = @{ url = "https://www.nist.gov/cyberframework" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8001/predict" -Method Post -ContentType "application/json" -Body $body
```

### Integrated Backend Route (`POST /api/ml/predict` on port `8000`)
The main CyberSentinel FastAPI backend (`127.0.0.1:8000`) forwards URL predictions to `ML_SERVICE_URL` (`http://127.0.0.1:8001`) via `httpx` and degrades gracefully if the ML service is unavailable.
