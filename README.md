<div align="center">

# AI-Based Web Application Firewall (WAF)

### A Hybrid Intrusion Detection and Prevention System Using Regex Signatures and XGBoost

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi)
![XGBoost](https://img.shields.io/badge/ML-XGBoost-orange)
![Security](https://img.shields.io/badge/Domain-Web%20Application%20Security-red)

**A hybrid Web Application Firewall that combines a three-tier regular-expression engine with an XGBoost classifier to detect malicious HTTP requests.**

[Repository](https://github.com/Md-Sakib-Rahman/WAF-Ai-based-Web-Application-Firewall-) · [Report](#project-report) · [Features](#key-features) · [Evaluation](#performance-evaluation)

</div>

---

## Overview

Traditional Web Application Firewalls (WAFs) commonly depend on predefined signatures and regular expressions. Although these rules can identify known attack patterns quickly, they may fail to detect unfamiliar or obfuscated payloads.

This project implements a **hybrid AI-based WAF** that combines:

- **A three-tier regex signature engine** for fast, rule-based inspection.
- **An XGBoost machine-learning classifier** for evaluating suspicious or ambiguous requests.
- **An asynchronous review mechanism** that scores requests passed by the synchronous regex path and can block repeat offenders.
- **A FastAPI web application and command-line demonstration** for interacting with and testing the system.

The goal is to balance detection capability, precision, and request-processing speed while making the system's decisions auditable.

## Key Features

- **Three-tier regex detection:** 61 rules divided into high-, medium-, and low-confidence rulebooks.
- **Machine-learning detection:** XGBoost trained using character-level TF-IDF features and engineered statistical features.
- **Multiple attack categories:** SQL injection, cross-site scripting (XSS), path traversal, command injection, file inclusion, server-side template injection, and HTTP response splitting.
- **Payload preprocessing:** Recursive URL decoding (up to five passes) and lowercasing before detection.
- **Configurable decision policy:** Strict (fail-closed) and permissive (fail-open) handling for ambiguous ML scores.
- **Detect-then-block:** Asynchronous inspection of regex-passed requests and in-memory IP blocking for subsequent requests from detected repeat offenders.
- **Audit logging:** SQLite-based recording of request details, verdicts, detection sources, and model scores.
- **Two interfaces:** A guided CLI demonstration and a FastAPI dashboard with API endpoints.

## System Architecture

The WAF processes incoming HTTP requests through a layered decision pipeline:

1. **IP blocklist check:** Requests from previously blocked IP addresses are blocked immediately.
2. **Preprocessing:** The request is decoded and normalized.
3. **Rulebook A — high confidence:** A match results in an immediate block.
4. **Rulebooks B and C — medium/low confidence:** A match triggers synchronous XGBoost scoring.
5. **No regex match:** The request is passed through the synchronous path and queued for asynchronous ML review.
6. **Asynchronous review:** If a passed request is later classified as confidently malicious, its source IP is added to the in-memory blocklist. Subsequent requests from that IP are blocked.
7. **Logging:** The system records verdicts and relevant detection information in SQLite.

### Regex confidence tiers

| Rulebook | Rules | Purpose | Action |
|---|---:|---|---|
| Rulebook A | 24 | High-confidence signatures | Block immediately |
| Rulebook B | 21 | Medium-confidence indicators | Send to XGBoost |
| Rulebook C | 16 | Low-confidence indicators | Send to XGBoost |
| **Total** | **61** | | |

### Machine-learning model

The ML engine uses an XGBoost model with a **50,008-dimensional feature vector**, consisting of:

- **50,000 TF-IDF features:** Character n-grams of length 3–5.
- **8 engineered numeric features:** Request length, Shannon entropy, special-character ratio, SQL injection keyword count, XSS keyword count, command injection keyword count, path-traversal keyword count, and digit ratio.
- A fitted `StandardScaler` is used for the engineered numeric features.

The model was trained using the native XGBoost training API with a `QuantileDMatrix`.

### Decision policies

For ambiguous XGBoost scores (strictly between 0.05 and 0.95), the system supports two policies:

- **Strict / fail-closed:** Blocks ambiguous requests.
- **Permissive / fail-open:** Passes ambiguous requests and flags them for review.

## Datasets

The project repository/project dataset list includes the following datasets:

1. **CSIC 2010 HTTP Dataset**
2. **CICIDS2017**
3. **CIC-IDS2018**
4. **ECML/PKDD HTTP Dataset**
5. **Kaggle HTTP Attack Dataset**

The project report's documented model-training and evaluation pipeline specifically uses the following three datasets:

| Dataset | Role in the reported evaluation | Purpose |
|---|---|---|
| [SR-BH 2020](https://doi.org/10.7910/DVN/OGOIXX) | Training and in-distribution testing | Real HTTP traffic used to train and evaluate the model on held-out data |
| CSIC 2010 HTTP Dataset | Cross-dataset evaluation | Tests generalization to HTTP traffic from a different source |
| [FuzzDB](https://github.com/fuzzdb-project/fuzzdb) | Obfuscation and robustness evaluation | Tests detection against known payloads and deliberately mutated variants |

**Evaluation note:** The performance figures reported below are from the SR-BH 2020 held-out test set and the FuzzDB evaluation described in the project report. The additional dataset names above are listed as project datasets; they should not be interpreted as having contributed to those particular reported metrics unless their evaluation results are separately documented.

### Obfuscation techniques

FuzzDB payloads were tested in their original form and after applying five mutation techniques:

- Case swapping
- URL encoding
- Double URL encoding
- Comment insertion
- Whitespace substitution

### Unified dataset format

The datasets were converted into a common schema containing:

- `request_text` — HTTP request content.
- `label_binary` — `1` for malicious and `0` for benign.
- `label_multiclass` — attack category or benign.
- `source_dataset` — original dataset name.
- `role` — training or evaluation role.

## Performance Evaluation

The following results are taken from the project report. They are measured results, not production deployment guarantees.

### Recovered XGBoost model — in-distribution test

The model was independently retrained and validated after identifying a file-overwrite issue in the original training notebook.

| Metric | Original benchmark | Recovered model |
|---|---:|---:|
| F1-score | 0.9791 | **0.9792** |
| Precision | 0.9960 | 0.9956 |
| Recall | 0.9627 | 0.9633 |

### Regex layer — attack detection

| Dataset | Attack catch rate |
|---|---:|
| SR-BH 2020 held-out test | 66.04% |
| FuzzDB payload set | 85.12% |

On the SR-BH benign test traffic, Rulebook A flagged 10 rows (approximately 0.014%). Manual inspection found that these rows contained genuine path-traversal payloads that were incorrectly labelled as benign in the source dataset.

### Full pipeline vs. ML model alone

| Metric | Full hybrid pipeline | ML model alone |
|---|---:|---:|
| F1-score | 0.7793 | **0.9792** |
| Precision | **0.9996** | 0.9956 |
| Recall | 0.6386 | **0.9633** |
| Throughput | **2,489 requests/sec** | 750 requests/sec |
| Average latency | **0.402 ms** | 1.333 ms |

**Important trade-off:** The hybrid pipeline improves measured throughput and precision, but its synchronous recall is lower because requests that do not match a regex rule are passed without synchronous ML scoring. The asynchronous review and repeat-offender blocking mechanism is designed to mitigate this limitation for sustained attacks. A first malicious request from a previously unseen IP may still pass.

The latency and throughput measurements were taken single-threaded on development hardware. They should not be interpreted as production load-test results.

## Technology Stack

- **Language:** Python
- **Machine Learning:** XGBoost, scikit-learn
- **Text Features:** TF-IDF character n-grams
- **Data Processing:** Pandas, NumPy, SciPy
- **Backend:** FastAPI, Uvicorn, Pydantic
- **Database / Logging:** SQLite
- **Testing:** HTTPX (for FastAPI TestClient-based testing, if required)

## Repository Structure

```text
WAF-Ai-based-Web-Application-Firewall-/
│
├── app/                  # FastAPI application and web dashboard
├── database/             # SQLite logging components
├── datasets/             # Dataset and evaluation files
├── models/               # Machine-learning model artifacts
├── scripts/              # Evaluation and supporting scripts
├── security/             # Regex engine, rulebooks, ML engine and WAF pipeline
│
├── demo_cli.py           # Command-line demonstration
├── test_attacks.py       # Attack testing
├── test_score.py         # Model scoring tests
├── requirements.txt      # Python dependencies
├── docker-compose.yml    # Docker Compose configuration
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Md-Sakib-Rahman/WAF-Ai-based-Web-Application-Firewall-.git
cd WAF-Ai-based-Web-Application-Firewall-
```

### 2. Create and activate a virtual environment

**Windows**

```bash
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Activate the environment and run the web application

**Linux / macOS**

```bash
source venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload
```

**Windows**

```bash
venv\\Scripts\\activate
uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload
```

Then open:

```text
http://127.0.0.1:8080
```

> **Note:** The application requires the project's expected model artifacts and supporting data files to be available at their configured paths. If they are not present in your local clone, obtain or generate them according to the project setup before running the application.

## Usage

### Command-line demonstration

Run the guided demonstration:

```bash
python demo_cli.py
```

The CLI demonstrates the regex layer, ML scoring, combined decision pipeline, detect-then-block behaviour, and logging.

### API endpoints

The FastAPI application exposes the following endpoints:

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/check` | Inspect an HTTP request using the WAF pipeline |
| `GET` | `/api/logs` | Retrieve logged request decisions |
| `GET` | `/api/stats` | Retrieve WAF statistics |
| `GET` | `/api/blocked-ips` | View currently blocked IP addresses |

Interactive API documentation may be available at:

```text
http://127.0.0.1:8080/docs
```

### Testing the Regex Rulebooks

Use the following command to evaluate the three-tier regex rulebooks against the SR-BH 2020 held-out test dataset:

```bash
python3 scripts/evaluate_regex.py \
    --combined datasets/srbh_test.csv \
    --text-col request_text \
    --label-col label_binary \
    --attack-label 1 \
    --url-decode
```

### Regex Evaluation Results

**Attack detection — 57,393 malicious requests**

| Result | Requests | Rate |
|---|---:|---:|
| Overall caught by any rulebook | 37,902 | **66.04%** |
| Rulebook A — BLOCK | 6,282 | 10.95% |
| Rulebook B — UNCERTAIN_B | 20,588 | 35.87% |
| Rulebook C — UNCERTAIN_C | 11,032 | 19.22% |
| Missed — PASS | 19,491 | 33.96% |

**Benign traffic — 72,923 requests**

| Result | Requests | Rate |
|---|---:|---:|
| Rulebook A — BLOCK | 10 | 0.01% |
| Rulebook B — UNCERTAIN_B | 466 | 0.64% |
| Rulebook C — UNCERTAIN_C | 1,763 | 2.42% |
| Correctly passed — CLEAN | 70,684 | 96.93% |

**Note on the Rulebook A warning:** The evaluation script reports 10 benign-labelled requests flagged by Rulebook A. As documented in the project report, manual inspection found that all 10 contained genuine nested path-traversal payloads (including attempts targeting `boot.ini`) and were incorrectly labelled as benign in the source dataset. The project therefore documented these as dataset labelling errors and retained the high-confidence rule rather than demoting it solely to accommodate those mislabeled samples. This is an evidence-based investigation of the warning, not a claim that the raw script output was zero.

Make sure `datasets/srbh_test.csv` is available at the specified path before running the evaluation.

## Engineering Challenges

A key part of the project involved validating the implementation and investigating unexpected results.

- **Model file-overwrite bug:** Two notebook cells saved different XGBoost models to the same filename. The intended model was retrained and independently validated against the held-out dataset.
- **Memory limitations:** Retraining initially failed due to memory pressure. Releasing intermediate objects and using the native XGBoost API with `QuantileDMatrix` resolved the issue.
- **Dataset labelling noise:** Some benign-labelled samples contained genuine attack payloads. These cases were investigated and documented rather than silently treated as ordinary false positives.

## Limitations and Future Work

This repository demonstrates a working minimum viable product (MVP), not a production-hardened WAF. The report identifies the following areas for future development:

- A more complete logging and retention infrastructure.
- A human review queue for uncertain requests.
- A golden regression test gate before deploying retrained models.
- Automated, versioned model retraining.
- Shadow deployment for candidate models.
- Automated regex rule suggestions with human approval.
- Model drift monitoring and a monitoring dashboard.
- Persistent, multi-process-safe IP blocklisting (for example, Redis-backed).
- Real alerting and notification integration.
- Improved detection for missed SQL injection patterns.
- Header validation and rate-/session-based detection for attacks that cannot be identified from request payload text alone.

## Project Report

This project was completed as part of the **Computer Security Lab (CSE-4744)** course at the **Department of Computer Science and Engineering, International Islamic University Chittagong (IIUC)**, Spring 2026.

The project report documents the dataset pipeline, architecture, implementation, debugging process, evaluation methodology, measured results, limitations, and future work.

## Contributors

- **Md Sakib Rahman**
- **Md. Saimul Hoque Sawon**
- **Intiser Farhat Bin Islam**
- **Md. Fahim Bin Ferdous**

**Course Instructor:** Mohammod Sazid Zaman Khan, Assistant Professor, Department of CSE, IIUC.

## References

1. Sureda Riera et al. (2022). [SR-BH 2020 Multi-label Dataset — Harvard Dataverse](https://doi.org/10.7910/DVN/OGOIXX).
2. Information Security Institute, Spanish National Research Council. CSIC 2010 HTTP Dataset.
3. [FuzzDB — Attack Payload Library](https://github.com/fuzzdb-project/fuzzdb).
4. [XGBoost Documentation](https://xgboost.readthedocs.io/).
5. [scikit-learn Documentation](https://scikit-learn.org/).
6. [FastAPI Documentation](https://fastapi.tiangolo.com/).

---

<div align="center">

**Built as an academic project on AI-driven web application security.**

</div>
