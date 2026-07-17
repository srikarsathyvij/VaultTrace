# VaultTrace

> AI-assisted detection of authenticated session hijacking using behavioural anomaly detection and explainable risk scoring.

VaultTrace is an early-stage cybersecurity prototype designed to detect **authenticated session hijacking** in online banking.

Unlike traditional login security, VaultTrace focuses on what happens **after authentication**. It combines behavioural anomaly detection with an explainable rule engine to identify suspicious authenticated sessions before high-value transactions are completed.

The current implementation is a local Python prototype intended for demonstration and experimentation. It is **not** a production security system.

---

# The Problem

Modern authentication methods such as passwords, OTPs and MFA protect the creation of an authenticated session.

However, attackers increasingly steal **already-authenticated session cookies or tokens** using infostealer malware or browser compromise.

Because the attacker reuses an already valid session, the bank often sees:

- successful authentication
- valid session token
- authenticated customer

Traditional login security has already done its job.

Detection therefore needs to observe behavioural changes throughout the session rather than relying solely on login events.

---

# Our Approach

VaultTrace combines two independent detection methods.

### Explainable Rule Engine

Detects observable security indicators such as:

- IP address changes
- ASN changes
- Country changes
- Device fingerprint changes
- TLS fingerprint changes
- Navigation timing anomalies
- New beneficiary creation
- Large transfer attempts
- Rapid transfer after beneficiary creation

Each indicator contributes a configurable number of points toward a transparent risk score.

---

### Machine Learning Pipeline

VaultTrace also includes an Isolation Forest anomaly detection pipeline.

Instead of using manually written rules alone, the model learns what **normal banking behaviour** looks like from historical session features.

The ML pipeline:

1. Generates synthetic banking sessions
2. Builds behavioural training datasets
3. Extracts numerical behavioural features
4. Trains an Isolation Forest
5. Produces anomaly scores
6. Combines ML output with explainable rules

The ML model is intended to **complement** deterministic rules rather than replace them.

---

# Architecture

```
                    Session Events
                          │
                          ▼
               Feature Engineering
                          │
          ┌───────────────┴───────────────┐
          ▼                               ▼
 Isolation Forest                 Rule Engine
          │                               │
          └───────────────┬───────────────┘
                          ▼
                  Hybrid Risk Score
                          ▼
              Explainable Recommendation
```

---

# Features

Current implementation includes:

- Synthetic banking session generator
- Synthetic ML training dataset generator
- Behavioural feature engineering
- Isolation Forest anomaly detection
- Explainable rule-based scoring
- Human-readable explanations
- Session risk scoring
- Risk classifications
- Command-line detector
- Unit tests

---

# Behavioural Signals

The current detector evaluates signals including:

- IP address change
- ASN change
- Country change
- Device fingerprint change
- TLS fingerprint change
- Navigation timing
- New beneficiary creation
- Maximum transfer amount
- Transfer to a newly created beneficiary
- Time between beneficiary creation and transfer
- Login hour deviation
- Transaction behaviour features

---

# Explainability

Unlike black-box fraud models, VaultTrace explains every decision.

Each session includes:

- triggered indicators
- anomaly score
- explainable rule score
- overall risk level
- recommended action

The system currently supports:

- NORMAL
- WATCH
- HIGH

Recommended actions include:

- ALLOW
- VERIFY
- HOLD
- TERMINATE

---

# Machine Learning

The prototype currently uses:

- Isolation Forest
- scikit-learn
- Pandas
- NumPy

Training is performed entirely on synthetic session-level behavioural data.

The trained model is stored locally for later inference.

---

# Synthetic Dataset

The repository currently contains two datasets.

### Session Events

Used by the explainable rule engine.

Contains synthetic banking events representing:

- normal sessions
- controlled authenticated session hijacking

---

### Training Dataset

Used for Isolation Forest training.

Contains behavioural session features extracted from synthetic banking activity.

The datasets are intended solely for demonstrating the pipeline and **should not be interpreted as production-quality fraud data.**

---

# Repository Structure

```
vaulttrace/

README.md

backend/
│
├── app/
│   ├── data/
│   │   ├── generate_sessions.py
│   │   └── generate_training_data.py
│   │
│   ├── detection/
│   │   ├── ml_features.py
│   │   ├── train_isolation_forest.py
│   │   ├── risk_engine.py
│   │   ├── feature_engineering.py
│   │   └── explanations.py
│   │
│   ├── config.py
│   ├── main.py
│   ├── schemas.py
│   └── services/
│       └── demo_service.py
│
├── models/
│   └── isolation_forest.joblib
│
├── requirements.txt
│
└── tests/
    └── test_risk_engine.py

data/
├── session_events.csv
├── training_sessions.csv
└── isolation_forest_results.csv
```

---

# Installation

From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
```

---

# Running the Project

Generate synthetic session events:

```powershell
cd backend
python -m app.data.generate_sessions
```

Generate ML training data:

```powershell
python app/data/generate_training_data.py
```

Train the Isolation Forest:

```powershell
python app/detection/train_isolation_forest.py
```

Run the explainable detector:

```powershell
python -m app.detection.risk_engine data/session_events.csv
```

Run tests:

```powershell
python -m unittest discover -s tests -v
```

---

# Current Status

Implemented

- Synthetic banking session generation
- Behavioural feature engineering
- Explainable rule engine
- Isolation Forest anomaly detection
- Hybrid risk scoring prototype
- Local command-line workflow

In Progress

- FastAPI backend
- REST endpoints
- React dashboard
- Session timeline visualisation
- Live event ingestion

---

# Limitations

Current limitations include:

- Entirely synthetic data
- Limited behavioural diversity
- No production telemetry
- Offline model training only
- No continuous learning
- No persistence layer
- No authentication service
- No deployment infrastructure
- No frontend integration yet

---

# Roadmap

Future work includes:

- Richer synthetic behavioural scenarios
- Hyperparameter tuning for Isolation Forest
- Hybrid scoring calibration
- Real-time inference API
- FastAPI backend
- React dashboard
- Session timeline visualisation
- Streaming event ingestion
- SIEM integration
- Transaction monitoring integration

---

# Disclaimer

VaultTrace is a research and hackathon prototype created for demonstrating authenticated session hijacking detection techniques.

It is **not intended for production deployment** and makes **no claims regarding real-world fraud detection accuracy**.
