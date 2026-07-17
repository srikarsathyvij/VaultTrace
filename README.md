# VaultTrace

VaultTrace is an early-stage prototype for detecting possible authenticated
session hijacking. Its current implementation analyzes a sequence of events
within each session and produces a deterministic, explainable risk decision.

## Problem statement

Login controls such as passwords and multi-factor authentication protect the
creation of an authenticated session. If an attacker steals an already-issued
session cookie or token, however, the attacker may reuse that authenticated
session without submitting the password or completing MFA again. Detection
therefore needs to look beyond login success and examine whether the network,
device, navigation, beneficiary, and transfer behavior changes during the
session.

VaultTrace currently demonstrates that analysis as a local, rule-based Python
prototype. It is not a production security control.

## What is implemented

The working prototype currently provides:

- a synthetic event generator for normal and controlled hijacking scenarios;
- a checked-in CSV containing 505 events across 101 sessions;
- chronological, session-level feature extraction;
- a deterministic risk score from 0 to 100;
- `NORMAL`, `WATCH`, and `HIGH` risk levels;
- `ALLOW`, `VERIFY`, `HOLD`, and `TERMINATE` recommendations;
- human-readable triggered indicators and explanations;
- a command-line detector; and
- five unit tests covering normal behavior, environment changes, risky
  beneficiary transfers, the controlled hijacking session, and label leakage.

The detector uses these observable session signals:

- IP address change;
- ASN change;
- country change;
- device-fingerprint change;
- TLS-fingerprint change;
- minimum navigation time in milliseconds;
- creation of a new beneficiary;
- maximum transfer-attempt amount;
- transfer attempt to a new beneficiary; and
- time between beneficiary creation and the transfer attempt.

All weights and thresholds are centralized in `SCORING_CONFIG` in
`backend/app/detection/risk_engine.py`. The score is deliberately explainable:
each triggered rule contributes a visible number of points and a readable
indicator.

### Evaluation-only label

`is_hijacked` is evaluation-only ground truth. It is **never used as a detector
feature or scoring input**. Likewise, `event_id`, `session_id`, and `user_id` are
not scoring inputs; `session_id` is used only to group events and identify the
reported result.

## Synthetic dataset

`backend/data/session_events.csv` contains 505 events across 101 sessions:

- 100 generated normal sessions with five events each; and
- one controlled five-event hijacking scenario that changes network, country,
  device, and TLS context before creating a beneficiary and attempting a large
  transfer.

The data is intentionally simple and suitable for demonstrating the pipeline,
not for measuring real-world accuracy. No accuracy claim is made.

## Windows PowerShell setup

From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
```

If PowerShell blocks activation, the commands below can instead be run by
replacing `python` with `.\.venv\Scripts\python.exe` from the repository root.

## Commands

Regenerate the synthetic dataset from the repository root:

```powershell
cd backend
python -m app.data.generate_sessions
```

This overwrites `backend/data/session_events.csv` with fresh timestamps, UUIDs,
and randomized normal navigation times.

Run the detector:

```powershell
cd backend
python -m app.detection.risk_engine data/session_events.csv
```

Run the tests:

```powershell
cd backend
python -m unittest discover -s tests -v
```

Each command assumes it starts at the repository root. If already inside
`backend`, omit the repeated `cd backend`.

## Example result

The CLI prints a summary followed by details for non-normal sessions. A `HIGH`
risk result whose score falls in the configured `HOLD` range is formatted like
this:

```text
<session-id> | score=70 | level=HIGH | action=HOLD
  - IP address changed during the session
  - ASN changed during the session
  - Device fingerprint changed during the session
  HIGH risk (70/100): ... Recommended action: HOLD.
```

With the checked-in dataset, the single controlled hijacking session triggers
all configured indicators, scores 100, and receives `TERMINATE`; the other 100
sessions are `NORMAL`.

## Repository structure

```text
vaulttrace/
|-- README.md
`-- backend/
    |-- README.md
    |-- requirements.txt
    |-- data/
    |   `-- session_events.csv
    |-- tests/
    |   `-- test_risk_engine.py
    `-- app/
        |-- main.py
        |-- config.py
        |-- schemas.py
        |-- data/
        |   `-- generate_sessions.py
        |-- detection/
        |   |-- feature_engineering.py
        |   |-- risk_engine.py
        |   `-- explanations.py
        `-- services/
            `-- demo_service.py
```

`main.py`, `config.py`, `explanations.py`, and `demo_service.py` are currently
empty placeholders. `schemas.py` contains preliminary response models, but no
API currently uses them.

## Current limitations

- The dataset has only one controlled hijacking session and little normal
  behavioral variation.
- The rules and thresholds are manually configured rather than learned or
  calibrated from production data.
- The synthetic scenario makes suspicious changes unusually clear.
- There is no real-time event ingestion, persistence layer, authentication, or
  deployment configuration.
- There is no trained machine-learning model or accuracy evaluation.
- There is no FastAPI application or endpoint.
- There is no frontend or dashboard.

## Roadmap (planned, not implemented)

The following items are future work and do not currently exist:

1. Add realistic variation to normal and hijacked synthetic sessions, followed
   by representative labeled data when available.
2. Add an Isolation Forest anomaly signal and evaluate it separately from the
   deterministic rules without using `is_hijacked` as an input.
3. Expose the detector through a FastAPI service.
4. Build a React dashboard for session timelines, indicators, explanations,
   and recommended actions.
