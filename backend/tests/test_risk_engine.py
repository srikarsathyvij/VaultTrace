from __future__ import annotations

import unittest
from pathlib import Path

import pandas as pd

from app.detection.risk_engine import analyze_dataframe, analyze_session


DATASET_PATH = Path(__file__).resolve().parents[1] / "data" / "session_events.csv"


def make_session(
    *,
    environment_change: bool = False,
    new_beneficiary_transfer: bool = False,
    high_value: bool = False,
) -> pd.DataFrame:
    rows = [
        {
            "event_id": "event-1",
            "session_id": "session-test",
            "user_id": "user-test",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "event_type": "LOGIN_SUCCESS",
            "ip_address": "203.0.113.21",
            "asn": "AS4755",
            "country": "IN",
            "device_fingerprint": "device-known",
            "tls_fingerprint": "tls-known",
            "navigation_speed_ms": 2000,
            "beneficiary_id": None,
            "amount": 0,
            "is_new_beneficiary": False,
            "is_hijacked": False,
        },
        {
            "event_id": "event-2",
            "session_id": "session-test",
            "user_id": "user-test",
            "timestamp": "2026-01-01T10:00:30+00:00",
            "event_type": (
                "ADD_BENEFICIARY"
                if new_beneficiary_transfer
                else "VIEW_ACCOUNT"
            ),
            "ip_address": "198.51.100.44" if environment_change else "203.0.113.21",
            "asn": "AS9009" if environment_change else "AS4755",
            "country": "NL" if environment_change else "IN",
            "device_fingerprint": (
                "device-unknown" if environment_change else "device-known"
            ),
            "tls_fingerprint": "tls-new" if environment_change else "tls-known",
            "navigation_speed_ms": 1500,
            "beneficiary_id": "BEN-NEW" if new_beneficiary_transfer else None,
            "amount": 0,
            "is_new_beneficiary": new_beneficiary_transfer,
            "is_hijacked": False,
        },
    ]

    if new_beneficiary_transfer:
        rows.append(
            {
                **rows[-1],
                "event_id": "event-3",
                "timestamp": "2026-01-01T10:00:40+00:00",
                "event_type": "TRANSFER_ATTEMPT",
                "amount": 850_000 if high_value else 1_000,
            }
        )

    return pd.DataFrame(rows)


class RiskEngineTests(unittest.TestCase):
    def test_normal_session_remains_low_risk(self) -> None:
        result = analyze_session("normal", make_session())

        self.assertEqual(result.risk_score, 0)
        self.assertEqual(result.risk_level, "NORMAL")
        self.assertEqual(result.recommendation, "ALLOW")

    def test_environment_changes_increase_risk(self) -> None:
        normal = analyze_session("normal", make_session())
        changed = analyze_session(
            "changed", make_session(environment_change=True)
        )

        self.assertGreater(changed.risk_score, normal.risk_score)
        self.assertEqual(changed.risk_level, "HIGH")
        self.assertIn(
            "Device fingerprint changed during the session",
            changed.triggered_indicators,
        )

    def test_new_beneficiary_plus_high_value_transfer_increases_risk(self) -> None:
        normal = analyze_session("normal", make_session())
        suspicious = analyze_session(
            "suspicious",
            make_session(new_beneficiary_transfer=True, high_value=True),
        )

        self.assertGreater(suspicious.risk_score, normal.risk_score)
        self.assertEqual(suspicious.risk_level, "WATCH")
        self.assertIn(
            "A transfer was attempted to a new beneficiary",
            suspicious.triggered_indicators,
        )

    def test_controlled_hijacked_session_is_high(self) -> None:
        events = pd.read_csv(DATASET_PATH)
        controlled_session_id = events.loc[
            events["is_hijacked"].astype(str).str.lower() == "true",
            "session_id",
        ].iloc[0]
        result = analyze_dataframe(events)
        controlled_result = next(
            item for item in result if item.session_id == controlled_session_id
        )

        self.assertEqual(controlled_result.risk_level, "HIGH")
        self.assertGreaterEqual(controlled_result.risk_score, 80)

    def test_is_hijacked_alone_cannot_change_prediction(self) -> None:
        events = make_session()
        original = analyze_session("original", events)
        relabelled = events.copy()
        relabelled["is_hijacked"] = True
        changed_label = analyze_session("relabelled", relabelled)

        self.assertEqual(original.risk_score, changed_label.risk_score)
        self.assertEqual(original.risk_level, changed_label.risk_level)
        self.assertEqual(
            original.triggered_indicators,
            changed_label.triggered_indicators,
        )
        self.assertEqual(original.recommendation, changed_label.recommendation)


if __name__ == "__main__":
    unittest.main()
