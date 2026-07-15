from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd


OUTPUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "session_events.csv"
)


def create_event(
    *,
    session_id: str,
    user_id: str,
    timestamp: datetime,
    event_type: str,
    ip_address: str,
    asn: str,
    country: str,
    device_fingerprint: str,
    tls_fingerprint: str,
    user_agent: str,
    navigation_speed_ms: int,
    beneficiary_id: str | None = None,
    amount: float = 0.0,
    is_new_beneficiary: bool = False,
    is_hijacked: bool = False,
) -> dict:
    return {
        "event_id": str(uuid.uuid4()),
        "session_id": session_id,
        "user_id": user_id,
        "timestamp": timestamp.isoformat(),
        "event_type": event_type,
        "ip_address": ip_address,
        "asn": asn,
        "country": country,
        "device_fingerprint": device_fingerprint,
        "tls_fingerprint": tls_fingerprint,
        "user_agent": user_agent,
        "navigation_speed_ms": navigation_speed_ms,
        "beneficiary_id": beneficiary_id,
        "amount": amount,
        "is_new_beneficiary": is_new_beneficiary,
        "is_hijacked": is_hijacked,
    }


def generate_normal_session(
    user_id: str,
    start_time: datetime,
) -> list[dict]:
    session_id = str(uuid.uuid4())

    profile = {
        "ip_address": "203.0.113.21",
        "asn": "AS4755",
        "country": "IN",
        "device_fingerprint": "device-corporate-laptop-01",
        "tls_fingerprint": "ja4-chrome-windows-known",
        "user_agent": "Chrome 126 / Windows 11",
    }

    event_types = [
        "LOGIN_SUCCESS",
        "VIEW_ACCOUNT",
        "VIEW_BENEFICIARIES",
        "VIEW_TRANSACTION_HISTORY",
        "LOGOUT",
    ]

    events = []

    for index, event_type in enumerate(event_types):
        event = create_event(
            session_id=session_id,
            user_id=user_id,
            timestamp=start_time + timedelta(seconds=index * 20),
            event_type=event_type,
            navigation_speed_ms=random.randint(1200, 4000),
            **profile,
        )

        events.append(event)

    return events


def generate_hijacked_session(
    user_id: str,
    start_time: datetime,
) -> list[dict]:
    session_id = str(uuid.uuid4())

    legitimate_profile = {
        "ip_address": "203.0.113.21",
        "asn": "AS4755",
        "country": "IN",
        "device_fingerprint": "device-corporate-laptop-01",
        "tls_fingerprint": "ja4-chrome-windows-known",
        "user_agent": "Chrome 126 / Windows 11",
    }

    attacker_profile = {
        "ip_address": "91.218.114.72",
        "asn": "AS9009",
        "country": "NL",
        "device_fingerprint": "device-unknown-8842",
        "tls_fingerprint": "ja4-python-client-new",
        "user_agent": "Chrome 126 / Windows 11",
    }

    events = [
        create_event(
            session_id=session_id,
            user_id=user_id,
            timestamp=start_time,
            event_type="LOGIN_SUCCESS",
            navigation_speed_ms=2200,
            **legitimate_profile,
        ),
        create_event(
            session_id=session_id,
            user_id=user_id,
            timestamp=start_time + timedelta(seconds=25),
            event_type="VIEW_ACCOUNT",
            navigation_speed_ms=2600,
            **legitimate_profile,
        ),
        create_event(
            session_id=session_id,
            user_id=user_id,
            timestamp=start_time + timedelta(seconds=55),
            event_type="VIEW_BENEFICIARIES",
            navigation_speed_ms=180,
            is_hijacked=True,
            **attacker_profile,
        ),
        create_event(
            session_id=session_id,
            user_id=user_id,
            timestamp=start_time + timedelta(seconds=65),
            event_type="ADD_BENEFICIARY",
            navigation_speed_ms=120,
            beneficiary_id="BEN-ATTACKER-001",
            is_new_beneficiary=True,
            is_hijacked=True,
            **attacker_profile,
        ),
        create_event(
            session_id=session_id,
            user_id=user_id,
            timestamp=start_time + timedelta(seconds=74),
            event_type="TRANSFER_ATTEMPT",
            navigation_speed_ms=95,
            beneficiary_id="BEN-ATTACKER-001",
            amount=850_000.0,
            is_new_beneficiary=True,
            is_hijacked=True,
            **attacker_profile,
        ),
    ]

    return events


def generate_dataset() -> pd.DataFrame:
    start_time = datetime.now(timezone.utc) - timedelta(days=7)
    events: list[dict] = []

    for index in range(100):
        session_start = start_time + timedelta(minutes=index * 45)

        normal_session = generate_normal_session(
            user_id=f"CORP-{(index % 10) + 1:03}",
            start_time=session_start,
        )

        events.extend(normal_session)

    hijacked_session = generate_hijacked_session(
        user_id="CORP-007",
        start_time=datetime.now(timezone.utc),
    )

    events.extend(hijacked_session)

    dataframe = pd.DataFrame(events)

    dataframe = dataframe.sort_values(
        "timestamp"
    ).reset_index(drop=True)

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    dataframe.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    return dataframe


if __name__ == "__main__":
    dataset = generate_dataset()

    print(f"Generated {len(dataset)} events")
    print(f"Saved to: {OUTPUT_PATH}")
    print(dataset.tail(5).to_string(index=False))