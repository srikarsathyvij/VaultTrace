from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd


SEED = 42
NUM_USERS = 15
NUM_SESSIONS = 700

random.seed(SEED)
np.random.seed(SEED)

OUTPUT_PATH = Path("data/training_sessions.csv")


USER_PROFILES = {}

COUNTRIES = ["India", "UAE", "Qatar", "Singapore", "United Kingdom"]
DEVICES = ["Windows Laptop", "MacBook", "Android", "iPhone"]
ASNS = ["AS24560", "AS4755", "AS15802", "AS9498", "AS55836"]
TLS_FINGERPRINTS = ["JA3-A1B2", "JA3-C3D4", "JA3-E5F6", "JA3-G7H8"]


def build_user_profiles() -> dict[str, dict]:
    profiles = {}

    for index in range(1, NUM_USERS + 1):
        user_id = f"CORP-{index:04d}"

        primary_country = random.choice(["India", "UAE", "Qatar"])
        primary_device = random.choice(["Windows Laptop", "MacBook"])
        primary_asn = random.choice(ASNS)
        primary_tls = random.choice(TLS_FINGERPRINTS)

        average_transfer = random.randint(20_000, 150_000)
        transfer_std = max(5_000, average_transfer * 0.25)

        profiles[user_id] = {
            "primary_country": primary_country,
            "known_countries": [primary_country],
            "primary_device": primary_device,
            "known_devices": [primary_device],
            "primary_asn": primary_asn,
            "known_asns": [primary_asn],
            "primary_tls": primary_tls,
            "known_tls": [primary_tls],
            "normal_login_start": random.randint(7, 10),
            "normal_login_end": random.randint(17, 21),
            "average_transfer": average_transfer,
            "transfer_std": transfer_std,
        }

    return profiles


def choose_session_type() -> str:
    value = random.random()

    if value < 0.72:
        return "normal"

    if value < 0.88:
        return "benign_unusual"

    return "attack"


def generate_normal_session(
    user_id: str,
    profile: dict,
    session_number: int,
    session_start: datetime,
) -> dict:
    transfer_attempts = random.choices(
        [0, 1, 2],
        weights=[0.35, 0.55, 0.10],
    )[0]

    max_transfer_amount = 0.0

    if transfer_attempts > 0:
        max_transfer_amount = max(
            0,
            np.random.normal(
                profile["average_transfer"],
                profile["transfer_std"],
            ),
        )

    beneficiaries_added = random.choices(
        [0, 1],
        weights=[0.9, 0.1],
    )[0]

    beneficiary_delay = (
        random.randint(600, 86_400)
        if beneficiaries_added and transfer_attempts
        else -1
    )

    login_hour = random.randint(
        profile["normal_login_start"],
        profile["normal_login_end"],
    )

    return {
        "session_id": f"{user_id}-S{session_number:04d}",
        "user_id": user_id,
        "session_start": session_start.isoformat(),
        "session_duration_minutes": random.randint(10, 180),
        "event_count": random.randint(5, 35),
        "unique_devices": 1,
        "unique_ips": random.choice([1, 1, 1, 2]),
        "unique_asns": 1,
        "unique_countries": 1,
        "unique_tls_fingerprints": 1,
        "beneficiaries_added": beneficiaries_added,
        "transfer_attempts": transfer_attempts,
        "max_transfer_amount": round(max_transfer_amount, 2),
        "median_transfer_amount": round(
            max_transfer_amount * random.uniform(0.7, 1.0),
            2,
        ),
        "beneficiary_transfer_delay_seconds": beneficiary_delay,
        "min_navigation_delay_seconds": round(
            random.uniform(1.8, 8.0),
            2,
        ),
        "median_navigation_delay_seconds": round(
            random.uniform(5.0, 25.0),
            2,
        ),
        "login_hour": login_hour,
        "amount_deviation_ratio": round(
            max_transfer_amount / max(profile["average_transfer"], 1),
            2,
        ),
        "device_novelty_ratio": 0.0,
        "country_novelty_ratio": 0.0,
        "environment_changed": 0,
        "new_beneficiary": beneficiaries_added,
        "is_hijacked": 0,
        "attack_type": "none",
    }


def generate_benign_unusual_session(
    user_id: str,
    profile: dict,
    session_number: int,
    session_start: datetime,
) -> dict:
    row = generate_normal_session(
        user_id,
        profile,
        session_number,
        session_start,
    )

    benign_type = random.choice(
        [
            "legitimate_travel",
            "new_device",
            "late_working_hours",
            "large_valid_transfer",
            "corporate_vpn_change",
        ]
    )

    if benign_type == "legitimate_travel":
        row["unique_countries"] = 2
        row["country_novelty_ratio"] = 1.0
        row["environment_changed"] = 1

    elif benign_type == "new_device":
        row["unique_devices"] = 2
        row["device_novelty_ratio"] = 1.0
        row["environment_changed"] = 1

    elif benign_type == "late_working_hours":
        row["login_hour"] = random.choice([0, 1, 2, 22, 23])

    elif benign_type == "large_valid_transfer":
        row["transfer_attempts"] = 1
        row["max_transfer_amount"] = round(
            profile["average_transfer"] * random.uniform(2.5, 5.0),
            2,
        )
        row["median_transfer_amount"] = row["max_transfer_amount"]
        row["amount_deviation_ratio"] = round(
            row["max_transfer_amount"]
            / max(profile["average_transfer"], 1),
            2,
        )

    elif benign_type == "corporate_vpn_change":
        row["unique_ips"] = 2
        row["unique_asns"] = 2
        row["environment_changed"] = 1

    row["attack_type"] = f"benign_{benign_type}"

    return row


def generate_attack_session(
    user_id: str,
    profile: dict,
    session_number: int,
    session_start: datetime,
) -> dict:
    row = generate_normal_session(
        user_id,
        profile,
        session_number,
        session_start,
    )

    attack_type = random.choice(
        [
            "full_environment_takeover",
            "same_country_infrastructure_shift",
            "low_and_slow_replay",
            "trusted_device_compromise",
            "replay_without_transaction",
        ]
    )

    row["is_hijacked"] = 1
    row["attack_type"] = attack_type
    row["environment_changed"] = 1

    if attack_type == "full_environment_takeover":
        row["unique_devices"] = 2
        row["unique_ips"] = 2
        row["unique_asns"] = 2
        row["unique_countries"] = 2
        row["unique_tls_fingerprints"] = 2
        row["device_novelty_ratio"] = 1.0
        row["country_novelty_ratio"] = 1.0
        row["beneficiaries_added"] = 1
        row["new_beneficiary"] = 1
        row["transfer_attempts"] = 1
        row["beneficiary_transfer_delay_seconds"] = random.randint(10, 90)
        row["amount_deviation_ratio"] = round(
            random.uniform(6.0, 20.0),
            2,
        )

    elif attack_type == "same_country_infrastructure_shift":
        row["unique_devices"] = 2
        row["unique_ips"] = 2
        row["unique_asns"] = 2
        row["unique_tls_fingerprints"] = 2
        row["device_novelty_ratio"] = 1.0
        row["beneficiaries_added"] = 1
        row["new_beneficiary"] = 1
        row["beneficiary_transfer_delay_seconds"] = random.randint(20, 180)
        row["amount_deviation_ratio"] = round(
            random.uniform(4.0, 12.0),
            2,
        )

    elif attack_type == "low_and_slow_replay":
        row["unique_ips"] = 2
        row["unique_asns"] = 2
        row["unique_tls_fingerprints"] = 2
        row["beneficiaries_added"] = 1
        row["new_beneficiary"] = 1
        row["transfer_attempts"] = 2
        row["beneficiary_transfer_delay_seconds"] = random.randint(300, 1800)
        row["amount_deviation_ratio"] = round(
            random.uniform(2.0, 6.0),
            2,
        )

    elif attack_type == "trusted_device_compromise":
        row["environment_changed"] = 0
        row["login_hour"] = random.choice([0, 1, 2, 3, 23])
        row["min_navigation_delay_seconds"] = round(
            random.uniform(0.05, 0.4),
            2,
        )
        row["median_navigation_delay_seconds"] = round(
            random.uniform(0.2, 1.0),
            2,
        )
        row["beneficiaries_added"] = 1
        row["new_beneficiary"] = 1
        row["beneficiary_transfer_delay_seconds"] = random.randint(5, 60)
        row["amount_deviation_ratio"] = round(
            random.uniform(5.0, 15.0),
            2,
        )

    elif attack_type == "replay_without_transaction":
        row["unique_devices"] = 2
        row["unique_ips"] = 2
        row["unique_asns"] = 2
        row["unique_tls_fingerprints"] = 2
        row["device_novelty_ratio"] = 1.0
        row["transfer_attempts"] = 0
        row["beneficiaries_added"] = 0
        row["new_beneficiary"] = 0
        row["max_transfer_amount"] = 0.0
        row["median_transfer_amount"] = 0.0
        row["amount_deviation_ratio"] = 0.0
        row["beneficiary_transfer_delay_seconds"] = -1

    if row["transfer_attempts"] > 0:
        row["max_transfer_amount"] = round(
            profile["average_transfer"]
            * row["amount_deviation_ratio"],
            2,
        )
        row["median_transfer_amount"] = round(
            row["max_transfer_amount"] * random.uniform(0.5, 1.0),
            2,
        )

    return row


def main() -> None:
    profiles = build_user_profiles()
    rows = []

    start_date = datetime(2026, 1, 1, 8, 0, 0)

    for session_number in range(1, NUM_SESSIONS + 1):
        user_id = random.choice(list(profiles.keys()))
        profile = profiles[user_id]

        session_start = start_date + timedelta(
            hours=session_number * random.uniform(3, 8)
        )

        session_type = choose_session_type()

        if session_type == "normal":
            row = generate_normal_session(
                user_id,
                profile,
                session_number,
                session_start,
            )

        elif session_type == "benign_unusual":
            row = generate_benign_unusual_session(
                user_id,
                profile,
                session_number,
                session_start,
            )

        else:
            row = generate_attack_session(
                user_id,
                profile,
                session_number,
                session_start,
            )

        rows.append(row)

    dataframe = pd.DataFrame(rows)
    dataframe = dataframe.sort_values("session_start").reset_index(drop=True)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    dataframe.to_csv(OUTPUT_PATH, index=False)

    print(f"Created {OUTPUT_PATH}")
    print(f"Shape: {dataframe.shape}")
    print()
    print("Hijack label counts:")
    print(dataframe["is_hijacked"].value_counts())
    print()
    print("Attack type counts:")
    print(dataframe["attack_type"].value_counts())


if __name__ == "__main__":
    main()