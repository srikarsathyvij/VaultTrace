from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pandas as pd


REQUIRED_COLUMNS = {
    "timestamp",
    "event_type",
    "ip_address",
    "asn",
    "country",
    "device_fingerprint",
    "tls_fingerprint",
    "navigation_speed_ms",
    "beneficiary_id",
    "amount",
    "is_new_beneficiary",
}


@dataclass(frozen=True)
class SessionFeatures:
    ip_changed: bool
    asn_changed: bool
    country_changed: bool
    device_fingerprint_changed: bool
    tls_fingerprint_changed: bool
    minimum_navigation_speed_ms: float
    new_beneficiary_created: bool
    maximum_transfer_amount: float
    transfer_to_new_beneficiary: bool
    beneficiary_creation_to_transfer_seconds: float | None


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if pd.isna(value):
        return False
    return str(value).strip().lower() in {"true", "1", "yes"}


def _changed(series: pd.Series) -> bool:
    return series.dropna().astype(str).nunique() > 1


def build_session_features(events: pd.DataFrame) -> SessionFeatures:
    missing_columns = REQUIRED_COLUMNS.difference(events.columns)
    if missing_columns:
        missing = ", ".join(sorted(missing_columns))
        raise ValueError(f"Missing required event columns: {missing}")
    if events.empty:
        raise ValueError("Cannot build features for an empty session")

    ordered = events.copy()
    ordered["timestamp"] = pd.to_datetime(ordered["timestamp"], utc=True, errors="raise")
    ordered["navigation_speed_ms"] = pd.to_numeric(
        ordered["navigation_speed_ms"], errors="coerce"
    )
    ordered["amount"] = pd.to_numeric(ordered["amount"], errors="coerce").fillna(0.0)
    ordered = ordered.sort_values("timestamp", kind="stable")

    created_at: dict[str, pd.Timestamp] = {}
    transfer_to_new_beneficiary = False
    creation_to_transfer_seconds: list[float] = []

    for event in ordered.itertuples(index=False):
        beneficiary_id = getattr(event, "beneficiary_id")
        beneficiary = None if pd.isna(beneficiary_id) else str(beneficiary_id)
        event_type = str(getattr(event, "event_type")).upper()
        is_new = _as_bool(getattr(event, "is_new_beneficiary"))
        timestamp = getattr(event, "timestamp")

        if event_type == "ADD_BENEFICIARY" and beneficiary and is_new:
            created_at.setdefault(beneficiary, timestamp)

        if event_type == "TRANSFER_ATTEMPT" and beneficiary and is_new:
            transfer_to_new_beneficiary = True
            if beneficiary in created_at:
                delta = (timestamp - created_at[beneficiary]).total_seconds()
                if delta >= 0:
                    creation_to_transfer_seconds.append(float(delta))

    minimum_navigation_speed = ordered["navigation_speed_ms"].min()

    return SessionFeatures(
        ip_changed=_changed(ordered["ip_address"]),
        asn_changed=_changed(ordered["asn"]),
        country_changed=_changed(ordered["country"]),
        device_fingerprint_changed=_changed(ordered["device_fingerprint"]),
        tls_fingerprint_changed=_changed(ordered["tls_fingerprint"]),
        minimum_navigation_speed_ms=(
            float(minimum_navigation_speed)
            if pd.notna(minimum_navigation_speed)
            else float("inf")
        ),
        new_beneficiary_created=any(
            str(event_type).upper() == "ADD_BENEFICIARY" and _as_bool(is_new)
            for event_type, is_new in zip(
                ordered["event_type"], ordered["is_new_beneficiary"], strict=True
            )
        ),
        maximum_transfer_amount=float(
            ordered.loc[
                ordered["event_type"].astype(str).str.upper() == "TRANSFER_ATTEMPT",
                "amount",
            ].max()
            if (
                ordered["event_type"].astype(str).str.upper() == "TRANSFER_ATTEMPT"
            ).any()
            else 0.0
        ),
        transfer_to_new_beneficiary=transfer_to_new_beneficiary,
        beneficiary_creation_to_transfer_seconds=(
            min(creation_to_transfer_seconds)
            if creation_to_transfer_seconds
            else None
        ),
    )
