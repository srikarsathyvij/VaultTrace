from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import pandas as pd

from app.detection.feature_engineering import SessionFeatures, build_session_features


RiskLevel = Literal["NORMAL", "WATCH", "HIGH"]
Recommendation = Literal["ALLOW", "VERIFY", "HOLD", "TERMINATE"]


@dataclass(frozen=True)
class ScoringConfiguration:
    weights: dict[str, int]
    fast_navigation_threshold_ms: float
    high_value_transfer_threshold: float
    rapid_beneficiary_transfer_threshold_seconds: float
    watch_score_threshold: int
    high_score_threshold: int
    hold_score_threshold: int
    terminate_score_threshold: int


SCORING_CONFIG = ScoringConfiguration(
    weights={
        "ip_change": 10,
        "asn_change": 15,
        "country_change": 10,
        "device_fingerprint_change": 20,
        "tls_fingerprint_change": 15,
        "fast_navigation": 10,
        "new_beneficiary_creation": 5,
        "high_value_transfer": 15,
        "transfer_to_new_beneficiary": 10,
        "rapid_beneficiary_transfer": 5,
    },
    fast_navigation_threshold_ms=250.0,
    high_value_transfer_threshold=500_000.0,
    rapid_beneficiary_transfer_threshold_seconds=60.0,
    watch_score_threshold=25,
    high_score_threshold=60,
    hold_score_threshold=45,
    terminate_score_threshold=80,
)


@dataclass(frozen=True)
class RiskResult:
    session_id: str
    risk_score: int
    risk_level: RiskLevel
    triggered_indicators: tuple[str, ...]
    explanation: str
    recommendation: Recommendation
    features: SessionFeatures


def score_features(
    features: SessionFeatures,
    config: ScoringConfiguration = SCORING_CONFIG,
) -> tuple[int, tuple[str, ...]]:
    indicators: list[str] = []
    score = 0

    def trigger(condition: bool, key: str, description: str) -> None:
        nonlocal score
        if condition:
            score += config.weights[key]
            indicators.append(description)

    trigger(features.ip_changed, "ip_change", "IP address changed during the session")
    trigger(features.asn_changed, "asn_change", "ASN changed during the session")
    trigger(features.country_changed, "country_change", "Country changed during the session")
    trigger(
        features.device_fingerprint_changed,
        "device_fingerprint_change",
        "Device fingerprint changed during the session",
    )
    trigger(
        features.tls_fingerprint_changed,
        "tls_fingerprint_change",
        "TLS fingerprint changed during the session",
    )
    trigger(
        features.minimum_navigation_speed_ms
        < config.fast_navigation_threshold_ms,
        "fast_navigation",
        (
            f"Minimum navigation time was "
            f"{features.minimum_navigation_speed_ms:.0f} ms"
        ),
    )
    trigger(
        features.new_beneficiary_created,
        "new_beneficiary_creation",
        "A new beneficiary was created",
    )
    trigger(
        features.maximum_transfer_amount
        >= config.high_value_transfer_threshold,
        "high_value_transfer",
        f"Maximum transfer attempt was {features.maximum_transfer_amount:,.2f}",
    )
    trigger(
        features.transfer_to_new_beneficiary,
        "transfer_to_new_beneficiary",
        "A transfer was attempted to a new beneficiary",
    )
    transfer_delay = features.beneficiary_creation_to_transfer_seconds
    if (
        transfer_delay is not None
        and transfer_delay <= config.rapid_beneficiary_transfer_threshold_seconds
    ):
        trigger(
            True,
            "rapid_beneficiary_transfer",
            (
                "Beneficiary creation was followed by a transfer attempt in "
                f"{transfer_delay:.0f} seconds"
            ),
        )

    return min(score, 100), tuple(indicators)


def _risk_level(score: int, config: ScoringConfiguration) -> RiskLevel:
    if score >= config.high_score_threshold:
        return "HIGH"
    if score >= config.watch_score_threshold:
        return "WATCH"
    return "NORMAL"


def _recommendation(score: int, config: ScoringConfiguration) -> Recommendation:
    if score >= config.terminate_score_threshold:
        return "TERMINATE"
    if score >= config.hold_score_threshold:
        return "HOLD"
    if score >= config.watch_score_threshold:
        return "VERIFY"
    return "ALLOW"


def analyze_session(
    session_id: str,
    events: pd.DataFrame,
    config: ScoringConfiguration = SCORING_CONFIG,
) -> RiskResult:
    features = build_session_features(events)
    score, indicators = score_features(features, config)
    level = _risk_level(score, config)
    recommendation = _recommendation(score, config)

    if indicators:
        explanation = (
            f"{level} risk ({score}/100): " + "; ".join(indicators) + ". "
            f"Recommended action: {recommendation}."
        )
    else:
        explanation = (
            "NORMAL risk (0/100): no configured session-hijacking indicators "
            "were observed. Recommended action: ALLOW."
        )

    return RiskResult(
        session_id=str(session_id),
        risk_score=score,
        risk_level=level,
        triggered_indicators=indicators,
        explanation=explanation,
        recommendation=recommendation,
        features=features,
    )


def analyze_dataframe(
    events: pd.DataFrame,
    config: ScoringConfiguration = SCORING_CONFIG,
) -> list[RiskResult]:
    if "session_id" not in events.columns:
        raise ValueError("Missing required grouping column: session_id")

    return [
        analyze_session(str(session_id), session_events, config)
        for session_id, session_events in events.groupby("session_id", sort=False)
    ]


def analyze_csv(
    csv_path: str | Path,
    config: ScoringConfiguration = SCORING_CONFIG,
) -> list[RiskResult]:
    events = pd.read_csv(csv_path)
    return analyze_dataframe(events, config)


def _print_results(results: list[RiskResult]) -> None:
    counts = {level: 0 for level in ("NORMAL", "WATCH", "HIGH")}
    for result in results:
        counts[result.risk_level] += 1

    print(
        f"Analyzed {len(results)} sessions: "
        f"NORMAL={counts['NORMAL']}, WATCH={counts['WATCH']}, HIGH={counts['HIGH']}"
    )
    print()

    for result in results:
        if result.risk_level == "NORMAL":
            continue
        print(
            f"{result.session_id} | score={result.risk_score} | "
            f"level={result.risk_level} | action={result.recommendation}"
        )
        for indicator in result.triggered_indicators:
            print(f"  - {indicator}")
        print(f"  {result.explanation}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the deterministic VaultTrace session-hijacking detector."
    )
    parser.add_argument("csv_path", type=Path, help="Path to the session event CSV")
    args = parser.parse_args()
    _print_results(analyze_csv(args.csv_path))


if __name__ == "__main__":
    main()
