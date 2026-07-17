from __future__ import annotations

from pathlib import Path
from typing import Final

import numpy as np
import pandas as pd


# ---------------------------------------------------------
# File locations
# ---------------------------------------------------------

# ---------------------------------------------------------
# File location
# ---------------------------------------------------------

DATA_PATH: Final[Path] = (
    Path(__file__).resolve().parents[3]
    / "data"
    / "training_sessions.csv"
)


# ---------------------------------------------------------
# Columns used by the Isolation Forest
# ---------------------------------------------------------

FEATURE_COLUMNS: Final[list[str]] = [
    "session_duration_minutes",
    "event_count",
    "unique_devices",
    "unique_ips",
    "unique_asns",
    "unique_countries",
    "unique_tls_fingerprints",
    "beneficiaries_added",
    "transfer_attempts",
    "log_max_transfer_amount",
    "beneficiary_transfer_delay_log",
    "min_navigation_delay_seconds",
    "median_navigation_delay_seconds",
    "login_hour_deviation",
    "amount_deviation_ratio",
    "device_novelty_ratio",
    "country_novelty_ratio",
    "environment_changed",
    "new_beneficiary",
]


REQUIRED_COLUMNS: Final[set[str]] = {
    "session_id",
    "user_id",
    "session_start",
    "session_duration_minutes",
    "event_count",
    "unique_devices",
    "unique_ips",
    "unique_asns",
    "unique_countries",
    "unique_tls_fingerprints",
    "beneficiaries_added",
    "transfer_attempts",
    "max_transfer_amount",
    "beneficiary_transfer_delay_seconds",
    "min_navigation_delay_seconds",
    "median_navigation_delay_seconds",
    "login_hour",
    "amount_deviation_ratio",
    "device_novelty_ratio",
    "country_novelty_ratio",
    "environment_changed",
    "new_beneficiary",
    "is_hijacked",
    "attack_type",
}


def load_training_sessions(
    csv_path: Path = DATA_PATH,
) -> pd.DataFrame:
    """
    Load the synthetic session-level dataset.

    The returned DataFrame is sorted chronologically so that later code can
    create a time-based training and testing split.
    """

    if not csv_path.exists():
        raise FileNotFoundError(
            f"Training dataset was not found at: {csv_path}\n"
            "Run generate_training_data.py first."
        )

    dataframe = pd.read_csv(csv_path)

    missing_columns = REQUIRED_COLUMNS.difference(dataframe.columns)

    if missing_columns:
        missing_text = ", ".join(sorted(missing_columns))
        raise ValueError(
            f"The training dataset is missing required columns: {missing_text}"
        )

    dataframe["session_start"] = pd.to_datetime(
        dataframe["session_start"],
        errors="coerce",
    )

    if dataframe["session_start"].isna().any():
        invalid_count = int(dataframe["session_start"].isna().sum())

        raise ValueError(
            f"Found {invalid_count} invalid session_start values."
        )

    dataframe = dataframe.sort_values(
        "session_start"
    ).reset_index(drop=True)

    return dataframe


def calculate_login_hour_deviation(
    dataframe: pd.DataFrame,
) -> pd.Series:
    """
    Calculate how far each login hour is from that user's typical login hour.

    Example:
        Typical login hour: 9
        Current login hour: 23
        Deviation: 10 hours

    Circular clock distance is used, so 23:00 and 01:00 are treated as
    two hours apart rather than twenty-two hours apart.
    """

    user_typical_hours = dataframe.groupby("user_id")[
        "login_hour"
    ].transform("median")

    direct_difference = (
        dataframe["login_hour"] - user_typical_hours
    ).abs()

    circular_difference = 24 - direct_difference

    return np.minimum(
        direct_difference,
        circular_difference,
    )


def prepare_features(
    dataframe: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Create model-ready numerical features.

    Returns:
        prepared_dataframe:
            Original session records plus engineered features.

        feature_matrix:
            Numerical columns that may be passed into Isolation Forest.
    """

    prepared = dataframe.copy()

    numeric_source_columns = [
        "session_duration_minutes",
        "event_count",
        "unique_devices",
        "unique_ips",
        "unique_asns",
        "unique_countries",
        "unique_tls_fingerprints",
        "beneficiaries_added",
        "transfer_attempts",
        "max_transfer_amount",
        "beneficiary_transfer_delay_seconds",
        "min_navigation_delay_seconds",
        "median_navigation_delay_seconds",
        "login_hour",
        "amount_deviation_ratio",
        "device_novelty_ratio",
        "country_novelty_ratio",
        "environment_changed",
        "new_beneficiary",
    ]

    for column in numeric_source_columns:
        prepared[column] = pd.to_numeric(
            prepared[column],
            errors="coerce",
        )

    # A transfer amount can vary from zero to very large values.
    # log1p compresses the scale while safely handling zero.
    prepared["log_max_transfer_amount"] = np.log1p(
        prepared["max_transfer_amount"].clip(lower=0)
    )

    # -1 means that no beneficiary-to-transfer delay exists.
    # We convert that special value to zero before applying a log transform.
    valid_delay = prepared[
        "beneficiary_transfer_delay_seconds"
    ].clip(lower=0)

    prepared["beneficiary_transfer_delay_log"] = np.log1p(
        valid_delay
    )

    prepared["login_hour_deviation"] = (
        calculate_login_hour_deviation(prepared)
    )

    feature_matrix = prepared[FEATURE_COLUMNS].copy()

    # Replace impossible infinite values with missing values.
    feature_matrix = feature_matrix.replace(
        [np.inf, -np.inf],
        np.nan,
    )

    # Fill missing numerical values using the median of each feature.
    feature_matrix = feature_matrix.fillna(
        feature_matrix.median(numeric_only=True)
    )

    remaining_missing = int(
        feature_matrix.isna().sum().sum()
    )

    if remaining_missing > 0:
        raise ValueError(
            f"Feature matrix still contains "
            f"{remaining_missing} missing values."
        )

    return prepared, feature_matrix


def chronological_split(
    prepared_dataframe: pd.DataFrame,
    feature_matrix: pd.DataFrame,
    train_fraction: float = 0.70,
) -> tuple[
    pd.DataFrame,
    pd.DataFrame,
    pd.DataFrame,
    pd.DataFrame,
]:
    """
    Split sessions chronologically.

    Earlier sessions are used to establish the baseline.
    Later sessions are used for prototype evaluation.

    is_hijacked is not used to choose the training rows.
    """

    if not 0.5 <= train_fraction < 1.0:
        raise ValueError(
            "train_fraction must be between 0.5 and 1.0."
        )

    if len(prepared_dataframe) != len(feature_matrix):
        raise ValueError(
            "Prepared data and feature matrix have different lengths."
        )

    split_index = int(
        len(prepared_dataframe) * train_fraction
    )

    if split_index <= 0 or split_index >= len(prepared_dataframe):
        raise ValueError(
            "The dataset is too small for the requested split."
        )

    train_records = prepared_dataframe.iloc[
        :split_index
    ].copy()

    test_records = prepared_dataframe.iloc[
        split_index:
    ].copy()

    X_train = feature_matrix.iloc[
        :split_index
    ].copy()

    X_test = feature_matrix.iloc[
        split_index:
    ].copy()

    return train_records, test_records, X_train, X_test


def build_ml_datasets(
    csv_path: Path = DATA_PATH,
    train_fraction: float = 0.70,
) -> tuple[
    pd.DataFrame,
    pd.DataFrame,
    pd.DataFrame,
    pd.DataFrame,
]:
    """
    Complete convenience function used later by train_model.py.
    """

    dataframe = load_training_sessions(csv_path)

    prepared_dataframe, feature_matrix = prepare_features(
        dataframe
    )

    return chronological_split(
        prepared_dataframe=prepared_dataframe,
        feature_matrix=feature_matrix,
        train_fraction=train_fraction,
    )


def main() -> None:
    """
    Run a basic validation when this file is executed directly.
    """

    train_records, test_records, X_train, X_test = (
        build_ml_datasets()
    )

    print(f"Loaded dataset: {DATA_PATH}")
    print(f"Total sessions: {len(train_records) + len(test_records)}")
    print(f"Training sessions: {len(train_records)}")
    print(f"Testing sessions: {len(test_records)}")
    print(f"Number of model features: {len(FEATURE_COLUMNS)}")

    print("\nModel feature columns:")

    for feature in FEATURE_COLUMNS:
        print(f"- {feature}")

    print("\nTraining feature matrix shape:")
    print(X_train.shape)

    print("\nTesting feature matrix shape:")
    print(X_test.shape)

    print("\nTraining period:")
    print(
        train_records["session_start"].min(),
        "to",
        train_records["session_start"].max(),
    )

    print("\nTesting period:")
    print(
        test_records["session_start"].min(),
        "to",
        test_records["session_start"].max(),
    )

    print("\nTraining-label distribution "
          "(displayed only for inspection):")

    print(
        train_records["is_hijacked"].value_counts()
    )

    print("\nTesting-label distribution "
          "(displayed only for inspection):")

    print(
        test_records["is_hijacked"].value_counts()
    )


if __name__ == "__main__":
    main()