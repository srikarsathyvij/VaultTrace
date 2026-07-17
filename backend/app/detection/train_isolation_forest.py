from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from ml_features import build_ml_datasets


# ---------------------------------------------------------
# File locations
# ---------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[3]

MODEL_DIR = PROJECT_ROOT / "backend" / "models"
MODEL_PATH = MODEL_DIR / "isolation_forest.joblib"

RESULTS_PATH = PROJECT_ROOT / "data" / "isolation_forest_results.csv"


# ---------------------------------------------------------
# Model training
# ---------------------------------------------------------

def train_isolation_forest() -> None:
    """
    Train an Isolation Forest model using the prepared VaultTrace
    session features, evaluate it on later sessions, and save the
    trained model and results.
    """

    print("Preparing training and testing data...")

    (
        train_records,
        test_records,
        X_train,
        X_test,
    ) = build_ml_datasets()

    print(f"Training sessions: {len(X_train)}")
    print(f"Testing sessions: {len(X_test)}")
    print(f"Number of features: {X_train.shape[1]}")

    # Create the anomaly detection model.
    model = IsolationForest(
        n_estimators=200,
        contamination=0.12,
        random_state=42,
        n_jobs=-1,
    )

    print("\nTraining Isolation Forest...")

    model.fit(X_train)

    print("Training complete.")

    # Isolation Forest produces two useful outputs:
    #
    # predict():
    #     1  = normal
    #     -1 = anomaly
    #
    # decision_function():
    #     larger value = more normal
    #     smaller value = more anomalous

    predictions = model.predict(X_test)
    decision_scores = model.decision_function(X_test)

    results = test_records.copy()

    results["ml_prediction"] = predictions
    results["ml_is_anomaly"] = (predictions == -1).astype(int)
    results["ml_decision_score"] = decision_scores

    # Convert the raw decision score into a more readable 0–100 risk score.
    #
    # Lowest decision score in the test set becomes approximately 100 risk.
    # Highest decision score becomes approximately 0 risk.

    minimum_score = results["ml_decision_score"].min()
    maximum_score = results["ml_decision_score"].max()

    score_range = maximum_score - minimum_score

    if score_range == 0:
        results["ml_risk_score"] = 0.0
    else:
        results["ml_risk_score"] = (
            100
            * (
                maximum_score
                - results["ml_decision_score"]
            )
            / score_range
        ).round(2)

    # Create required folders.
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)

    # Save model and useful metadata.
    model_package = {
        "model": model,
        "feature_columns": list(X_train.columns),
    }

    joblib.dump(model_package, MODEL_PATH)

    # Save scored test sessions.
    results.to_csv(RESULTS_PATH, index=False)

    print(f"\nModel saved to:")
    print(MODEL_PATH)

    print(f"\nScored results saved to:")
    print(RESULTS_PATH)

    print("\nPrediction summary:")
    print(results["ml_is_anomaly"].value_counts())

    if "is_hijacked" in results.columns:
        print("\nActual hijack labels:")
        print(results["is_hijacked"].value_counts())

        comparison = pd.crosstab(
            results["is_hijacked"],
            results["ml_is_anomaly"],
            rownames=["Actual"],
            colnames=["Predicted anomaly"],
        )

        print("\nActual vs predicted:")
        print(comparison)

    print("\nTop 10 most anomalous sessions:")

    display_columns = [
        column
        for column in [
            "session_id",
            "user_id",
            "is_hijacked",
            "attack_type",
            "ml_risk_score",
            "ml_decision_score",
        ]
        if column in results.columns
    ]

    print(
        results
        .sort_values("ml_risk_score", ascending=False)
        [display_columns]
        .head(10)
        .to_string(index=False)
    )


if __name__ == "__main__":
    train_isolation_forest()