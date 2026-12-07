import os
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from .url_utils import extract_url_features

def train_or_retrain_model(csv_path="phishing_data.csv", retrain=False):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    model_path = os.path.join(base_dir, "phishing_url_model.pkl")

    # Load dataset
    csv_path = os.path.abspath(csv_path)
    if not os.path.exists(csv_path):
        print(f"❌ Error: Dataset not found: {csv_path}")
        return

    df = pd.read_csv(csv_path).dropna(subset=["url", "label"])
    required_cols = {"url", "label"}
    if not required_cols.issubset(df.columns):
        print(f"❌ CSV missing required columns: {required_cols - set(df.columns)}")
        return

    X = df["url"].apply(extract_url_features).tolist()
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    if retrain and os.path.exists(model_path):
        print(f"♻️ Retraining existing model: {model_path}")
        model = joblib.load(model_path)
        model.fit(X_train, y_train)
    else:
        print("🚀 Training new model...")
        model = RandomForestClassifier(n_estimators=100, random_state=42)
        model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    print("\n📊 Model Evaluation Report:\n")
    print(classification_report(y_test, y_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))

    joblib.dump(model, model_path)
    print(f"\n✅ Model saved at: {model_path}")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Train or retrain phishing detection model")
    parser.add_argument("--csv", type=str, default="phishing_data.csv", help="Path to CSV dataset")
    parser.add_argument("--retrain", action="store_true", help="Retrain existing model instead of starting fresh")
    args = parser.parse_args()
    train_or_retrain_model(csv_path=args.csv, retrain=args.retrain)
