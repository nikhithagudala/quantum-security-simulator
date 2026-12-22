from pathlib import Path
import random

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "eve_detector.pkl"


def simulate(eve):
    total = random.randint(50, 500)          # number of bits compared
    error_rate = random.uniform(0.0, 0.08)   # normal channel noise
    if eve:
        error_rate += 0.25 * random.uniform(0.2, 1.0)
    errors = sum(random.random() < error_rate for _ in range(total))
    return [100 * errors / total]


def train():
    labels = [i % 2 for i in range(4000)]    # 0 = normal, 1 = Eve
    data = [simulate(label) for label in labels]
    x_train, x_test, y_train, y_test = train_test_split(
        data, labels, test_size=0.2, random_state=42)

    model = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42)
    model.fit(x_train, y_train)
    print(classification_report(y_test, model.predict(x_test)))

    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print("Saved:", MODEL_PATH)


def predict_eve(qber_percent):
    model = joblib.load(MODEL_PATH)
    return float(model.predict_proba([[qber_percent]])[0][1])


if __name__ == "__main__":
    train()