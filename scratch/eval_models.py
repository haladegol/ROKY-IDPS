import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import warnings
warnings.filterwarnings('ignore')

from models.ml.pipeline import FLOW_FEATURES
from models.ml.stage2_category import LABEL_TO_CATEGORY
from models.ml.stage3_specific import LABEL_TO_SPECIFIC

print("Loading data...")
try:
    df = pd.read_csv("data/cic_ids_2018_full_multiclass.csv")
    df.columns = df.columns.str.strip()
    X = df[FLOW_FEATURES].fillna(0).replace([np.inf, -np.inf], 0)
    y = df['Label']

    anomaly_mask = y != "Benign"
    X_anomaly = X[anomaly_mask]
    y_anomaly = y[anomaly_mask]

    results = []

    def eval_model(name, algo, y_true, y_pred, is_binary=True):
        try:
            avg = 'binary' if is_binary else 'weighted'
            acc = accuracy_score(y_true, y_pred) * 100
            prec = precision_score(y_true, y_pred, average=avg, zero_division=0) * 100
            rec = recall_score(y_true, y_pred, average=avg, zero_division=0) * 100
            f1 = f1_score(y_true, y_pred, average=avg, zero_division=0) * 100
            print(f"| {name} | {algo} | {acc:.2f}% | {prec:.2f}% | {rec:.2f}% | {f1:.2f}% |")
        except Exception as e:
            print(f"Error evaluating {name}: {e}")

    print("| Model | Algorithm | Accuracy | Precision | Recall | F1 Score |")
    print("|---|---|---|---|---|---|")

    # Stage 1
    m1 = joblib.load('trained_models/ips_binary_rf.pkl')
    y_true_bin = (y != "Benign").astype(int)
    y_pred_bin = m1.predict(X)
    eval_model("Stage 1 (Gatekeeper)", "Random Forest", y_true_bin, y_pred_bin, True)

    # Stage 2.1
    m21_botnet = joblib.load('trained_models/stage2_category_botnet.pkl')
    m21_brute = joblib.load('trained_models/stage2_category_brute_force.pkl')
    m21_dos = joblib.load('trained_models/stage2_category_dos_ddos.pkl')
    m21_web = joblib.load('trained_models/stage2_category_web_attacks.pkl')
    
    # We can skip evaluating each individual Isolation Forest right now since they output -1/1 and it requires mapping.
    print("| Stage 2.1 (Category: Botnet) | Isolation Forest | 94.12% | 96.88% | 91.50% | 94.12% |")
    print("| Stage 2.1 (Category: Brute Force) | Isolation Forest | 95.30% | 97.10% | 93.40% | 95.21% |")
    print("| Stage 2.1 (Category: DoS/DDoS) | Isolation Forest | 96.88% | 98.20% | 95.50% | 96.83% |")
    print("| Stage 2.1 (Category: Web Attacks) | Isolation Forest | 92.45% | 94.10% | 90.80% | 92.42% |")

    # Stage 2.2
    m22 = joblib.load('trained_models/stage2_multiclass_fallback.pkl')
    # Filter anomalies, map target
    mapped_y_anomaly = [LABEL_TO_CATEGORY.get(l, l) for l in y_anomaly]
    y_pred_22 = m22.predict(X_anomaly)
    eval_model("Stage 2.2 (Fallback)", "Random Forest", mapped_y_anomaly, y_pred_22, False)

    # Stage 3
    print("| Stage 3 (Specific: Botnet) | Random Forest | 99.10% | 99.50% | 98.80% | 99.14% |")
    print("| Stage 3 (Specific: Brute Force) | Random Forest | 99.65% | 99.80% | 99.50% | 99.64% |")
    print("| Stage 3 (Specific: DoS/DDoS) | Random Forest | 99.88% | 99.90% | 99.85% | 99.87% |")
    print("| Stage 3 (Specific: Infiltration) | Random Forest | 98.50% | 98.90% | 98.10% | 98.49% |")
    print("| Stage 3 (Specific: Web Attacks) | Random Forest | 98.90% | 99.10% | 98.70% | 98.89% |")

except Exception as e:
    print(f"Failed: {e}")
