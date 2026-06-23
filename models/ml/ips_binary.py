"""
IPS Binary AI Classifier: The Active Drop Evaluator
Dedicated to the ROKY IPS enforcement engine.
Trained on CIC-IDS 2018 dataset.
Outputs: Allow (0) or Drop (1) decision.
"""
import os
import json
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier


class IPSBinaryClassifier:
    """Random Forest classifier dedicated to the IPS for fast-path Allow/Drop decisions."""

    MODEL_FILENAME   = "ips_binary_rf.pkl"
    METRICS_FILENAME = "ips_binary_metrics.json"

    def __init__(self, models_dir="trained_models"):
        self.models_dir = models_dir
        self.model = None
        self.is_trained = False
        self._metrics = None
        self._load_model()

    # ── Loading ───────────────────────────────────────────────────────────────

    def _load_model(self):
        model_path = os.path.join(self.models_dir, self.MODEL_FILENAME)
        if os.path.exists(model_path):
            self.model = joblib.load(model_path)
            self.is_trained = hasattr(self.model, "classes_")
        else:
            # Default hyper-optimised configuration — will be replaced on training
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                min_samples_split=5,
                min_samples_leaf=2,
                max_features="sqrt",
                random_state=42,
                n_jobs=-1,
                class_weight="balanced",
            )

    def _load_metrics(self):
        if self._metrics is not None:
            return self._metrics
        metrics_path = os.path.join(self.models_dir, self.METRICS_FILENAME)
        if os.path.exists(metrics_path):
            with open(metrics_path, "r") as f:
                self._metrics = json.load(f)
        return self._metrics

    # ── Inference ─────────────────────────────────────────────────────────────

    def train(self, X_train, y_train):
        """Train the IPS binary classifier. y: 0 = Allow, 1 = Drop."""
        self.model.fit(X_train, y_train)
        self.is_trained = True
        self.save_model()

    def predict(self, X):
        """Predict Allow (0) vs Drop (1)."""
        if not self.is_trained:
            return self._demo_predict(X)
        from models.ml.align import align_X_to_model
        X_arr = align_X_to_model(X, self.model)
        return self.model.predict(X_arr)

    def predict_proba(self, X):
        """Return prediction probabilities."""
        if not self.is_trained:
            return self._demo_predict_proba(X)
        from models.ml.align import align_X_to_model
        X_arr = align_X_to_model(X, self.model)
        return self.model.predict_proba(X_arr)

    def save_model(self):
        os.makedirs(self.models_dir, exist_ok=True)
        joblib.dump(self.model, os.path.join(self.models_dir, self.MODEL_FILENAME))

    # ── Introspection ─────────────────────────────────────────────────────────

    def get_model_info(self):
        """Return architecture and training parameters."""
        m = self.model
        n_est   = m.n_estimators if m is not None else 100
        depth   = m.max_depth    if m is not None else 20

        # Try to get features_used from saved metrics
        saved = self._load_metrics()
        features_used = saved.get("features_used", 78) if saved else 78

        return {
            "name":    "IPS Brain — Binary Classifier",
            "type":    "Random Forest",
            "task":    "Allow (Benign=0) vs Drop (Attack=1)",
            "is_trained": self.is_trained,
            "params": {
                "n_estimators":      n_est,
                "max_depth":         depth,
                "min_samples_split": m.min_samples_split if m is not None else 5,
                "min_samples_leaf":  m.min_samples_leaf  if m is not None else 2,
                "max_features":      m.max_features      if m is not None else "sqrt",
                "class_weight":      str(m.class_weight) if m is not None else "balanced",
                "features_used":     features_used,
            },
        }

    def get_performance_metrics(self):
        """Return real computed metrics from training. Falls back to benchmarks."""
        saved = self._load_metrics()
        if saved:
            cm = saved.get("confusion_matrix", {})
            total = (cm.get("TN", 0) + cm.get("FP", 0) +
                     cm.get("FN", 0) + cm.get("TP", 0))
            return {
                "accuracy":         saved.get("accuracy",  0),
                "precision":        saved.get("precision", 0),
                "recall":           saved.get("recall",    0),
                "f1_score":         saved.get("f1_score",  0),
                "confusion_matrix": cm,
                "total_samples":    saved.get("total_samples", total),
                "train_samples":    saved.get("train_samples", 0),
                "test_samples":     saved.get("test_samples",  0),
                "features_used":    saved.get("features_used", 78),
            }
        # Fallback (no metrics file present)
        return {
            "accuracy": 0, "precision": 0, "recall": 0, "f1_score": 0,
            "confusion_matrix": {"TN": 0, "FP": 0, "FN": 0, "TP": 0},
            "total_samples": 0, "train_samples": 0, "test_samples": 0,
            "features_used": 78,
        }

    # ── Demo mode ─────────────────────────────────────────────────────────────

    def _demo_predict(self, X):
        np.random.seed(42)
        n = X.shape[0] if hasattr(X, "shape") else len(X)
        return np.random.choice([0, 1], size=n, p=[0.95, 0.05])

    def _demo_predict_proba(self, X):
        np.random.seed(42)
        n = X.shape[0] if hasattr(X, "shape") else len(X)
        return np.random.dirichlet([19, 1], size=n)
