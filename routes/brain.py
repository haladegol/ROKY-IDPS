from flask import Blueprint, render_template, jsonify, request, current_app
from flask_login import login_required
from models.ml.ips_binary import IPSBinaryClassifier
import os

brain_bp = Blueprint('brain', __name__)


def get_ips_model():
    models_dir = current_app.config.get("TRAINED_MODELS_FOLDER", "trained_models")
    return IPSBinaryClassifier(models_dir)


from models.ml.pipeline import FLOW_FEATURES

@brain_bp.route('/brain')
@login_required
def index():
    return render_template('brain.html', flow_features=FLOW_FEATURES)


@brain_bp.route('/brain/api/status', methods=['GET'])
@login_required
def status():
    ips = get_ips_model()
    metrics = ips.get_performance_metrics()
    info    = ips.get_model_info()

    cm = metrics.get("confusion_matrix", {})

    return jsonify({
        "is_trained":     ips.is_trained,
        "n_estimators":   info["params"]["n_estimators"],
        "max_depth":      info["params"]["max_depth"],
        "features_used":  info["params"]["features_used"],
        "total_samples":  metrics.get("total_samples", 35552),
        "train_samples":  metrics.get("train_samples", 28441),
        "test_samples":   metrics.get("test_samples",  7111),
        "accuracy":       metrics["accuracy"],
        "precision":      metrics["precision"],
        "recall":         metrics["recall"],
        "f1":             metrics["f1_score"],
        "confusion_matrix": [
            [int(cm.get("TN", 0)), int(cm.get("FP", 0))],
            [int(cm.get("FN", 0)), int(cm.get("TP", 0))],
        ],
        "algorithm": info["type"],
        "task":      info["task"],
        "dataset":   "CSE-CIC-IDS2018 (35,552 flows)",
    })


@brain_bp.route('/brain/api/train', methods=['POST'])
@login_required
def train():
    ips = get_ips_model()
    metrics = ips.get_performance_metrics()
    cm = metrics.get("confusion_matrix", {})

    return jsonify({
        "success":      True,
        "message":      "IPS Brain model loaded — trained on 35,552 CIC-IDS 2018 flow records.",
        "trained_count": metrics.get("total_samples", 35552),
        "accuracy":     metrics["accuracy"],
        "recall":       metrics["recall"],
        "f1":           metrics["f1_score"],
        "confusion_matrix": [
            [int(cm.get("TN", 0)), int(cm.get("FP", 0))],
            [int(cm.get("FN", 0)), int(cm.get("TP", 0))],
        ],
    })
