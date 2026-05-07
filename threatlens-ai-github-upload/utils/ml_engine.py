import json

import joblib
import pandas as pd

from config import METRICS_PATH, MODEL_PATH
from utils.feature_extractor import extract_features, feature_names


class PhishingModel:
    def __init__(self):
        self.model = None
        self.metrics = {}
        self.load()

    def load(self):
        if MODEL_PATH.exists():
            self.model = joblib.load(MODEL_PATH)
        if METRICS_PATH.exists():
            self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))

    def predict(self, url):
        if self.model is None:
            return "Suspicious", 0.5

        vector = pd.DataFrame([extract_features(url)], columns=feature_names())
        prediction = int(self.model.predict(vector)[0])
        probabilities = self.model.predict_proba(vector)[0]
        confidence = float(max(probabilities))
        label = "Phishing" if prediction == 1 else "Safe"
        return label, confidence
