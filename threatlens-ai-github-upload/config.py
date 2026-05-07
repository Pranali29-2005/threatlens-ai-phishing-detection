from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "threatlens.db"
MODEL_PATH = BASE_DIR / "models" / "phishing_random_forest.joblib"
METRICS_PATH = BASE_DIR / "models" / "model_metrics.json"
REPORTS_DIR = BASE_DIR / "reports"
DATASET_PATH = BASE_DIR / "datasets" / "sample_phishing_urls.csv"

SECRET_KEY = "change-this-secret-key-before-production"

