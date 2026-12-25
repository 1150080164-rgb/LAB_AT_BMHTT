"""Central project configuration for the DT080 pipeline."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
RESULTS_DIR = PROJECT_ROOT / "results"
DB_PATH = DATA_DIR / "sast_mapping.db"
XML_PATH = DATA_DIR / "capec_latest.xml"
MANIFEST_PATH = DATA_DIR / "manifest.json"
REPORTS_PATH = DATA_DIR / "sast_reports.json"
EXPERIMENT_SEEDS = [42, 100, 2026, 7, 1234]
TRAIN_RATIO = 0.50
VAL_RATIO = 0.20
TEST_RATIO = 0.30
TAU_GRID = [round(index * 0.02, 2) for index in range(26)]
MIN_AUTO_ACCEPT_COVERAGE = 0.20
BOOTSTRAP_RESAMPLES = 1000
BOOTSTRAP_SEED = 42
MIN_REVIEW_RATE = 0.15
MAX_REVIEW_RATE = 0.35
MANUAL_LOOKUP_SECONDS = 120.0
AUTOMATED_LOOKUP_SECONDS = 0.05
