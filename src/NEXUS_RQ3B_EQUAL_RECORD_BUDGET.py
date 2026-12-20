# ==================================================================================================
# NEXUS RQ3B — EQUAL UNIQUE-RECORD-BUDGET EVIDENCE ACQUISITION
# Standalone Google Colab cell/script. Does NOT rerun the original RQ3 experiment.
#
# REQUIRED INPUT (read directly from mounted Google Drive; no PC download):
#   /content/drive/MyDrive/NEXUS/03_RESULTS/NEXUS_RQ3_RESULTS/
#       RQ3_EVIDENCE_ACQUISITION_20261219_184429/
#   The run folder must contain all three audits/<dataset>_sample_audit.csv.gz files.
#   Saved model bundles are used when present; otherwise they are rebuilt on TRAIN only.
#
# RQ3B PURPOSE:
#   Compare the five original policies while holding the investigation cost constant in
#   UNIQUE reference event records inspected, rather than the number of node queries.
#
# BUDGETS:
#   1%, 2%, 5%, and 10% of each dataset's fixed reference TEST event population.
#   These fractions are fixed before inspecting hidden labels and are identical across policies
#   within each dataset / corruption episode.
#
# RETRIEVAL MODEL:
#   A queried observed node returns its incident records from the independent retained
#   reference-evidence oracle. Records are deduplicated by event_row_id. To enforce an exact
#   record budget, responses are paginated in ascending event_row_id order and the final page
#   is truncated at the remaining budget. Repeated/overlapping records are counted separately
#   as duplicate-return overhead, but do not consume the unique-record budget.
#
# CRITICAL INTERPRETATION LIMITS:
#   - This remains an oracle/backfill simulation, not reconstruction from the same lossy stream.
#   - Event labels are ThreaTrace NODE-level endpoint-touch proxies, not verified event-level truth.
#   - Synthetic corruption does not establish real-world collector failure distributions.
#   - Random draws are averaged within each corruption episode and are not treated as extra
#     independent episodes.
#   - The saved sample audit contains labels, but labels are held out from all ranking inputs.
# ==================================================================================================

import os, sys, re, json, time, math, random, shutil, zipfile, warnings, hashlib, subprocess
from pathlib import Path
from collections import defaultdict
from datetime import datetime
import importlib.util
from importlib import metadata as _metadata

warnings.filterwarnings("ignore", category=FutureWarning)

# ------------------------------------ DEPENDENCIES -------------------------------------------------
_REQUIRED = {
    "numpy": "numpy",
    "pandas": "pandas",
    "sklearn": "scikit-learn",
    "scipy": "scipy",
    "joblib": "joblib",
    "matplotlib": "matplotlib",
    "psutil": "psutil",
    "IPython": "ipython",
    "tabulate": "tabulate",
    "duckdb": "duckdb==1.3.2",
    "yacs": "yacs",
}
_missing = [pkg for module, pkg in _REQUIRED.items() if importlib.util.find_spec(module) is None]
if _missing:
    print("[SETUP] Installing missing dependencies:", _missing, flush=True)
    subprocess.check_call([
        sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *_missing
    ])
else:
    print("[SETUP] Required Python dependencies already available; installed versions will be preserved.", flush=True)

# Match the DuckDB engine used by RQ3A so deterministic partition sampling is reproducible.
try:
    _duckdb_version = _metadata.version("duckdb")
except Exception:
    _duckdb_version = None
if _duckdb_version != "1.3.2":
    subprocess.check_call([
        sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "duckdb==1.3.2"
    ])

import numpy as np
import pandas as pd
import joblib
import psutil
import matplotlib.pyplot as plt
from scipy.stats import wilcoxon
from IPython.display import display, Markdown
from sklearn.ensemble import IsolationForest, RandomForestClassifier  # required to deserialize saved models
import duckdb
if duckdb.__version__ != "1.3.2":
    raise RuntimeError(f"RQ3A used DuckDB 1.3.2; current version is {duckdb.__version__}. Exact sample reconstruction stopped.")

# PIDSMaker is needed only to read its versioned dataset split configuration.
# Install without dependencies so the active PyTorch/CUDA environment is untouched.
try:
    from importlib import metadata as _metadata
    _pidsmaker_version = _metadata.version("pidsmaker")
except Exception:
    _pidsmaker_version = None
if _pidsmaker_version != "6.0.0":
    subprocess.check_call([
        sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
        "--no-deps", "pidsmaker==6.0.0"
    ])
from pidsmaker.config.config import DATASET_DEFAULT_CONFIG

# ------------------------------------ CONFIGURATION ------------------------------------------------
SEED = 42
MAX_EVENTS_PER_15M = 140  # exact deterministic sample cap used to reconstruct the original RQ3A population
CORRUPTION_REPEATS = 25
RANDOM_DRAWS = 20
DROP_SEVERITIES = [0.15, 0.30, 0.50]
RQ3_FAULT_MODES = ["random_event_loss", "burst_loss", "event_type_dependent_loss"]
COMBINED_ACTIVITY_WEIGHT = 0.60
COMBINED_RELIABILITY_WEIGHT = 0.40
BOOTSTRAP_REPS = 3000
N_ESTIMATORS = 120
IF_MAX_SAMPLES = 4096
MODEL_SEEDS = [17, 42, 73]
MAX_FAULT_TRAIN_ROWS_PER_EPISODE = 5000
MAX_FAULT_MODEL_TRAIN_ROWS = 50000
BOOTSTRAP_SEED = 20261220
RECORD_BUDGET_FRACTIONS = [0.01, 0.02, 0.05, 0.10]

DATASETS = [
    {"name": "FIVEDIRECTIONS_E3", "slug": "fivedirections_e3", "gt_dir": "E3-FIVEDIRECTIONS", "platform": "Windows"},
    {"name": "THEIA_E3", "slug": "theia_e3", "gt_dir": "E3-THEIA", "platform": "Linux"},
    {"name": "CADETS_E3", "slug": "cadets_e3", "gt_dir": "E3-CADETS", "platform": "FreeBSD"},
]
POLICIES = [
    "activity_only", "reliability_only", "combined_activity_reliability", "degree_based", "random"
]
RANKING_COLUMNS = {
    "activity_only": "activity_score",
    "reliability_only": "reliability_score",
    "combined_activity_reliability": "combined_score",
    "degree_based": "observed_incident_event_degree",
}
SELECTION_COLUMNS = ["src_id", "dst_id", "activity_rank", "fault_probability"]
FORBIDDEN_SELECTION_TOKENS = {
    "y_event", "y_attack_window_proxy", "gt_label", "ground_truth", "event_uuid",
    "event_row_id", "_fault_event", "hidden", "threatrace", "label", "split"
}
ACT_NUM = [
    "prior_src_count_log", "prior_dst_count_log", "prior_pair_count_log", "prior_minute_count_log",
    "src_interarrival_log", "hour_sin", "hour_cos"
]
ACT_CAT = [f"op_{i:02d}" for i in range(16)] + [f"src_type_{i:02d}" for i in range(4)] + [f"dst_type_{i:02d}" for i in range(4)]
ACT_COLS = ACT_NUM + ACT_CAT
OBS_COLS = [
    "obs_src_gap_log", "obs_src_gap_ratio_log", "obs_arrival_delay_log", "obs_arrival_delay_negative",
    "obs_missing_op", "obs_missing_src_type", "obs_missing_dst_type", "obs_missing_attr_fraction",
    "obs_src_window_rate_ratio_log", "obs_global_window_rate_ratio_log", "obs_out_of_order"
]
TRAIN_RELIABILITY_FAULT_MODES = [
    "random_event_loss", "burst_loss", "source_specific_loss",
    "event_type_dependent_loss", "delayed_events", "clock_drift", "incomplete_attributes"
]
DROP_MODES = {"random_event_loss", "burst_loss", "source_specific_loss", "event_type_dependent_loss"}

# ------------------------------------ COLAB / STORAGE ------------------------------------------------
# This cell reads the exact RQ3A run identified in the user's completed-run log.
# It does not download datasets or rerun the RQ3A experiment. If a serialized CSV audit has
# lost rows or invalid timestamps, it reconstructs the same deterministic sample from the
# already-downloaded Parquet partitions using the exact RQ3A sampling procedure.
try:
    from google.colab import drive
except Exception as exc:
    raise RuntimeError("This RQ3B cell is designed for Google Colab with Google Drive mounted.") from exc

drive.mount("/content/drive", force_remount=False)

MYDRIVE = Path("/content/drive/MyDrive")
if not MYDRIVE.is_dir():
    raise RuntimeError("Google Drive did not mount at /content/drive/MyDrive. RQ3B stopped before reading or writing files.")

PROJECT_ROOT = MYDRIVE / "NEXUS"
DATA_ROOT = PROJECT_ROOT / "01_DATASETS" / "NEXUS_DATASETS"
PIDSMaker_SOURCE = PROJECT_ROOT / "02_SOURCE" / "PIDSMaker_source"
RQ3A_PARENT = PROJECT_ROOT / "03_RESULTS" / "NEXUS_RQ3_RESULTS"
RQ3A_RUN_STAMP = "20261219_184429"
ARTIFACT_ROOT = RQ3A_PARENT / f"RQ3_EVIDENCE_ACQUISITION_{RQ3A_RUN_STAMP}"
AUDIT_DIR = ARTIFACT_ROOT / "audits"

if not PROJECT_ROOT.is_dir():
    raise FileNotFoundError(f"NEXUS project root not found: {PROJECT_ROOT}")
if not ARTIFACT_ROOT.is_dir():
    raise FileNotFoundError(
        "The exact completed RQ3A output folder from your attached run log was not found.\n"
        f"Expected: {ARTIFACT_ROOT}\n"
        "Do not rerun RQ3A yet. Check that Google Drive is mounted and that this folder still exists."
    )

DATASET_AUDIT_FILES = {
    ds["name"]: AUDIT_DIR / f"{ds['slug']}_sample_audit.csv.gz" for ds in DATASETS
}
MISSING_AUDITS = [str(p) for p in DATASET_AUDIT_FILES.values() if not p.is_file()]
if MISSING_AUDITS:
    raise FileNotFoundError(
        "RQ3B requires all three saved RQ3A sampled-population audit files. Missing:\n  - " +
        "\n  - ".join(MISSING_AUDITS)
    )

print("[INPUT] Using the exact completed RQ3A run:", ARTIFACT_ROOT, flush=True)
for name, path in DATASET_AUDIT_FILES.items():
    model_path = AUDIT_DIR / f"{next(ds['slug'] for ds in DATASETS if ds['name'] == name)}_rq3_models.joblib"
    print(f"  {name}: sample audit={'FOUND' if path.is_file() else 'MISSING'} | saved model={'FOUND' if model_path.is_file() else 'NOT FOUND (TRAIN-only rebuild fallback)'}", flush=True)

# RQ3B outputs remain inside the established NEXUS project hierarchy on Drive.
OUT_PARENT = RQ3A_PARENT / "RQ3B_EQUAL_RECORD_BUDGET"
OUT_PARENT.mkdir(parents=True, exist_ok=True)

# Pick up an interrupted run with the same immutable configuration; otherwise create a new run folder.
RQ3B_CONFIG = {
    "study": "NEXUS RQ3B — equal unique-reference-event-record-budget evidence acquisition",
    "rq3b_code_revision": "2026-12-20-population-reconstruction-audit-fix-v2",
    "population_restore": "rebuild deterministic RQ3A samples from already-downloaded official Parquet partitions if serialized audit rows/timestamps are incomplete; verify against the run-log population counts before analysis",
    "seed": SEED,
    "iforest_n_estimators": N_ESTIMATORS,
    "iforest_max_samples": IF_MAX_SAMPLES,
    "model_seeds": MODEL_SEEDS,
    "combined_activity_weight": COMBINED_ACTIVITY_WEIGHT,
    "combined_reliability_weight": COMBINED_RELIABILITY_WEIGHT,
    "train_reliability_fault_modes": TRAIN_RELIABILITY_FAULT_MODES,
    "max_fault_train_rows_per_episode": MAX_FAULT_TRAIN_ROWS_PER_EPISODE,
    "max_fault_model_train_rows": MAX_FAULT_MODEL_TRAIN_ROWS,
    "source_rq3a_run": str(ARTIFACT_ROOT),
    "source_sample_audits": {name: str(path) for name, path in DATASET_AUDIT_FILES.items()},
    "output_parent": str(OUT_PARENT),
    "fault_modes": RQ3_FAULT_MODES,
    "severities": DROP_SEVERITIES,
    "corruption_repetitions": CORRUPTION_REPEATS,
    "random_draws_per_episode": RANDOM_DRAWS,
    "record_budget_fractions": RECORD_BUDGET_FRACTIONS,
    "policies": POLICIES,
    "deduplication_key": "event_row_id",
    "reference_population": "fixed full sampled TEST interval deterministically reconstructed from the already-downloaded original RQ3A Parquet source using the exact RQ3A procedure; verified against RQ3A completion-log counts",
    "model_restoration": "reuse saved RQ3A models only when serialized audit event identities match deterministic reconstruction; otherwise rebuild the same estimators on reconstructed TRAIN only",
    "query_candidate_nodes": "endpoints of actually observed TEST events only",
    "retrieval_order": "ascending event_row_id; deterministic label-independent pagination",
    "record_budget_semantics": "exact unique reference TEST event records inspected; duplicates tracked separately",
    "precision_definition": "hidden attack-proxy-positive records recovered divided by all unique reference records inspected at the budget",
    "conditional_precision_definition": "hidden attack-proxy-positive records recovered divided by hidden records recovered; diagnostic only",
    "recovery_oracle": "independent retained reference-evidence source; not same-stream reconstruction",
    "event_label_definition": "ThreaTrace node-level endpoint-touch proxy, not verified event-level ground truth",
    "bootstrap_repetitions": BOOTSTRAP_REPS,
    "multiple_comparison": "Holm correction across all 18 primary paired tests (3 datasets x 3 competitors x 2 metrics)",
}
CONFIG_SIGNATURE = hashlib.sha256(json.dumps(RQ3B_CONFIG, sort_keys=True).encode()).hexdigest()

matching_runs = []
for candidate in OUT_PARENT.glob("RUN_*"):
    config_file = candidate / "rq3b_configuration.json"
    if candidate.is_dir() and config_file.is_file():
        try:
            saved = json.loads(config_file.read_text(encoding="utf-8"))
            if saved.get("signature") == CONFIG_SIGNATURE:
                matching_runs.append(candidate)
        except Exception:
            continue

if matching_runs:
    OUT = max(matching_runs, key=lambda p: p.stat().st_mtime)
    print(f"[RESUME] Reusing previous RQ3B run with matching configuration: {OUT}", flush=True)
else:
    RUN_STAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
    OUT = OUT_PARENT / f"RUN_{RUN_STAMP}"
    suffix = 1
    while OUT.exists():
        OUT = OUT_PARENT / f"RUN_{RUN_STAMP}_{suffix}"
        suffix += 1
    print(f"[OUTPUT] Creating new RQ3B run directory: {OUT}", flush=True)

OUT.mkdir(parents=True, exist_ok=True)
FIG_DIR = OUT / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)
RAW_METRICS_PATH = OUT / "rq3b_episode_metrics_raw.csv"
CONFIG_PATH = OUT / "rq3b_configuration.json"
CONFIG_PATH.write_text(json.dumps({"signature": CONFIG_SIGNATURE, **RQ3B_CONFIG}, indent=2), encoding="utf-8")

# ------------------------------------ SMALL UTILITIES ------------------------------------------------
def percentile_rank(reference, values):
    ref = np.sort(np.asarray(reference, dtype=float))
    vals = np.asarray(values, dtype=float)
    if not len(ref):
        return np.zeros(len(vals), dtype=float)
    return np.searchsorted(ref, vals, side="right") / float(len(ref))


def init_observation_columns(frame):
    d = frame.copy()
    d["obs_ts"] = pd.to_datetime(d["ts_utc"], utc=True, errors="coerce")
    d["arrival_ts"] = d["ts_utc"] + pd.to_timedelta(1.0, unit="s")
    for column in ["operation", "src_type", "dst_type"]:
        d[f"{column}_missing"] = d[column].isna() | d[column].astype(str).isin(["UNKNOWN", "None", "nan"])
    return d


def onehot_hashed(frame, column, prefix, buckets):
    values = frame[column].fillna("UNKNOWN").astype(str)
    hashed = pd.util.hash_pandas_object(values, index=False).to_numpy(dtype=np.uint64)
    bucket_ids = (hashed % np.uint64(buckets)).astype(np.int16)
    for j in range(buckets):
        frame[f"{prefix}_{j:02d}"] = (bucket_ids == j).astype(np.float32)


def train_reference_stats(train_frame):
    d = train_frame.sort_values(["ts_utc", "event_uuid"], kind="mergesort").copy()
    previous = d.groupby("src_id", sort=False).ts_utc.shift(1)
    gap = (d.ts_utc - previous).dt.total_seconds()
    median_gap = gap[(gap > 0) & np.isfinite(gap)].median()
    global_gap = float(median_gap) if pd.notna(median_gap) and median_gap > 0 else 60.0
    src_gap = {}
    for key, values in pd.DataFrame({"src": d.src_id.astype(str), "gap": gap}).dropna().groupby("src").gap:
        positive = values[(values > 0) & np.isfinite(values)]
        if len(positive) >= 3:
            src_gap[str(key)] = float(positive.median())
    windows = (d.ts_utc.astype("int64") // (900 * 10**9)).astype(str)
    src_window = pd.DataFrame({"src": d.src_id.astype(str), "window": windows}).groupby(["src", "window"]).size()
    src_window_median = src_window.groupby(level=0).median().to_dict() if len(src_window) else {}
    global_window_counts = pd.Series(windows).value_counts()
    global_window_median = float(global_window_counts.median()) if len(global_window_counts) else 1.0
    op_counts = d.operation.fillna("UNKNOWN").astype(str).value_counts().to_dict()
    return {
        "global_gap": global_gap, "src_gap": src_gap, "src_window_median": src_window_median,
        "global_window_median": max(1.0, global_window_median), "n_train": max(1, len(d)),
        "arrival_baseline_seconds": 1.0, "op_counts": op_counts
    }


def build_feature_bundle(frame, refstats):
    # Match the original RQ3A feature pipeline exactly.
    d = init_observation_columns(frame) if "obs_ts" not in frame else frame.copy()
    d["obs_ts"] = pd.to_datetime(d["obs_ts"], utc=True, errors="coerce")
    d["arrival_ts"] = pd.to_datetime(d["arrival_ts"], utc=True, errors="coerce")
    d = d.sort_values(["arrival_ts", "event_uuid"], kind="mergesort").reset_index(drop=True)
    feature_time = d["obs_ts"].fillna(d["arrival_ts"])
    d["prior_src_count_log"] = np.log1p(d.groupby("src_id", sort=False).cumcount()).astype(np.float32)
    d["prior_dst_count_log"] = np.log1p(d.groupby("dst_id", sort=False).cumcount()).astype(np.float32)
    pair = d.src_id.astype(str) + "\x1f" + d.dst_id.astype(str)
    d["prior_pair_count_log"] = np.log1p(pair.groupby(pair, sort=False).cumcount()).astype(np.float32)
    minute = feature_time.dt.floor("min").astype(str)
    d["prior_minute_count_log"] = np.log1p(minute.groupby(minute, sort=False).cumcount()).astype(np.float32)
    previous_src = feature_time.groupby(d.src_id, sort=False).shift(1)
    interarrival = (feature_time - previous_src).dt.total_seconds()
    d["src_interarrival_log"] = np.log1p(interarrival.clip(lower=0).fillna(0)).astype(np.float32)
    hour = feature_time.dt.hour.astype(float) + feature_time.dt.minute.astype(float) / 60 + feature_time.dt.second.astype(float) / 3600
    d["hour_sin"] = np.sin(2 * np.pi * hour / 24).astype(np.float32)
    d["hour_cos"] = np.cos(2 * np.pi * hour / 24).astype(np.float32)
    for column, prefix, buckets in [("operation", "op", 16), ("src_type", "src_type", 4), ("dst_type", "dst_type", 4)]:
        d[column] = d[column].fillna("UNKNOWN").astype(str)
        onehot_hashed(d, column, prefix, buckets)
    activity = d[ACT_COLS].replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32)

    gap_seconds = interarrival.fillna(refstats["global_gap"]).clip(lower=0)
    expected_gap = np.array([refstats["src_gap"].get(str(src), refstats["global_gap"]) for src in d.src_id], dtype=float)
    gap_ratio = (gap_seconds.to_numpy() + 1.0) / (expected_gap + 1.0)
    delay = (d["arrival_ts"] - d["obs_ts"]).dt.total_seconds().fillna(refstats["arrival_baseline_seconds"]).to_numpy()
    delay = delay - float(refstats["arrival_baseline_seconds"])
    miss_op = d.get("operation_missing", pd.Series(False, index=d.index)).fillna(False).astype(float).to_numpy()
    miss_src = d.get("src_type_missing", pd.Series(False, index=d.index)).fillna(False).astype(float).to_numpy()
    miss_dst = d.get("dst_type_missing", pd.Series(False, index=d.index)).fillna(False).astype(float).to_numpy()
    observed_window = feature_time.dt.floor("15min").astype("int64").astype(str)
    src_window_count = (d.groupby([d.src_id.astype(str), observed_window], sort=False).cumcount() + 1).to_numpy(float)
    global_window_count = (observed_window.groupby(observed_window, sort=False).cumcount() + 1).to_numpy(float)
    expected_src_window = np.array([
        refstats["src_window_median"].get(str(src), refstats["global_window_median"]) for src in d.src_id
    ], dtype=float)
    src_rate_ratio = (src_window_count + 0.5) / (expected_src_window + 0.5)
    global_rate_ratio = (global_window_count + 0.5) / (refstats["global_window_median"] + 0.5)
    out_of_order = (interarrival.fillna(0) < 0).astype(float).to_numpy()
    observation = pd.DataFrame({
        "obs_src_gap_log": np.log1p(gap_seconds.to_numpy()),
        "obs_src_gap_ratio_log": np.log1p(np.clip(gap_ratio, 0, 1e6)),
        "obs_arrival_delay_log": np.sign(delay) * np.log1p(np.abs(delay)),
        "obs_arrival_delay_negative": (delay < 0).astype(float),
        "obs_missing_op": miss_op, "obs_missing_src_type": miss_src, "obs_missing_dst_type": miss_dst,
        "obs_missing_attr_fraction": (miss_op + miss_src + miss_dst) / 3.0,
        "obs_src_window_rate_ratio_log": np.log1p(np.clip(src_rate_ratio, 0, 1e6)),
        "obs_global_window_rate_ratio_log": np.log1p(np.clip(global_rate_ratio, 0, 1e6)),
        "obs_out_of_order": out_of_order
    }, index=d.index).replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32)
    return d, activity, observation


def score_iforest_ensemble(models, matrix):
    return np.mean(np.vstack([-model.score_samples(matrix) for model in models]), axis=0)


def fit_iforest(activity_matrix, seed):
    if len(activity_matrix) < 2:
        raise RuntimeError("Insufficient TRAIN events for Isolation Forest")
    model = IsolationForest(
        n_estimators=N_ESTIMATORS, max_samples=min(IF_MAX_SAMPLES, len(activity_matrix)),
        contamination="auto", random_state=int(seed), n_jobs=2
    )
    model.fit(activity_matrix)
    return model


def event_type_signature(frame):
    return (
        frame.operation.fillna("UNKNOWN").astype(str) + "|" +
        frame.src_type.fillna("UNKNOWN").astype(str) + "|" +
        frame.dst_type.fillna("UNKNOWN").astype(str)
    )


def simulate_fault(frame, mode, severity, seed):
    rng = np.random.default_rng(int(seed))
    d = init_observation_columns(frame)
    d["_fault_event"] = False
    hidden = d.iloc[0:0].copy()
    target = int(round(len(d) * float(severity)))
    if mode in DROP_MODES and len(d):
        if mode == "random_event_loss":
            mask = rng.random(len(d)) < severity
        elif mode == "burst_loss":
            ts = pd.to_datetime(d.ts_utc, utc=True)
            bins = (ts.astype("int64") // (900 * 10**9)).to_numpy(dtype=np.int64)
            unique_bins = np.unique(bins)
            runs, run_start = [], 0
            if len(unique_bins):
                for j in range(1, len(unique_bins)):
                    if unique_bins[j] != unique_bins[j - 1] + 1:
                        runs.append(unique_bins[run_start:j])
                        run_start = j
                runs.append(unique_bins[run_start:])
            groups = []
            for run in runs:
                idx = np.flatnonzero(np.isin(bins, run))
                if len(idx):
                    idx = idx[np.argsort(ts.iloc[idx].astype("int64").to_numpy(), kind="mergesort")]
                    groups.append(idx)
            if groups:
                eligible = [idx for idx in groups if len(idx) >= max(1, target)]
                pool = eligible if eligible else [max(groups, key=len)]
                chosen = pool[int(rng.integers(0, len(pool)))]
                drop_n = min(max(1, target), len(chosen), max(0, len(d) - 1))
                mask = np.zeros(len(d), dtype=bool)
                if drop_n:
                    start_idx = int(rng.integers(0, len(chosen) - drop_n + 1))
                    mask[chosen[start_idx:start_idx + drop_n]] = True
            else:
                mask = np.zeros(len(d), dtype=bool)
        elif mode == "source_specific_loss":
            freq = d.src_id.astype(str).value_counts()
            source_order = freq.index.to_numpy().copy()
            rng.shuffle(source_order)
            chosen, removed = [], 0
            for src in source_order:
                chosen.append(src)
                removed += int(freq.loc[src])
                if removed >= target:
                    break
            mask = d.src_id.astype(str).isin(chosen).to_numpy()
        else:  # event_type_dependent_loss
            operations = d.operation.fillna("UNKNOWN").astype(str)
            counts = operations.value_counts()
            rank = counts.rank(method="average", pct=True)
            weights = {op: float(0.5 + 1.5 * (1 - rank.loc[op])) for op in counts.index}
            w = np.array([weights.get(op, 1.0) for op in operations], dtype=float)
            probabilities = np.clip(float(severity) * w / max(float(w.mean()), 1e-9), 0.0, 0.95)
            mask = rng.random(len(d)) < probabilities
        mask = np.asarray(mask, dtype=bool)
        if len(d) and mask.all():
            mask[int(rng.integers(0, len(mask)))] = False
        d.loc[mask, "_fault_event"] = True
        hidden = d.loc[mask].copy()
        d = d.loc[~mask].copy()
    elif mode == "delayed_events":
        affected = rng.random(len(d)) < severity
        delays = rng.uniform(30, 600, size=len(d))
        d.loc[affected, "arrival_ts"] += pd.to_timedelta(delays[affected], unit="s")
        d.loc[affected, "_fault_event"] = True
    elif mode == "clock_drift":
        sources = d.src_id.astype(str).unique()
        affected_sources = set(rng.choice(sources, size=max(1, int(len(sources) * min(0.5, severity))), replace=False).tolist()) if len(sources) else set()
        t0 = d.ts_utc.min() if len(d) else pd.Timestamp.now(tz="UTC")
        span = max(1.0, (d.ts_utc.max() - t0).total_seconds()) if len(d) else 1.0
        for src in affected_sources:
            idx = d.index[d.src_id.astype(str) == src]
            offset = float(rng.uniform(-1, 1) * max(30.0, 600.0 * severity))
            progress = (d.loc[idx, "ts_utc"] - t0).dt.total_seconds().to_numpy() / span
            drift = offset + progress * offset * 0.5
            d.loc[idx, "obs_ts"] += pd.to_timedelta(drift, unit="s")
            d.loc[idx, "_fault_event"] = True
    elif mode == "incomplete_attributes":
        for column in ["operation", "src_type", "dst_type"]:
            mask = rng.random(len(d)) < severity
            d.loc[mask, f"{column}_missing"] = True
            d.loc[mask, column] = None
            d.loc[mask, "_fault_event"] = True
    else:
        raise ValueError(f"Unknown observation fault mode: {mode}")
    d["obs_ts"] = pd.to_datetime(d.obs_ts, utc=True, errors="coerce")
    d["arrival_ts"] = pd.to_datetime(d.arrival_ts, utc=True, errors="coerce")
    meta = {
        "mode": mode, "requested_severity": float(severity),
        "actual_drop_fraction": float(len(hidden) / max(1, len(frame))),
        "affected_observed_fraction": float(d._fault_event.mean()) if len(d) else 0.0,
        "input_events": int(len(frame)), "observed_events": int(len(d)), "hidden_events": int(len(hidden))
    }
    return d, hidden, meta


def train_reliability_model(train_frame, refstats, seed):
    """Same clean-vs-synthetic-observation-fault training recipe as original RQ3; TRAIN only."""
    rng = np.random.default_rng(int(seed))
    clean = init_observation_columns(train_frame)
    _, _, clean_obs = build_feature_bundle(clean, refstats)
    n = min(MAX_FAULT_TRAIN_ROWS_PER_EPISODE, len(clean_obs))
    idx = rng.choice(len(clean_obs), size=n, replace=False) if len(clean_obs) > n else np.arange(len(clean_obs))
    x_parts = [clean_obs.iloc[idx].to_numpy(np.float32)]
    y_parts = [np.zeros(len(idx), dtype=np.int8)]
    for j, mode in enumerate(TRAIN_RELIABILITY_FAULT_MODES):
        corrupted, _, _ = simulate_fault(train_frame, mode, 0.25, seed + 100 + j)
        if len(corrupted) < 10:
            continue
        _, _, corrupted_obs = build_feature_bundle(corrupted, refstats)
        n_corrupt = min(MAX_FAULT_TRAIN_ROWS_PER_EPISODE, len(corrupted_obs))
        idx_corrupt = rng.choice(len(corrupted_obs), size=n_corrupt, replace=False) if len(corrupted_obs) > n_corrupt else np.arange(len(corrupted_obs))
        x_parts.append(corrupted_obs.iloc[idx_corrupt].to_numpy(np.float32))
        y_parts.append(np.ones(len(idx_corrupt), dtype=np.int8))
    X = np.vstack(x_parts)
    y = np.concatenate(y_parts)
    if len(np.unique(y)) < 2:
        raise RuntimeError("TRAIN-only reliability model could not obtain clean and corrupted examples")
    if len(y) > MAX_FAULT_MODEL_TRAIN_ROWS:
        clean_idx = np.where(y == 0)[0]
        fault_idx = np.where(y == 1)[0]
        take_clean = rng.choice(clean_idx, size=min(len(clean_idx), MAX_FAULT_MODEL_TRAIN_ROWS // 2), replace=False)
        take_fault = rng.choice(fault_idx, size=min(len(fault_idx), MAX_FAULT_MODEL_TRAIN_ROWS - len(take_clean)), replace=False)
        keep = np.concatenate([take_clean, take_fault])
        X, y = X[keep], y[keep]
    model = RandomForestClassifier(
        n_estimators=100, max_depth=14, min_samples_leaf=10,
        class_weight="balanced_subsample", n_jobs=2, random_state=int(seed)
    )
    model.fit(X, y)
    return model


def build_node_rankings(selection_events):
    if list(selection_events.columns) != SELECTION_COLUMNS:
        raise RuntimeError(f"Selection input columns differ from allowlist: {list(selection_events.columns)}")
    bad = [c for c in selection_events.columns if any(t in c.lower() for t in FORBIDDEN_SELECTION_TOKENS)]
    if bad:
        raise RuntimeError(f"Forbidden information reached selection function: {bad}")
    src = pd.DataFrame({
        "node_id": selection_events.src_id.astype(str).to_numpy(),
        "neighbor_id": selection_events.dst_id.astype(str).to_numpy(),
        "activity_rank": selection_events.activity_rank.to_numpy(float),
        "fault_probability": selection_events.fault_probability.to_numpy(float),
    })
    dst = pd.DataFrame({
        "node_id": selection_events.dst_id.astype(str).to_numpy(),
        "neighbor_id": selection_events.src_id.astype(str).to_numpy(),
        "activity_rank": selection_events.activity_rank.to_numpy(float),
        "fault_probability": selection_events.fault_probability.to_numpy(float),
    })
    event_combined = (
        COMBINED_ACTIVITY_WEIGHT * selection_events.activity_rank.to_numpy(float) +
        COMBINED_RELIABILITY_WEIGHT * selection_events.fault_probability.to_numpy(float)
    )
    src["event_combined_score"] = event_combined
    dst["event_combined_score"] = event_combined
    incident = pd.concat([src, dst], ignore_index=True)
    return incident.groupby("node_id", as_index=False).agg(
        activity_score=("activity_rank", "max"),
        reliability_score=("fault_probability", "max"),
        combined_score=("event_combined_score", "max"),
        observed_incident_event_degree=("neighbor_id", "size"),
        unique_observed_neighbours=("neighbor_id", "nunique"),
    )


def stable_ranking(node_table, score_column):
    return node_table.sort_values(
        [score_column, "node_id"], ascending=[False, True], kind="mergesort"
    ).node_id.astype(str).tolist()


# ---------------- RECONSTRUCT / VERIFY THE EXACT RQ3A SAMPLED POPULATIONS ----------------------------
# The first RQ3B attempt exposed a CSV restoration problem: 74 FIVEDIRECTIONS records were dropped
# after timestamp parsing with errors="coerce". Do NOT silently discard these records. Recreate the
# deterministic sampled populations from the already-downloaded Parquet files using the exact RQ3A
# sampling/splitting/ThreaTrace-mapping procedure. This is population restoration only: it does NOT
# rerun the RQ3A models, corruption episodes, rankings, or evaluation experiment.
EXPECTED_RQ3A_POPULATION = {
    "FIVEDIRECTIONS_E3": {"total": 80640, "train": 40320, "validation": 13440, "test": 26880, "test_proxy_positive": 3031},
    "THEIA_E3": {"total": 63316, "train": 28420, "validation": 5356, "test": 29540, "test_proxy_positive": 469},
    "CADETS_E3": {"total": 133700, "train": 81760, "validation": 13440, "test": 38500, "test_proxy_positive": 5340},
}

if not DATA_ROOT.is_dir():
    raise FileNotFoundError(f"Saved NEXUS datasets folder is missing: {DATA_ROOT}. RQ3B will not download or rerun RQ3A.")
if not (PIDSMaker_SOURCE / "ground_truth").is_dir():
    raise FileNotFoundError(
        f"Saved PIDSMaker ground-truth source is missing: {PIDSMaker_SOURCE / 'ground_truth'}. "
        "Restore the existing PIDSMaker_source folder under NEXUS/02_SOURCE; RQ3B will not silently substitute labels."
    )


def _rq3a_ds_config(name):
    for key, value in DATASET_DEFAULT_CONFIG.items():
        if str(key).upper() == name.upper():
            return value
    raise KeyError(f"PIDSMaker 6.0.0 dataset configuration missing {name}")


def _rq3a_entry_path(item):
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        for key in ("path", "file", "filename", "relative_path"):
            if item.get(key):
                return str(item[key])
    return None


def _rq3a_manifest_paths(directory, manifest, table):
    result = []
    for item in manifest.get("tables", {}).get(table, {}).get("files", []):
        raw = _rq3a_entry_path(item)
        if not raw:
            continue
        raw_path = Path(raw)
        candidates = [raw_path] if raw_path.is_absolute() else [directory / raw_path, directory / table / raw_path.name]
        found = next((p.resolve() for p in candidates if p.exists()), None)
        if found:
            result.append(str(found))
    return sorted(set(result))


def _rq3a_clean_dates(values):
    result = []
    for value in values or []:
        try:
            result.append(pd.Timestamp(str(value)).strftime("%Y-%m-%d"))
        except Exception:
            pass
    return sorted(set(result))


def _rq3a_strict_split(config, available_dates):
    available = _rq3a_clean_dates(available_dates)
    available_set = set(available)
    train_config = _rq3a_clean_dates(config.get("train_dates", []))
    val_config = _rq3a_clean_dates(config.get("val_dates", []))
    test_config = _rq3a_clean_dates(config.get("test_dates", []))
    train_available = sorted(set(train_config) & available_set)
    val_available = sorted(set(val_config) & available_set)
    test_available = sorted(set(test_config) & available_set)
    if not test_available:
        raise RuntimeError(f"No configured test dates in manifest: {available}")
    candidates = [v for v in val_available if any(t < v for t in train_available) and any(z > v for z in test_available)]
    if candidates:
        validation_date = max(candidates)
        train_dates = [d for d in train_available if d < validation_date]
        test_dates = [d for d in test_available if d > validation_date]
        source = "official_validation_date"
    else:
        first_test = min(test_available)
        before = [d for d in train_available if d < first_test]
        if len(before) >= 2:
            validation_date = max(before)
            train_dates = [d for d in before if d < validation_date]
            test_dates = [d for d in test_available if d > validation_date]
            source = "last_configured_training_day_validation_fallback"
        else:
            fallback = None
            configured_test = set(test_config)
            for anchor in test_available:
                pool = [d for d in available if d < anchor and d not in configured_test]
                if len(pool) >= 2:
                    fallback = (anchor, pool)
                    break
            if fallback is None:
                raise RuntimeError(f"Cannot construct strict split from manifest dates: {available}")
            _, pool = fallback
            validation_date = max(pool)
            train_dates = [d for d in pool if d < validation_date]
            test_dates = [d for d in test_available if d > validation_date]
            source = "manifest_dates_fallback_due_to_incomplete_config"
    if not train_dates or not test_dates or not (max(train_dates) < validation_date < min(test_dates)):
        raise RuntimeError(f"Invalid strict-forward split: train={train_dates}, val={validation_date}, test={test_dates}")
    selected = set(train_dates + [validation_date] + test_dates)
    return {
        "train_dates": train_dates, "validation_date": validation_date, "test_dates": test_dates,
        "excluded_available_dates": sorted(available_set - selected), "split_source": source,
        "available_dates": available,
    }


def _rq3a_qi(value):
    return '"' + str(value).replace('"', '""') + '"'


def _rq3a_parquet_source(paths):
    return "[" + ",".join("'" + str(p).replace("'", "''") + "'" for p in paths) + "]"


def _rq3a_schema_of(paths):
    con = duckdb.connect()
    try:
        return {str(row[0]): str(row[1]) for row in con.execute(
            f"DESCRIBE SELECT * FROM read_parquet({_rq3a_parquet_source(paths)}, union_by_name=true)"
        ).fetchall()}
    finally:
        con.close()


def _rq3a_col_match(columns, candidates, required=True):
    lower = {str(value).lower(): str(value) for value in columns}
    for candidate in candidates:
        if candidate.lower() in lower:
            return lower[candidate.lower()]
    if required:
        raise KeyError(f"Could not match any of {candidates} in schema {columns}")
    return None


def _rq3a_timestamp_expression(column, source_type=None):
    raw = _rq3a_qi(column)
    typ = str(source_type or "").upper().strip()
    if typ.startswith("TIMESTAMP") or typ == "DATE":
        return f"CAST({raw} AS TIMESTAMP)"
    numeric = f"TRY_CAST({raw} AS DOUBLE)"
    integer = f"TRY_CAST({raw} AS BIGINT)"
    ns = (
        "CASE "
        f"WHEN ABS({numeric}) >= 1e17 THEN {integer} "
        f"WHEN ABS({numeric}) >= 1e14 THEN ({integer} * 1000) "
        f"WHEN ABS({numeric}) >= 1e11 THEN ({integer} * 1000000) "
        f"ELSE CAST(ROUND({numeric} * 1000000000.0) AS BIGINT) END"
    )
    numeric_ts = f"make_timestamp_ns({ns})"
    if any(token in typ for token in ("INT", "UINT", "HUGEINT", "FLOAT", "DOUBLE", "DECIMAL", "REAL")):
        return f"CASE WHEN {numeric} IS NULL THEN NULL ELSE {numeric_ts} END"
    text_ts = f"COALESCE(TRY_CAST({raw} AS TIMESTAMPTZ)::TIMESTAMP, TRY_CAST({raw} AS TIMESTAMP))"
    return f"CASE WHEN {numeric} IS NOT NULL THEN {numeric_ts} ELSE {text_ts} END"


def _rq3a_sample_day(dataset_name, day, paths):
    schema = _rq3a_schema_of(paths)
    columns = list(schema)
    src_col = _rq3a_col_match(columns, ["src_index_id", "src_id", "source_id"])
    dst_col = _rq3a_col_match(columns, ["dst_index_id", "dst_id", "destination_id"])
    time_col = _rq3a_col_match(columns, ["timestamp_rec", "timestamp", "ts", "time"])
    op_col = _rq3a_col_match(columns, ["operation", "event_type", "type", "edge_type"], required=False)
    uuid_col = _rq3a_col_match(columns, ["event_uuid", "uuid", "event_id"], required=False)
    src_type_col = _rq3a_col_match(columns, ["src_node", "src_type", "source_type"], required=False)
    dst_type_col = _rq3a_col_match(columns, ["dst_node", "dst_type", "destination_type"], required=False)
    op_expr = f"CAST({_rq3a_qi(op_col)} AS VARCHAR)" if op_col else "'UNKNOWN'"
    uuid_expr = f"CAST({_rq3a_qi(uuid_col)} AS VARCHAR)" if uuid_col else (
        f"concat_ws('|', CAST({_rq3a_qi(src_col)} AS VARCHAR), CAST({_rq3a_qi(dst_col)} AS VARCHAR), "
        f"CAST({_rq3a_qi(time_col)} AS VARCHAR), {op_expr})"
    )
    src_type_expr = f"CAST({_rq3a_qi(src_type_col)} AS VARCHAR)" if src_type_col else "'UNKNOWN'"
    dst_type_expr = f"CAST({_rq3a_qi(dst_type_col)} AS VARCHAR)" if dst_type_col else "'UNKNOWN'"
    ts_expr = _rq3a_timestamp_expression(time_col, schema.get(time_col))
    query = f"""
        WITH parsed AS (
            SELECT CAST({_rq3a_qi(src_col)} AS VARCHAR) AS src_id,
                   CAST({_rq3a_qi(dst_col)} AS VARCHAR) AS dst_id,
                   {ts_expr} AS ts_utc,
                   {op_expr} AS operation,
                   {src_type_expr} AS src_type,
                   {dst_type_expr} AS dst_type,
                   {uuid_expr} AS event_uuid
            FROM read_parquet({_rq3a_parquet_source(paths)}, union_by_name=true)
        ), ranked AS (
            SELECT *, ROW_NUMBER() OVER (
                PARTITION BY CAST(FLOOR(epoch(ts_utc) / 900.0) AS BIGINT)
                ORDER BY md5(COALESCE(event_uuid, '')), event_uuid
            ) AS sampling_rank
            FROM parsed WHERE ts_utc IS NOT NULL
        )
        SELECT src_id, dst_id, ts_utc, operation, src_type, dst_type, event_uuid
        FROM ranked WHERE sampling_rank <= {int(MAX_EVENTS_PER_15M)}
    """
    con = duckdb.connect()
    try:
        con.execute("SET TimeZone='UTC'")
        result = con.execute(query).df()
    finally:
        con.close()
    if result.empty:
        raise RuntimeError(f"No sampled records for {dataset_name} on {day}; timestamp type={schema.get(time_col)}")
    result["ts_utc"] = pd.to_datetime(result["ts_utc"], utc=True, errors="coerce")
    invalid_ts = int(result["ts_utc"].isna().sum())
    if invalid_ts:
        raise RuntimeError(f"Parquet resampling produced {invalid_ts} invalid timestamps for {dataset_name}/{day}; refusing to drop records.")
    defaults = {
        "src_id": "__MISSING_SRC__", "dst_id": "__MISSING_DST__", "operation": "UNKNOWN",
        "src_type": "UNKNOWN", "dst_type": "UNKNOWN", "event_uuid": "",
    }
    for column, default in defaults.items():
        result[column] = result[column].fillna(default).astype(str)
    result["dataset"] = dataset_name
    result["partition_date"] = day
    return result


print(f"[POPULATION RESTORE] Reconstructing exact RQ3A samples with DuckDB {duckdb.__version__} from saved Parquet data...", flush=True)
RQ3A_INFO = {}
RQ3A_SPLITS = {}
RQ3A_GT = {}
for ds in DATASETS:
    name, slug = ds["name"], ds["slug"]
    ds_dir = DATA_ROOT / slug
    manifest_path = ds_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Required saved dataset manifest is missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tables = {table: _rq3a_manifest_paths(ds_dir, manifest, table) for table in [
        "event_table", "file_node_table", "netflow_node_table", "subject_node_table"
    ]}
    missing_tables = [table for table, paths in tables.items() if not paths]
    if missing_tables:
        raise RuntimeError(f"Saved Parquet manifest is incomplete for {name}; missing tables: {missing_tables}. No RQ3A rerun was attempted.")
    date_to_paths = defaultdict(list)
    for path in tables["event_table"]:
        match = re.search(r"part-(\d{4}-\d{2}-\d{2})\.parquet$", Path(path).name)
        if match:
            date_to_paths[match.group(1)].append(path)
    if not date_to_paths:
        raise RuntimeError(f"No date-partitioned event Parquet files found for {name}")
    RQ3A_INFO[name] = {"dir": ds_dir, "manifest": manifest, "tables": tables,
                       "date_to_paths": dict(date_to_paths), "config": _rq3a_ds_config(name)}
    split = _rq3a_strict_split(RQ3A_INFO[name]["config"], date_to_paths.keys())
    RQ3A_SPLITS[name] = split
    print(f"  {name}: manifest verified; {len(date_to_paths)} dated partitions; split={split['split_source']}", flush=True)

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EXPECTED_GT_MAPPING = {
    "FIVEDIRECTIONS_E3": {"uuids": 762, "mapped_nodes": 424, "subject_node_table": 397, "file_node_table": 27, "netflow_node_table": 0},
    "THEIA_E3": {"uuids": 25358, "mapped_nodes": 25354, "subject_node_table": 42, "file_node_table": 7, "netflow_node_table": 25305},
    "CADETS_E3": {"uuids": 12858, "mapped_nodes": 12851, "subject_node_table": 16, "file_node_table": 12810, "netflow_node_table": 25},
}
for ds in DATASETS:
    name = ds["name"]
    gt_file = PIDSMaker_SOURCE / "ground_truth" / "threatrace" / ds["gt_dir"] / "ground_truth.txt"
    if not gt_file.is_file():
        raise FileNotFoundError(f"ThreaTrace file missing: {gt_file}")
    uuids = {value.lower() for value in _UUID_RE.findall(gt_file.read_text(errors="ignore"))}
    if not uuids:
        raise RuntimeError(f"No UUID annotations parsed from {gt_file}")
    con = duckdb.connect()
    con.register("rq3b_gt_uuid_frame", pd.DataFrame({"uuid": sorted(uuids)}))
    mapped_nodes = set()
    table_counts = {}
    try:
        for table in ["subject_node_table", "file_node_table", "netflow_node_table"]:
            paths = RQ3A_INFO[name]["tables"][table]
            parquet_list = _rq3a_parquet_source(paths)
            cols = {str(row[0]).lower() for row in con.execute(
                f"DESCRIBE SELECT * FROM read_parquet({parquet_list}, union_by_name=true)"
            ).fetchall()}
            if not {"index_id", "node_uuid"}.issubset(cols):
                raise RuntimeError(f"Missing index_id/node_uuid in {name}/{table}")
            rows = con.execute(
                f"SELECT DISTINCT CAST(n.index_id AS VARCHAR) "
                f"FROM read_parquet({parquet_list}, union_by_name=true) n "
                f"INNER JOIN rq3b_gt_uuid_frame g ON lower(CAST(n.node_uuid AS VARCHAR))=g.uuid"
            ).fetchall()
            ids = {str(row[0]) for row in rows if row[0] is not None}
            table_counts[table] = len(ids)
            mapped_nodes.update(ids)
    finally:
        con.close()
    gt_observed = {"uuids": len(uuids), "mapped_nodes": len(mapped_nodes), **table_counts}
    if gt_observed != EXPECTED_GT_MAPPING[name]:
        raise RuntimeError(
            f"Reconstructed ThreaTrace mapping for {name} differs from the completed RQ3A run. "
            f"Expected={EXPECTED_GT_MAPPING[name]} Found={gt_observed}. RQ3B stopped to avoid label drift."
        )
    RQ3A_GT[name] = {"uuids": uuids, "nodes": mapped_nodes, "file": str(gt_file), "table_counts": table_counts}
    print(f"  {name}: rebuilt ThreaTrace mapping; {gt_observed}; exact RQ3A mapping=PASS", flush=True)

REBUILT_POPULATIONS = {}
POPULATION_RESTORE_AUDIT = []
SAVED_AUDIT_MODEL_COMPATIBLE = {}
RECONSTRUCTED_DIR = OUT / "reconstructed_population"
RECONSTRUCTED_DIR.mkdir(parents=True, exist_ok=True)
for ds in DATASETS:
    name, slug = ds["name"], ds["slug"]
    split = RQ3A_SPLITS[name]
    roles = {day: "train" for day in split["train_dates"]}
    roles[split["validation_date"]] = "validation"
    roles.update({day: "test" for day in split["test_dates"]})
    parts = []
    for day, role in sorted(roles.items()):
        paths = RQ3A_INFO[name]["date_to_paths"].get(day, [])
        if not paths:
            raise RuntimeError(f"Manifest lacks required RQ3A partition {day} for {name}")
        sampled = _rq3a_sample_day(name, day, paths)
        sampled["split"] = role
        parts.append(sampled)
    rebuilt = pd.concat(parts, ignore_index=True).sort_values(
        ["ts_utc", "event_uuid"], kind="mergesort"
    ).reset_index(drop=True)
    rebuilt["event_row_id"] = np.arange(len(rebuilt), dtype=np.int64)
    gt_nodes = RQ3A_GT[name]["nodes"]
    rebuilt["y_event"] = ((rebuilt.src_id.isin(gt_nodes)) | (rebuilt.dst_id.isin(gt_nodes))).astype(np.int8)
    rebuilt["window_id"] = (rebuilt.ts_utc.astype("int64") // (900 * 10**9)).astype(str)

    observed = {
        "total": int(len(rebuilt)),
        "train": int(rebuilt.split.eq("train").sum()),
        "validation": int(rebuilt.split.eq("validation").sum()),
        "test": int(rebuilt.split.eq("test").sum()),
        "test_proxy_positive": int(rebuilt.loc[rebuilt.split.eq("test"), "y_event"].sum()),
    }
    expected = EXPECTED_RQ3A_POPULATION[name]
    if observed != expected:
        raise RuntimeError(
            f"The deterministic reconstruction does not reproduce the RQ3A run-log population for {name}.\n"
            f"Expected: {expected}\nReconstructed: {observed}\n"
            "RQ3B will not run on a different population. Check that the saved Parquet data, PIDSMaker source, "
            "and RQ3A project files have not changed."
        )

    # Compare saved serialized audit to reconstructed data. Invalid timestamps and missing rows are
    # diagnosed, but never used to silently shrink the population. Common event IDs must agree.
    audit_path = DATASET_AUDIT_FILES[name]
    saved_rows = 0
    saved_id_rows = 0
    invalid_saved_timestamps = 0
    common_rows = 0
    identity_mismatches = 0
    valid_timestamp_mismatches = 0
    audit_read_status = "unreadable_or_missing"
    model_compatible = False
    try:
        saved = pd.read_csv(audit_path, compression="gzip", low_memory=False,
                            dtype={"event_row_id": "string"}, keep_default_na=False)
        saved_rows = int(len(saved))
        if "ts_utc" in saved.columns:
            saved_ts = pd.to_datetime(saved["ts_utc"], utc=True, errors="coerce")
            invalid_saved_timestamps = int(saved_ts.isna().sum())
        if "event_row_id" in saved.columns:
            saved["_event_row_id_num"] = pd.to_numeric(saved["event_row_id"], errors="coerce")
            saved = saved.dropna(subset=["_event_row_id_num"]).copy()
            saved["_event_row_id_num"] = saved["_event_row_id_num"].astype(np.int64)
            saved_id_rows = int(len(saved))
            if not saved["_event_row_id_num"].duplicated().any():
                common = saved.merge(
                    rebuilt[["event_row_id", "src_id", "dst_id", "operation", "src_type", "dst_type", "event_uuid", "split", "y_event", "ts_utc"]],
                    left_on="_event_row_id_num", right_on="event_row_id", how="inner", suffixes=("_saved", "_rebuilt")
                )
                common_rows = int(len(common))
                identity_cols = ["src_id", "dst_id", "operation", "src_type", "dst_type", "event_uuid", "split", "y_event"]
                for col in identity_cols:
                    left_col = f"{col}_saved" if f"{col}_saved" in common.columns else col
                    right_col = f"{col}_rebuilt" if f"{col}_rebuilt" in common.columns else f"{col}_y"
                    if left_col in common.columns and right_col in common.columns:
                        left_values = common[left_col].astype(str).replace({"nan": "", "None": ""})
                        right_values = common[right_col].astype(str).replace({"nan": "", "None": ""})
                        identity_mismatches += int((left_values != right_values).sum())
                if "ts_utc_saved" in common.columns:
                    common_saved_ts = pd.to_datetime(common["ts_utc_saved"], utc=True, errors="coerce")
                    common_rebuilt_ts = pd.to_datetime(common["ts_utc_rebuilt"], utc=True, errors="coerce")
                    valid_pair = common_saved_ts.notna() & common_rebuilt_ts.notna()
                    valid_timestamp_mismatches = int((common_saved_ts[valid_pair].reset_index(drop=True) != common_rebuilt_ts[valid_pair].reset_index(drop=True)).sum())
                audit_read_status = "read_and_compared"
                model_compatible = (
                    saved_id_rows > 0 and saved_id_rows == saved_rows and common_rows == saved_id_rows
                    and identity_mismatches == 0 and valid_timestamp_mismatches == 0
                )
    except Exception as exc:
        audit_read_status = f"read_error: {type(exc).__name__}: {exc}"

    rebuilt_path = RECONSTRUCTED_DIR / f"{slug}_sample_audit_reconstructed.csv.gz"
    rebuilt.to_csv(rebuilt_path, index=False, compression="gzip")
    REBUILT_POPULATIONS[name] = rebuilt
    SAVED_AUDIT_MODEL_COMPATIBLE[name] = model_compatible
    POPULATION_RESTORE_AUDIT.append({
        "dataset": name,
        "saved_audit_path": str(audit_path),
        "saved_audit_rows_read": saved_rows,
        "saved_audit_rows_with_valid_event_row_id": saved_id_rows,
        "saved_audit_invalid_timestamp_rows": invalid_saved_timestamps,
        "reconstructed_rows": int(len(rebuilt)),
        "reconstructed_train": observed["train"],
        "reconstructed_validation": observed["validation"],
        "reconstructed_test": observed["test"],
        "reconstructed_test_proxy_positive": observed["test_proxy_positive"],
        "common_event_row_ids_with_saved_audit": common_rows,
        "saved_audit_identity_field_mismatches": identity_mismatches,
        "saved_audit_valid_timestamp_mismatches": valid_timestamp_mismatches,
        "saved_audit_read_status": audit_read_status,
        "saved_model_population_compatibility": bool(model_compatible),
        "population_source_used_by_rq3b": "deterministically_reconstructed_from_saved_RQ3A_Parquet_and_ThreaTrace",
        "reconstructed_audit_path": str(rebuilt_path),
    })
    print(
        f"[POPULATION RESTORE] {name}: saved audit rows={saved_rows:,}; valid event IDs={saved_id_rows:,}; invalid saved timestamps={invalid_saved_timestamps:,}; "
        f"reconstructed={len(rebuilt):,}; matching expected RQ3A population=PASS; "
        f"saved-model compatibility={'PASS' if model_compatible else 'NO — TRAIN-only model rebuild will be used'}",
        flush=True,
    )
pd.DataFrame(POPULATION_RESTORE_AUDIT).to_csv(OUT / "rq3b_population_restore_audit.csv", index=False)
print("[POPULATION RESTORE] All three regenerated populations match the exact RQ3A completion-log counts.", flush=True)

# ------------------------------------ RESTORE POPULATIONS / MODELS -----------------------------------
START_TIME = time.perf_counter()
RESTORED = {}
MODEL_RESTORE_AUDIT = []
for ds in DATASETS:
    name, slug = ds["name"], ds["slug"]
    audit_path = ARTIFACT_ROOT / "audits" / f"{slug}_sample_audit.csv.gz"
    model_path = ARTIFACT_ROOT / "audits" / f"{slug}_rq3_models.joblib"
    print(f"[RESTORE] {name}: loading the exact RQ3A population restored from saved Parquet...", flush=True)
    full = REBUILT_POPULATIONS.pop(name)
    required_cols = {"src_id", "dst_id", "ts_utc", "operation", "src_type", "dst_type", "event_uuid", "split", "event_row_id", "y_event"}
    missing = sorted(required_cols - set(full.columns))
    if missing:
        raise RuntimeError(f"Reconstructed {name} population is missing required columns: {missing}")
    if full["ts_utc"].isna().any():
        raise RuntimeError(f"Reconstructed {name} population contains invalid timestamps; no records will be dropped.")
    if full["event_row_id"].duplicated().any():
        raise RuntimeError(f"Duplicate event_row_id values detected in reconstructed {name} population")
    if not set(full["y_event"].unique()).issubset({0, 1}):
        raise RuntimeError(f"Unexpected y_event labels in reconstructed {name} population")

    # Keep label and identifier columns outside model inputs wherever possible.
    train_raw = full.loc[full.split.eq("train")].copy()
    validation_raw = full.loc[full.split.eq("validation")].copy()
    test_raw = full.loc[full.split.eq("test")].copy()
    if min(len(train_raw), len(validation_raw), len(test_raw)) == 0:
        raise RuntimeError(f"Empty split while restoring {name}: train={len(train_raw)}, val={len(validation_raw)}, test={len(test_raw)}")
    test_raw = test_raw.sort_values(["ts_utc", "event_uuid"], kind="mergesort").reset_index(drop=True)

    train_drop = [c for c in ["y_event", "event_row_id", "window_id", "y_attack_window_proxy"] if c in train_raw]
    val_drop = [c for c in ["y_event", "event_row_id", "window_id", "y_attack_window_proxy"] if c in validation_raw]
    test_drop = [c for c in ["y_event", "window_id", "y_attack_window_proxy"] if c in test_raw]
    train_nolabel = init_observation_columns(train_raw.drop(columns=train_drop).copy())
    validation_nolabel = init_observation_columns(validation_raw.drop(columns=val_drop).copy())
    test_nolabel = init_observation_columns(test_raw.drop(columns=test_drop).copy())

    refs = train_reference_stats(train_nolabel)
    train_validation = pd.concat([train_nolabel, validation_nolabel], ignore_index=True)
    validation_features, validation_activity, validation_observation = build_feature_bundle(train_validation, refs)
    validation_mask = validation_features.split.astype(str).eq("validation").to_numpy()
    x_validation = validation_activity.loc[validation_mask, ACT_COLS].to_numpy(np.float32)
    x_validation_observation = validation_observation.loc[validation_mask, OBS_COLS].to_numpy(np.float32)

    # Prefer the exact fitted RQ3 model files. If they are missing or cannot be deserialized /
    # scored with the active library build, rebuild the same models using TRAIN data only.
    model_bundle = None
    model_load_problem = None
    model_source = None
    if model_path.is_file() and SAVED_AUDIT_MODEL_COMPATIBLE.get(name, False):
        try:
            candidate_bundle = joblib.load(model_path)
            if not isinstance(candidate_bundle, dict) or not {"iforest_models", "reliability_model"}.issubset(candidate_bundle):
                raise RuntimeError("Unexpected saved model artifact schema")
            if len(candidate_bundle["iforest_models"]) != 3:
                raise RuntimeError("Expected exactly three saved Isolation Forest models")
            if "activity_features" in candidate_bundle and list(candidate_bundle["activity_features"]) != ACT_COLS:
                raise RuntimeError("Saved Isolation Forest feature schema differs from the RQ3B feature contract")
            if "observation_features" in candidate_bundle and list(candidate_bundle["observation_features"]) != OBS_COLS:
                raise RuntimeError("Saved reliability feature schema differs from the RQ3B feature contract")
            _ = score_iforest_ensemble(candidate_bundle["iforest_models"], x_validation)
            _ = candidate_bundle["reliability_model"].predict_proba(x_validation_observation[:min(5, len(x_validation_observation))])
            model_bundle = candidate_bundle
            model_source = "saved_RQ3A_model_artifact"
            print(f"[MODEL] {name}: restored saved RQ3A fitted models.", flush=True)
        except Exception as exc:
            model_load_problem = str(exc)
            print(f"[MODEL WARN] {name}: saved model could not be used ({model_load_problem}); rebuilding on TRAIN only.", flush=True)
    elif not model_path.is_file():
        model_load_problem = "saved model file absent from the exact RQ3A run"
        print(f"[MODEL WARN] {name}: saved model absent; rebuilding on TRAIN only.", flush=True)
    else:
        model_load_problem = "saved sample-audit records could not be fully verified against deterministic Parquet reconstruction"
        print(f"[MODEL WARN] {name}: sample-audit identity verification did not pass; rebuilding model on reconstructed TRAIN only.", flush=True)

    if model_bundle is None:
        train_features, train_activity, _ = build_feature_bundle(train_nolabel, refs)
        x_train = train_activity[ACT_COLS].to_numpy(np.float32)
        iforest_models = [fit_iforest(x_train, seed + ds_index * 100) for seed in MODEL_SEEDS]
        reliability_model = train_reliability_model(train_nolabel, refs, SEED + 500 + ds_index)
        model_bundle = {"iforest_models": iforest_models, "reliability_model": reliability_model}
        model_source = "rebuilt_from_TRAIN_only"
        rebuilt_path = OUT / f"{slug}_rq3b_rebuilt_models.joblib"
        joblib.dump({
            **model_bundle, "activity_features": ACT_COLS, "observation_features": OBS_COLS,
            "training_scope": "TRAIN split only", "rebuilt_because": model_load_problem,
        }, rebuilt_path)
        print(f"[MODEL] {name}: TRAIN-only models rebuilt and saved to {rebuilt_path}.", flush=True)
        del train_features, train_activity, x_train

    MODEL_RESTORE_AUDIT.append({
        "dataset": name,
        "model_source": model_source,
        "model_path": str(model_path),
        "saved_model_load_problem": model_load_problem or "none",
        "train_events": int(len(train_raw)),
        "validation_events": int(len(validation_raw)),
    })
    pd.DataFrame(MODEL_RESTORE_AUDIT).to_csv(OUT / "rq3b_model_restore_audit.csv", index=False)

    validation_activity_scores = score_iforest_ensemble(model_bundle["iforest_models"], x_validation)

    history = pd.concat([train_nolabel, validation_nolabel], ignore_index=True)
    record_budgets = sorted(set(max(1, int(math.ceil(len(test_raw) * f))) for f in RECORD_BUDGET_FRACTIONS))
    if record_budgets[-1] >= len(test_raw):
        raise RuntimeError(f"Record budget configuration is invalid for {name}: {record_budgets}")

    RESTORED[name] = {
        "metadata": ds,
        "history": history,
        "refs": refs,
        "test_nolabel": test_nolabel,
        "test_raw": test_raw,
        "iforest_models": model_bundle["iforest_models"],
        "reliability_model": model_bundle["reliability_model"],
        "validation_activity_scores": validation_activity_scores,
        "record_budgets": record_budgets,
    }
    print(
        f"[RESTORE] {name}: train={len(train_raw):,}, validation={len(validation_raw):,}, "
        f"reference test={len(test_raw):,}, budgets={record_budgets}, models loaded.", flush=True
    )
    del full, train_raw, validation_raw, train_nolabel, validation_nolabel
    del train_validation, validation_features, validation_activity, validation_observation
    del x_validation, x_validation_observation, model_bundle

# ------------------------------------ LEAKAGE AUDIT --------------------------------------------------
probe = pd.DataFrame({
    "src_id": ["a", "b", "c"], "dst_id": ["b", "c", "a"],
    "activity_rank": [0.9, 0.2, 0.5], "fault_probability": [0.1, 0.8, 0.3]
})
assert len(build_node_rankings(probe)) == 3
if list(probe.columns) != SELECTION_COLUMNS:
    raise RuntimeError("RQ3B selection allowlist self-test failed")
LEAKAGE_AUDIT = {
    "status": "PASS",
    "selection_function_inputs": SELECTION_COLUMNS,
    "labels_used_for_selection": False,
    "hidden_event_ids_used_for_selection": False,
    "fault_masks_used_for_selection": False,
    "candidate_nodes": "endpoints of actually observed TEST events only",
    "rankings_frozen_before_hidden-label evaluation": True,
    "retrieval_order": "ascending event_row_id; label-independent",
    "record_budget": "unique reference event records; event_row_id deduplication",
}
(OUT / "rq3b_leakage_audit.json").write_text(json.dumps(LEAKAGE_AUDIT, indent=2))

# ------------------------------------ RECORD-QUERY ORACLE --------------------------------------------
def build_reference_adjacency(test_raw):
    """Build post-ranking evaluator index: node -> sorted unique reference event_row_id list."""
    adjacency = defaultdict(list)
    for event_id, src, dst in zip(
        test_raw.event_row_id.to_numpy(np.int64),
        test_raw.src_id.astype(str).to_numpy(),
        test_raw.dst_id.astype(str).to_numpy(),
    ):
        adjacency[src].append(int(event_id))
        if dst != src:
            adjacency[dst].append(int(event_id))
    for node, ids in list(adjacency.items()):
        # One edge ID per node; sorting defines deterministic, label-independent pagination.
        adjacency[node] = np.asarray(sorted(set(ids)), dtype=np.int64)
    return adjacency


def evaluate_ordering_equal_records(order_nodes, adjacency, budgets, event_lookup, hidden_positive_total, hidden_total):
    """Retrieve a deduplicated stream up to max(budgets); snapshot exact record-budget metrics."""
    max_budget = int(max(budgets))
    seen = set()
    retrieved_ids = []
    nodes_queried = 0
    duplicate_returns = 0
    hidden_retrieved = 0
    positive_retrieved = 0
    budget_set = set(map(int, budgets))
    snapshots = {}

    for node in order_nodes:
        if len(retrieved_ids) >= max_budget:
            break
        nodes_queried += 1
        incident_ids = adjacency.get(str(node), np.empty(0, dtype=np.int64))
        for event_id in incident_ids:
            event_id = int(event_id)
            if event_id in seen:
                duplicate_returns += 1
                continue
            seen.add(event_id)
            retrieved_ids.append(event_id)
            is_hidden, y_value = event_lookup[event_id]
            if is_hidden:
                hidden_retrieved += 1
                positive_retrieved += int(y_value == 1)
            current_count = len(retrieved_ids)
            if current_count in budget_set:
                # Budget-level precision charges every unique record inspected, including already-observed
                # records returned by the oracle. This is the evidence yield under a fixed inspection budget.
                precision = positive_retrieved / max(1, current_count)
                conditional_hidden_precision = positive_retrieved / max(1, hidden_retrieved)
                recall = positive_retrieved / max(1, hidden_positive_total)
                f1 = 2 * precision * recall / max(1e-12, precision + recall) if precision + recall > 0 else 0.0
                snapshots[current_count] = {
                    "record_budget": int(current_count),
                    "actual_records_inspected": int(current_count),
                    "reference_population_fraction_inspected": float(current_count / max(1, len(event_lookup))),
                    "actual_nodes_queried": int(nodes_queried),
                    "duplicate_records_encountered": int(duplicate_returns),
                    "hidden_records_recovered": int(hidden_retrieved),
                    "hidden_positive_records_recovered": int(positive_retrieved),
                    "hidden_records_available": int(hidden_total),
                    "hidden_positive_records_available": int(hidden_positive_total),
                    "hidden_record_recovery_rate": float(hidden_retrieved / max(1, hidden_total)),
                    "hidden_attack_event_recall": float(recall),
                    "precision_at_record_budget": float(precision),
                    "conditional_attack_precision_among_hidden_records": float(conditional_hidden_precision),
                    "f1_at_record_budget": float(f1),
                    "attack_positive_records_per_1000_inspected": float(1000.0 * precision),
                }
            if current_count >= max_budget:
                break
        if len(retrieved_ids) >= max_budget:
            break

    # The observed-node candidate set must make the predeclared budgets reachable: even at 50% loss,
    # all actually observed records are incident to candidate nodes. Fail instead of silently
    # comparing methods at different costs if a budget is not reached.
    missing_budgets = [int(b) for b in budgets if int(b) not in snapshots]
    if missing_budgets:
        raise RuntimeError(
            f"Could not reach fixed unique-record budgets {missing_budgets}; retrieved {len(retrieved_ids):,} "
            f"of {max_budget:,}. Check the candidate-node/record-oracle implementation."
        )
    return snapshots


def normalized_recovery_auc(metric_rows, budgets):
    x = np.asarray([0.0] + [float(b) / float(max(budgets)) for b in budgets], dtype=float)
    y = np.asarray([0.0] + [float(metric_rows[int(b)]["hidden_attack_event_recall"]) for b in budgets], dtype=float)
    trapz = np.trapezoid if hasattr(np, "trapezoid") else np.trapz
    return float(trapz(y, x=x) / max(1e-12, x[-1]))


# ------------------------------------ CHECKPOINT / RESUME --------------------------------------------
def episode_key(dataset, mode, severity, repeat):
    return (str(dataset), str(mode), float(severity), int(repeat))


done_episodes = set()
if RAW_METRICS_PATH.exists() and RAW_METRICS_PATH.stat().st_size > 0:
    existing = pd.read_csv(RAW_METRICS_PATH)
    required_checkpoint_columns = {"dataset", "fault_mode", "severity", "repeat", "policy", "record_budget"}
    if not required_checkpoint_columns.issubset(existing.columns):
        raise RuntimeError("Existing RQ3B checkpoint schema is incomplete; refusing to mix incompatible rows.")
    valid_rows = []
    expected_row_count = len(POLICIES) * len(RECORD_BUDGET_FRACTIONS)
    for key_values, group in existing.groupby(["dataset", "fault_mode", "severity", "repeat"], sort=False):
        dataset_name = str(key_values[0])
        expected_budgets = set(RESTORED[dataset_name]["record_budgets"])
        got_pairs = set((str(r.policy), int(r.record_budget)) for r in group[["policy", "record_budget"]].itertuples(index=False))
        target_pairs = {(policy, budget) for policy in POLICIES for budget in expected_budgets}
        if len(group) == expected_row_count and got_pairs == target_pairs:
            done_episodes.add(episode_key(*key_values))
            valid_rows.extend(group.index.tolist())
    if len(valid_rows) != len(existing):
        print(f"[RESUME] Removing {len(existing) - len(valid_rows)} incomplete/duplicate checkpoint rows before resuming.", flush=True)
        existing = existing.loc[valid_rows].copy()
        existing.to_csv(RAW_METRICS_PATH, index=False)
    print(f"[RESUME] {len(done_episodes)} complete episodes already saved; these will be skipped.", flush=True)

TOTAL_EPISODES = len(DATASETS) * len(RQ3_FAULT_MODES) * len(DROP_SEVERITIES) * CORRUPTION_REPEATS
COMPLETED_THIS_RUN = 0
EPISODE_COUNTER = len(done_episodes)

for ds_index, ds in enumerate(DATASETS):
    name = ds["name"]
    bundle = RESTORED[name]
    full_test = bundle["test_raw"]
    test_original_nolabel = bundle["test_nolabel"]
    history = bundle["history"]
    refs = bundle["refs"]
    validation_scores = bundle["validation_activity_scores"]
    budgets = bundle["record_budgets"]

    for mode_index, mode in enumerate(RQ3_FAULT_MODES):
        for severity_index, severity in enumerate(DROP_SEVERITIES):
            for repeat in range(CORRUPTION_REPEATS):
                key = episode_key(name, mode, severity, repeat)
                if key in done_episodes:
                    continue
                episode_seed = SEED + 700000 + ds_index * 100000 + mode_index * 10000 + severity_index * 1000 + repeat
                ep_start = time.perf_counter()

                # Step 1: apply the same RQ3 synthetic event-loss protocol; labels are not passed in.
                corrupted_observed, hidden_nolabel, fault_meta = simulate_fault(
                    test_original_nolabel, mode, severity, episode_seed
                )
                if hidden_nolabel.empty:
                    raise RuntimeError(f"No hidden events for {name}/{mode}/{severity}/repeat={repeat}")

                # Step 2: score observed events using only clean TRAIN+VALIDATION history and observed TEST.
                scoring_input = pd.concat([
                    history,
                    corrupted_observed.drop(columns=[
                        c for c in ["event_row_id", "y_event", "y_attack_window_proxy", "_fault_event", "window_id"]
                        if c in corrupted_observed.columns
                    ])
                ], ignore_index=True)
                scored_all, activity_all, observation_all = build_feature_bundle(scoring_input, refs)
                test_mask = scored_all.split.astype(str).eq("test").to_numpy()
                scored_test = scored_all.loc[test_mask].copy().reset_index(drop=True)
                x_activity_test = activity_all.loc[test_mask, ACT_COLS].to_numpy(np.float32)
                x_observation_test = observation_all.loc[test_mask, OBS_COLS].to_numpy(np.float32)
                if len(scored_test) != len(corrupted_observed):
                    raise RuntimeError(
                        f"Scored/observed alignment mismatch for {name}/{mode}/{severity}/repeat={repeat}: "
                        f"{len(scored_test)} != {len(corrupted_observed)}"
                    )
                activity_scores = score_iforest_ensemble(bundle["iforest_models"], x_activity_test)
                activity_percentiles = percentile_rank(validation_scores, activity_scores)
                fault_probabilities = bundle["reliability_model"].predict_proba(x_observation_test)[:, 1]

                # Step 3: strict selection information firewall. Ranking gets exactly four label-free fields.
                selection_events = pd.DataFrame({
                    "src_id": scored_test.src_id.astype(str).to_numpy(),
                    "dst_id": scored_test.dst_id.astype(str).to_numpy(),
                    "activity_rank": np.asarray(activity_percentiles, dtype=float),
                    "fault_probability": np.asarray(fault_probabilities, dtype=float),
                })[SELECTION_COLUMNS]
                if list(selection_events.columns) != SELECTION_COLUMNS:
                    raise RuntimeError("Selection input allowlist check failed")
                node_table = build_node_rankings(selection_events)
                candidate_nodes = node_table.node_id.astype(str).to_numpy()
                if len(candidate_nodes) == 0:
                    raise RuntimeError(f"No candidate endpoints for {name}/{mode}/{severity}/repeat={repeat}")

                orderings = {}
                for policy, score_col in RANKING_COLUMNS.items():
                    orderings[policy] = stable_ranking(node_table, score_col)
                random_rng = np.random.default_rng(episode_seed + 900000)
                random_orderings = [random_rng.permutation(candidate_nodes).astype(str).tolist() for _ in range(RANDOM_DRAWS)]

                # Step 4: freeze every ranking before hidden endpoints/labels enter the evaluator.
                hidden_ids = set(hidden_nolabel.event_row_id.astype(np.int64).tolist())
                reference_labels = full_test[["event_row_id", "y_event"]].copy()
                hidden_flags = reference_labels.event_row_id.isin(hidden_ids).to_numpy(bool)
                y_values = reference_labels.y_event.to_numpy(np.int8)
                event_ids = reference_labels.event_row_id.to_numpy(np.int64)
                event_lookup = {
                    int(eid): (bool(is_hidden), int(y))
                    for eid, is_hidden, y in zip(event_ids, hidden_flags, y_values)
                }
                hidden_total = int(hidden_flags.sum())
                hidden_positive_total = int(y_values[hidden_flags].sum())
                if hidden_total != len(hidden_nolabel):
                    raise RuntimeError("Hidden-event ID reconciliation failed")
                # If an episode happens to hide no positive proxy events, recall is defined as 0
                # by the same max(1, denominator) convention used in the original RQ3 evaluator.

                # Build the oracle graph only after this dataset's first rankings are frozen, then
                # reuse the immutable index for its remaining episodes (the reference TEST graph is fixed).
                if "reference_adjacency" not in bundle:
                    bundle["reference_adjacency"] = build_reference_adjacency(full_test)
                adjacency = bundle["reference_adjacency"]

                # Step 5: run deterministic policies and average 20 random draws inside the same episode.
                episode_output_rows = []
                episode_metric_rows = {}
                for policy in [p for p in POLICIES if p != "random"]:
                    snapshots = evaluate_ordering_equal_records(
                        orderings[policy], adjacency, budgets, event_lookup, hidden_positive_total, hidden_total
                    )
                    auc_value = normalized_recovery_auc(snapshots, budgets)
                    episode_metric_rows[policy] = snapshots
                    for budget in budgets:
                        row = {
                            "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                            "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                            "policy": policy, "record_budget": int(budget), "random_draw_count": 1,
                            **snapshots[int(budget)], "normalized_recovery_auc": float(auc_value),
                            "actual_drop_fraction": float(fault_meta["actual_drop_fraction"]),
                            "observed_fraction": float(len(corrupted_observed) / max(1, len(full_test))),
                        }
                        episode_output_rows.append(row)

                random_draw_snapshots = []
                random_draw_aucs = []
                for draw, random_order in enumerate(random_orderings):
                    snapshots = evaluate_ordering_equal_records(
                        random_order, adjacency, budgets, event_lookup, hidden_positive_total, hidden_total
                    )
                    random_draw_snapshots.append(snapshots)
                    random_draw_aucs.append(normalized_recovery_auc(snapshots, budgets))

                random_metric_by_budget = {}
                for budget in budgets:
                    draw_rows = [s[int(budget)] for s in random_draw_snapshots]
                    metric_names = [
                        "actual_records_inspected", "reference_population_fraction_inspected", "actual_nodes_queried",
                        "duplicate_records_encountered", "hidden_records_recovered", "hidden_positive_records_recovered",
                        "hidden_records_available", "hidden_positive_records_available", "hidden_record_recovery_rate",
                        "hidden_attack_event_recall", "precision_at_record_budget",
                        "conditional_attack_precision_among_hidden_records", "f1_at_record_budget",
                        "attack_positive_records_per_1000_inspected"
                    ]
                    mean_metrics = {m: float(np.mean([r[m] for r in draw_rows])) for m in metric_names}
                    sd_metrics = {f"random_draw_sd_{m}": float(np.std([r[m] for r in draw_rows], ddof=1)) for m in metric_names}
                    mean_metrics.update(sd_metrics)
                    random_metric_by_budget[int(budget)] = mean_metrics
                    episode_output_rows.append({
                        "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                        "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                        "policy": "random", "record_budget": int(budget), "random_draw_count": int(RANDOM_DRAWS),
                        **mean_metrics, "normalized_recovery_auc": float(np.mean(random_draw_aucs)),
                        "actual_drop_fraction": float(fault_meta["actual_drop_fraction"]),
                        "observed_fraction": float(len(corrupted_observed) / max(1, len(full_test))),
                    })
                episode_metric_rows["random"] = random_metric_by_budget

                # Append only after the entire episode (all policies + random draws) succeeds.
                out_frame = pd.DataFrame(episode_output_rows)
                out_frame.to_csv(RAW_METRICS_PATH, mode="a", header=not RAW_METRICS_PATH.exists(), index=False)
                done_episodes.add(key)
                COMPLETED_THIS_RUN += 1
                EPISODE_COUNTER += 1
                if EPISODE_COUNTER % 5 == 0 or EPISODE_COUNTER == TOTAL_EPISODES:
                    print(
                        f"[RQ3B progress] {EPISODE_COUNTER}/{TOTAL_EPISODES} episodes | {name} | {mode} | "
                        f"severity={severity:.2f} | repeat={repeat + 1}/{CORRUPTION_REPEATS} | "
                        f"hidden={hidden_total:,} | record budgets={budgets} | "
                        f"episode={(time.perf_counter() - ep_start):.1f}s | "
                        f"elapsed={(time.perf_counter() - START_TIME)/60:.1f}min",
                        flush=True
                    )

                # Explicitly release episode-sized frames/arrays before next iteration.
                del corrupted_observed, hidden_nolabel, scoring_input, scored_all, activity_all, observation_all
                del scored_test, x_activity_test, x_observation_test, selection_events, node_table, adjacency
                del event_lookup, reference_labels, hidden_flags, y_values, event_ids, random_draw_snapshots
                del episode_output_rows, out_frame, random_orderings, orderings

# ------------------------------------ SUMMARIES / PAIRED TESTS ---------------------------------------
if not RAW_METRICS_PATH.exists() or RAW_METRICS_PATH.stat().st_size == 0:
    raise RuntimeError("No RQ3B episode metrics exist. Check the preceding errors.")
raw = pd.read_csv(RAW_METRICS_PATH)
expected_episodes = TOTAL_EPISODES
actual_episodes = raw[["dataset", "fault_mode", "severity", "repeat"]].drop_duplicates().shape[0]
if actual_episodes != expected_episodes:
    raise RuntimeError(
        f"RQ3B checkpoint contains {actual_episodes}/{expected_episodes} complete episodes. "
        "The partial episode metrics are safely saved to Drive; rerun this same cell to resume. "
        "No final summary/ZIP has been produced for an incomplete run."
    )

# Every row is one corruption episode / policy / record budget. Random rows already average draws.
EPISODE_GROUP = ["dataset", "fault_mode", "severity", "repeat", "policy"]
auc_episode = raw[EPISODE_GROUP + ["normalized_recovery_auc"]].drop_duplicates(EPISODE_GROUP)
auc_episode.to_csv(OUT / "rq3b_episode_auc.csv", index=False)
raw.to_csv(OUT / "rq3b_episode_metrics_mean.csv", index=False)


def stratified_bootstrap_ci(frame, value_column, strata=("fault_mode", "severity"), seed=BOOTSTRAP_SEED, reps=BOOTSTRAP_REPS):
    work = frame[list(strata) + [value_column]].dropna()
    groups = []
    for _, group in work.groupby(list(strata), sort=True):
        vals = group[value_column].to_numpy(float)
        vals = vals[np.isfinite(vals)]
        if len(vals):
            groups.append(vals)
    if not groups:
        return (np.nan, np.nan)
    rng = np.random.default_rng(seed)
    boot = np.empty(reps, dtype=float)
    for b in range(reps):
        boot[b] = np.mean([rng.choice(g, size=len(g), replace=True).mean() for g in groups])
    return tuple(float(x) for x in np.quantile(boot, [0.025, 0.975]))


def holm_adjust(p_values):
    p = np.asarray(p_values, dtype=float)
    n = len(p)
    order = np.argsort(p)
    adjusted = np.empty(n, dtype=float)
    running = 0.0
    for rank, idx in enumerate(order):
        value = min(1.0, (n - rank) * p[idx])
        running = max(running, value)
        adjusted[idx] = running
    return adjusted


# Per-budget descriptive performance with stratified bootstrap CIs.
METRICS = [
    "hidden_attack_event_recall", "precision_at_record_budget",
    "conditional_attack_precision_among_hidden_records", "f1_at_record_budget",
    "hidden_record_recovery_rate", "reference_population_fraction_inspected",
    "actual_records_inspected", "actual_nodes_queried", "duplicate_records_encountered",
    "attack_positive_records_per_1000_inspected"
]
summary_rows = []
for (dataset, policy, budget), group in raw.groupby(["dataset", "policy", "record_budget"], sort=True):
    row = {"dataset": dataset, "policy": policy, "record_budget": int(budget),
           "record_budget_fraction": float(budget / RESTORED[dataset]["test_raw"].shape[0]),
           "n_corruption_episodes": int(group[["fault_mode", "severity", "repeat"]].drop_duplicates().shape[0])}
    for metric in METRICS:
        values = group[metric].to_numpy(float)
        lo, hi = stratified_bootstrap_ci(group, metric, seed=BOOTSTRAP_SEED + len(summary_rows) * 37)
        row[f"{metric}_mean"] = float(np.nanmean(values))
        row[f"{metric}_sd"] = float(np.nanstd(values, ddof=1)) if np.isfinite(values).sum() > 1 else np.nan
        row[f"{metric}_ci95_low"] = lo
        row[f"{metric}_ci95_high"] = hi
    summary_rows.append(row)
summary = pd.DataFrame(summary_rows)
summary.to_csv(OUT / "rq3b_aggregate_by_record_budget.csv", index=False)

# Collapse four record budgets within each corruption episode first; do not count budgets as independent.
episode_policy = raw.groupby(EPISODE_GROUP, as_index=False).agg(
    mean_recall_across_record_budgets=("hidden_attack_event_recall", "mean"),
    mean_precision_across_record_budgets=("precision_at_record_budget", "mean"),
    mean_conditional_hidden_precision_across_record_budgets=("conditional_attack_precision_among_hidden_records", "mean"),
    mean_f1_across_record_budgets=("f1_at_record_budget", "mean"),
    mean_hidden_record_recovery_rate=("hidden_record_recovery_rate", "mean"),
    mean_unique_records_inspected=("actual_records_inspected", "mean"),
    mean_nodes_queried=("actual_nodes_queried", "mean"),
    mean_duplicates=("duplicate_records_encountered", "mean"),
)
episode_policy = episode_policy.merge(auc_episode, on=EPISODE_GROUP, how="left", validate="one_to_one")
episode_policy.to_csv(OUT / "rq3b_episode_policy_means.csv", index=False)

# Dataset/policy overall descriptive summary. CIs resample repeats within fault x severity.
overall_rows = []
OVERALL_METRICS = [
    "mean_recall_across_record_budgets", "mean_precision_across_record_budgets",
    "mean_conditional_hidden_precision_across_record_budgets", "mean_f1_across_record_budgets",
    "mean_hidden_record_recovery_rate",
    "normalized_recovery_auc", "mean_unique_records_inspected", "mean_nodes_queried", "mean_duplicates"
]
for (dataset, policy), group in episode_policy.groupby(["dataset", "policy"], sort=True):
    row = {"dataset": dataset, "policy": policy,
           "n_episode_conditions": int(group[["fault_mode", "severity", "repeat"]].drop_duplicates().shape[0])}
    for metric in OVERALL_METRICS:
        row[f"{metric}_mean"] = float(group[metric].mean())
        row[f"{metric}_sd"] = float(group[metric].std(ddof=1)) if len(group) > 1 else np.nan
        lo, hi = stratified_bootstrap_ci(group, metric, seed=BOOTSTRAP_SEED + len(overall_rows) * 53)
        row[f"{metric}_ci95_low"] = lo
        row[f"{metric}_ci95_high"] = hi
    overall_rows.append(row)
overall = pd.DataFrame(overall_rows)
overall.to_csv(OUT / "rq3b_overall_policy_summary.csv", index=False)

# Primary paired comparisons: combined vs activity-only, degree-based and random.
# Episode matching uses the same dataset/fault/severity/repetition corruption stream.
paired_rows = []
pair_test_rows = []
for dataset, group in episode_policy.groupby("dataset", sort=True):
    for metric in ["mean_recall_across_record_budgets", "normalized_recovery_auc"]:
        wide = group.pivot(index=["fault_mode", "severity", "repeat"], columns="policy", values=metric)
        for competitor in ["activity_only", "degree_based", "random"]:
            if "combined_activity_reliability" not in wide or competitor not in wide:
                continue
            paired = wide[["combined_activity_reliability", competitor]].dropna().copy()
            paired["delta"] = paired["combined_activity_reliability"] - paired[competitor]
            lo, hi = stratified_bootstrap_ci(
                paired.reset_index(), "delta", seed=BOOTSTRAP_SEED + len(paired_rows) * 71
            )
            delta = paired.delta.to_numpy(float)
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", RuntimeWarning)
                    p_value = float(wilcoxon(
                        paired["combined_activity_reliability"].to_numpy(float),
                        paired[competitor].to_numpy(float),
                        alternative="two-sided", zero_method="wilcox", method="auto"
                    ).pvalue)
                if not np.isfinite(p_value):
                    p_value = 1.0
            except Exception:
                p_value = 1.0
            comparison = f"combined_activity_reliability_minus_{competitor}"
            paired_rows.append({
                "dataset": dataset, "metric": metric, "comparison": comparison,
                "n_paired_episode_conditions": int(len(delta)),
                "mean_paired_delta": float(np.mean(delta)) if len(delta) else np.nan,
                "sd_paired_delta": float(np.std(delta, ddof=1)) if len(delta) > 1 else np.nan,
                "paired_stratified_bootstrap_ci95_low": lo,
                "paired_stratified_bootstrap_ci95_high": hi,
                "wilcoxon_p_value": p_value,
            })
            pair_test_rows.append(p_value)

paired = pd.DataFrame(paired_rows)
if len(paired):
    paired["holm_adjusted_p_value"] = holm_adjust(pair_test_rows)
    paired["holm_significant_0_05"] = paired.holm_adjusted_p_value < 0.05
    paired["ci_positive"] = paired.paired_stratified_bootstrap_ci95_low > 0
    paired["ci_negative"] = paired.paired_stratified_bootstrap_ci95_high < 0
paired.to_csv(OUT / "rq3b_primary_paired_comparisons.csv", index=False)

# Exploratory reliability-only contrasts, reported without adding them to the 18-test primary family.
exploratory_rows = []
for dataset, group in episode_policy.groupby("dataset", sort=True):
    for metric in ["mean_recall_across_record_budgets", "normalized_recovery_auc"]:
        wide = group.pivot(index=["fault_mode", "severity", "repeat"], columns="policy", values=metric)
        if "reliability_only" not in wide or "activity_only" not in wide:
            continue
        p = wide[["reliability_only", "activity_only"]].dropna()
        d = p.reliability_only - p.activity_only
        lo, hi = stratified_bootstrap_ci(p.reset_index().assign(delta=d.to_numpy()), "delta",
                                         seed=BOOTSTRAP_SEED + 9000 + len(exploratory_rows))
        exploratory_rows.append({
            "dataset": dataset, "metric": metric, "comparison": "reliability_only_minus_activity_only",
            "n_paired_episode_conditions": int(len(d)), "mean_paired_delta": float(d.mean()),
            "paired_stratified_bootstrap_ci95_low": lo, "paired_stratified_bootstrap_ci95_high": hi,
        })
pd.DataFrame(exploratory_rows).to_csv(OUT / "rq3b_exploratory_reliability_comparisons.csv", index=False)

# ------------------------------------ PLOTS ----------------------------------------------------------
for dataset in [d["name"] for d in DATASETS]:
    plot_data = summary[summary.dataset == dataset].copy()
    if plot_data.empty:
        continue
    fig, ax = plt.subplots(figsize=(10, 5.8))
    for policy in POLICIES:
        p = plot_data[plot_data.policy == policy].sort_values("record_budget")
        if p.empty:
            continue
        ax.plot(p.record_budget_fraction * 100, p.hidden_attack_event_recall_mean,
                marker="o", linewidth=2, label=policy.replace("_", " "))
        if p.hidden_attack_event_recall_ci95_low.notna().all() and p.hidden_attack_event_recall_ci95_high.notna().all():
            ax.fill_between(p.record_budget_fraction.to_numpy(float) * 100,
                            p.hidden_attack_event_recall_ci95_low.to_numpy(float),
                            p.hidden_attack_event_recall_ci95_high.to_numpy(float), alpha=0.10)
    ax.set_title(f"{dataset}: hidden attack-event recall at equal unique-record budgets")
    ax.set_xlabel("Reference TEST population inspected (%)")
    ax.set_ylabel("Hidden attack-event recall (endpoint-touch proxy)")
    ax.set_ylim(bottom=0)
    ax.grid(True, alpha=0.25)
    ax.legend(fontsize=8, ncol=2)
    fig.tight_layout()
    fig.savefig(FIG_DIR / f"{dataset.lower()}_recall_vs_record_budget.png", dpi=180)
    plt.show()
    plt.close(fig)

# Overall normalized recovery AUC figure.
if not overall.empty:
    pivot = overall.pivot(index="dataset", columns="policy", values="normalized_recovery_auc_mean")
    ax = pivot.reindex(columns=POLICIES).plot(kind="bar", figsize=(11, 5.8), rot=0)
    ax.set_title("NEXUS RQ3B: normalized recovery AUC at equal unique-record budgets")
    ax.set_ylabel("Normalized recovery AUC")
    ax.set_xlabel("Dataset")
    ax.grid(axis="y", alpha=0.25)
    ax.legend(title="Policy", fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "rq3b_overall_normalized_recovery_auc.png", dpi=180)
    plt.show()
    plt.close()

# ------------------------------------ REPORT / PACKAGE -----------------------------------------------
report_lines = [
    "# NEXUS RQ3B — Equal unique-record-budget evidence acquisition",
    "",
    f"RQ3A input directory: `{ARTIFACT_ROOT}`",
    f"Output directory: `{OUT}`",
    f"Completed episodes: {actual_episodes}/{TOTAL_EPISODES}",
    f"Random orderings per episode: {RANDOM_DRAWS} (averaged within episode)",
    f"Unique-record budgets: {RECORD_BUDGET_FRACTIONS}",
    "",
    "## Design",
    "RQ3B verifies the saved RQ3A sample-audit files and reconstructs the deterministic sampled populations from the already-downloaded official Parquet partitions using the exact RQ3A split, sampling, and ThreaTrace mapping procedure. This repairs missing or invalid serialized audit rows without downloading datasets or rerunning the original 675-episode RQ3A experiment. The saved RQ3A fitted models are reused only when the saved audit's overlapping event identities and valid timestamps agree with the reconstruction; otherwise, only that dataset's models are rebuilt using TRAIN records only.",
    "All five policies are evaluated on the same observed endpoint candidate set and the same unique reference-event-record budgets. A record is charged once by `event_row_id`, even if it is incident to multiple queried nodes. Query responses are paginated by ascending event_row_id and truncated at the exact remaining budget. Duplicate response occurrences are logged separately.",
    "Precision at a record budget is defined as hidden endpoint-touch-positive records recovered divided by all unique reference records inspected at that budget. This charges already-observed records returned by the oracle as inspection cost. Conditional precision among hidden records is also reported separately as a diagnostic.",
    "The budgets are 1%, 2%, 5%, and 10% of the fixed reference TEST event population for each dataset. The same absolute record count is applied to all policies within a dataset and episode.",
    "",
    "## Primary results",
]
if not overall.empty:
    keep = ["dataset", "policy", "mean_recall_across_record_budgets_mean",
            "mean_precision_across_record_budgets_mean", "mean_conditional_hidden_precision_across_record_budgets_mean",
            "mean_f1_across_record_budgets_mean", "normalized_recovery_auc_mean",
            "mean_unique_records_inspected_mean", "mean_nodes_queried_mean"]
    report_lines.append(overall[keep].round(5).to_markdown(index=False))
report_lines.extend([
    "",
    "## Paired primary comparisons",
    "Positive deltas favour the combined activity+reliability policy. Wilcoxon signed-rank p-values are Holm-adjusted across 18 pre-specified tests (3 datasets × 3 competitors × 2 metrics). Bootstrap CIs are stratified by fault mode × severity and are descriptive 95% intervals.",
])
if not paired.empty:
    report_lines.append(paired.round(6).to_markdown(index=False))
report_lines.extend([
    "",
    "## Interpretation guardrails",
    "- Event positives are ThreaTrace node-level endpoint-touch proxies, not independently verified malicious-event labels.",
    "- The retrieval oracle represents a separate retained evidence source/backfill service. It does not show that a deleted record can be reconstructed from the same lossy provenance collector.",
    "- The selected-node candidate pool contains endpoints of actually observed TEST events only.",
    "- Hidden event IDs and labels are joined only after all policy rankings and random orderings are frozen.",
    "- The fixed budgets constrain unique event records inspected. Node-query counts and duplicate-return counts remain secondary costs.",
    "- Random permutations are averaged within each corruption episode and are not treated as independent corruption repetitions.",
    "- Synthetic corruption modes do not establish the empirical distribution of real collector failures.",
    "- This is a post-window forensic triage simulation, not a validated online incident-response system.",
    "",
    "## Output files",
    "- `rq3b_episode_metrics_raw.csv`: episode-level policy metrics at each equal record budget; random policy averaged over 20 draws within each episode.",
    "- `precision_at_record_budget`: hidden endpoint-touch-positive records recovered divided by all unique records inspected; `conditional_attack_precision_among_hidden_records` is a separate diagnostic.",
    "- `rq3b_episode_auc.csv`: episode-level normalized recovery AUC.",
    "- `rq3b_aggregate_by_record_budget.csv`: per-dataset, policy and record-budget means/SDs/stratified CIs.",
    "- `rq3b_episode_policy_means.csv`: budget-averaged metrics per corruption episode.",
    "- `rq3b_overall_policy_summary.csv`: overall per-dataset policy summary.",
    "- `rq3b_primary_paired_comparisons.csv`: paired comparisons with Holm correction.",
    "- `rq3b_exploratory_reliability_comparisons.csv`: exploratory reliability-only comparisons.",
    "- `rq3b_leakage_audit.json`: label/selection information-boundary audit.",
    "- `rq3b_model_restore_audit.csv`: confirms whether each saved RQ3A model was loaded or rebuilt on TRAIN only.",
    "- `rq3b_population_restore_audit.csv`: saved sample-audit row/timestamp integrity and deterministic population reconstruction checks.",
    "- `reconstructed_population/`: compressed restored populations used by RQ3B; original RQ3A files are not overwritten.",
    "- `figures/`: recall-versus-budget and overall AUC figures.",
])
(OUT / "rq3b_research_report.md").write_text("\n".join(report_lines), encoding="utf-8")

# ZIP the RQ3B outputs for durable download/sharing.
ZIP_PATH = OUT_PARENT / f"{OUT.name}.zip"
if ZIP_PATH.exists():
    ZIP_PATH.unlink()
with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=5) as zf:
    for path in OUT.rglob("*"):
        if path.is_file():
            zf.write(path, arcname=str(Path(OUT.name) / path.relative_to(OUT)))

print("\n" + "=" * 104)
print("NEXUS RQ3B | COMPLETE" if actual_episodes == TOTAL_EPISODES else "NEXUS RQ3B | PARTIAL — RESUME BY RERUNNING THIS SAME CELL")
print("=" * 104)
print(f"Episodes: {actual_episodes:,}/{TOTAL_EPISODES:,}")
print(f"RQ3A source directory: {ARTIFACT_ROOT}")
print(f"Output directory: {OUT}")
print(f"Results ZIP: {ZIP_PATH}")
print(f"Runtime this session: {(time.perf_counter() - START_TIME)/60:.2f} minutes")
print("\nOverall policy summary:")
display(overall.round(5))
print("\nPrimary paired comparisons:")
display(paired.round(6))
print("\nResearch report:")
display(Markdown((OUT / "rq3b_research_report.md").read_text(encoding="utf-8")))
print("\n[IMPORTANT] Oracle/backfill simulation; not recovery from the same lossy stream.")
print("[IMPORTANT] Labels are ThreaTrace endpoint-touch proxies, not verified event-level attack ground truth.")