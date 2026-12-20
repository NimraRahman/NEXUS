# ==================================================================================================
# NEXUS RQ3B — PAGINATION-ORDER ROBUSTNESS EXPERIMENT
# Complete single-cell Google Colab analysis. Reuses the exact RQ3A/RQ3B saved inputs.
#
# PURPOSE
#   Keep the RQ3A population, saved models, episode seeds, scoring/rankings, candidate sets,
#   five node-selection policies, 20 random node orderings, and exact record budgets unchanged.
#   Change ONLY the order in which the independent evidence oracle returns records for a queried node.
#
# PAGINATION MODES
#   1. chronological: exact RQ3B baseline (ascending event_row_id).
#   2. seeded_random: a deterministic, label-independent random permutation of each node's records.
#      The same node-level response order is shared across all policies in the same episode.
#   3. time_stratified_15m: round-robin across 15-minute event-time bins, with event_row_id order
#      preserved inside each bin. This is label-independent and uses the RQ3A 15-minute strata.
#
# IMPORTANT
#   - This cell does NOT rerun RQ3A, redownload datasets, refit models, or change node rankings.
#   - RQ3B did not persist complete per-episode node rankings. Therefore this cell deterministically
#     regenerates the same rankings from the saved populations and saved fitted models, and checks
#     the chronological results against the completed RQ3B episode CSV before interpreting deltas.
#   - Recreating the 675 rankings requires rescoring each corruption episode; expect a substantial
#     CPU run. The script checkpoints each completed episode to Google Drive and can resume.
#   - Oracle/backfill simulation only; it is not recovery from the same lossy collector stream.
#   - Positive event labels are ThreaTrace node-level endpoint-touch proxies, not verified event truth.
# ==================================================================================================

import os, sys, json, time, math, hashlib, warnings, zipfile, subprocess, importlib.util
from pathlib import Path
from datetime import datetime
from collections import defaultdict, deque

warnings.filterwarnings("ignore", category=FutureWarning)

# ------------------------------------ DEPENDENCIES -------------------------------------------------
_REQUIRED = {
    "numpy": "numpy", "pandas": "pandas", "sklearn": "scikit-learn",
    "scipy": "scipy", "joblib": "joblib", "matplotlib": "matplotlib",
    "IPython": "ipython", "psutil": "psutil",
}
_missing = [pkg for module, pkg in _REQUIRED.items() if importlib.util.find_spec(module) is None]
if _missing:
    print("[SETUP] Installing missing dependencies:", _missing, flush=True)
    subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *_missing])
else:
    print("[SETUP] Required Python dependencies already available; installed versions will be preserved.", flush=True)

import numpy as np
import pandas as pd
import joblib
import matplotlib.pyplot as plt
from scipy.stats import wilcoxon
from IPython.display import display, Markdown

# ------------------------------------ COLAB / INPUT PATHS ------------------------------------------
try:
    from google.colab import drive
except Exception as exc:
    raise RuntimeError("This cell is intended for Google Colab with Google Drive.") from exc

drive.mount("/content/drive", force_remount=False)
MYDRIVE = Path("/content/drive/MyDrive")
if not MYDRIVE.is_dir():
    raise RuntimeError("Google Drive is not mounted at /content/drive/MyDrive.")

PROJECT_ROOT = MYDRIVE / "NEXUS"
RQ3_PARENT = PROJECT_ROOT / "03_RESULTS" / "NEXUS_RQ3_RESULTS"
RQ3A_RUN = RQ3_PARENT / "RQ3_EVIDENCE_ACQUISITION_20261219_184429"
RQ3B_RUN = RQ3_PARENT / "RQ3B_EQUAL_RECORD_BUDGET" / "RUN_20261219_194155"
RECONSTRUCTED_DIR = RQ3B_RUN / "reconstructed_population"

for required_path in [PROJECT_ROOT, RQ3A_RUN, RQ3B_RUN, RECONSTRUCTED_DIR]:
    if not required_path.is_dir():
        raise FileNotFoundError(f"Required saved project path not found: {required_path}")

BASELINE_METRICS_PATH = RQ3B_RUN / "rq3b_episode_metrics_raw.csv"
MODEL_RESTORE_AUDIT_PATH = RQ3B_RUN / "rq3b_model_restore_audit.csv"
if not BASELINE_METRICS_PATH.is_file():
    raise FileNotFoundError(f"Original completed RQ3B episode metrics are missing: {BASELINE_METRICS_PATH}")
if not MODEL_RESTORE_AUDIT_PATH.is_file():
    raise FileNotFoundError(f"RQ3B model-restore audit is missing: {MODEL_RESTORE_AUDIT_PATH}")

# ------------------------------------ LOCKED EXPERIMENT CONFIG -------------------------------------
SEED = 42
PAGINATION_SEED = 20261220
CORRUPTION_REPEATS = 25
RANDOM_DRAWS = 20
DROP_SEVERITIES = [0.15, 0.30, 0.50]
RQ3_FAULT_MODES = ["random_event_loss", "burst_loss", "event_type_dependent_loss"]
RECORD_BUDGET_FRACTIONS = [0.01, 0.02, 0.05, 0.10]
COMBINED_ACTIVITY_WEIGHT = 0.60
COMBINED_RELIABILITY_WEIGHT = 0.40
BOOTSTRAP_REPS = 3000
BOOTSTRAP_SEED = 20261220
PAGINATION_METHODS = ["chronological", "seeded_random", "time_stratified_15m"]
POLICIES = ["activity_only", "reliability_only", "combined_activity_reliability", "degree_based", "random"]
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
DROP_MODES = {"random_event_loss", "burst_loss", "source_specific_loss", "event_type_dependent_loss"}
DATASETS = [
    {"name": "FIVEDIRECTIONS_E3", "slug": "fivedirections_e3", "platform": "Windows", "rows": 80640, "train": 40320, "validation": 13440, "test": 26880, "positive": 3031},
    {"name": "THEIA_E3", "slug": "theia_e3", "platform": "Linux", "rows": 63316, "train": 28420, "validation": 5356, "test": 29540, "positive": 469},
    {"name": "CADETS_E3", "slug": "cadets_e3", "platform": "FreeBSD", "rows": 133700, "train": 81760, "validation": 13440, "test": 38500, "positive": 5340},
]

CONFIG = {
    "experiment": "NEXUS_RQ3B_PAGINATION_ROBUSTNESS",
    "robustness_code_version": "2026-12-20-r2",
    "rq3a_run": str(RQ3A_RUN),
    "rq3b_run": str(RQ3B_RUN),
    "pagination_methods": PAGINATION_METHODS,
    "pagination_seed": PAGINATION_SEED,
    "random_draws_per_episode": RANDOM_DRAWS,
    "record_budget_fractions": RECORD_BUDGET_FRACTIONS,
    "corruption_repeats": CORRUPTION_REPEATS,
    "fault_modes": RQ3_FAULT_MODES,
    "severity_levels": DROP_SEVERITIES,
    "note": "Same RQ3B populations/models/rankings/node selection; only within-node oracle response order varies.",
}
CONFIG_SIGNATURE = hashlib.sha256(json.dumps(CONFIG, sort_keys=True).encode("utf-8")).hexdigest()
OUT_PARENT = RQ3_PARENT / "RQ3B_PAGINATION_ROBUSTNESS"
OUT_PARENT.mkdir(parents=True, exist_ok=True)
matching_runs = []
for candidate in OUT_PARENT.glob("RUN_*"):
    cfg = candidate / "pagination_robustness_configuration.json"
    if candidate.is_dir() and cfg.is_file():
        try:
            saved = json.loads(cfg.read_text(encoding="utf-8"))
            if saved.get("signature") == CONFIG_SIGNATURE:
                matching_runs.append(candidate)
        except Exception:
            pass
if matching_runs:
    OUT = max(matching_runs, key=lambda p: p.stat().st_mtime)
    print(f"[RESUME] Using existing robustness run: {OUT}", flush=True)
else:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    OUT = OUT_PARENT / f"RUN_{stamp}"
    OUT.mkdir(parents=True, exist_ok=False)
    print(f"[OUTPUT] New pagination robustness run: {OUT}", flush=True)
OUT.mkdir(parents=True, exist_ok=True)
FIG_DIR = OUT / "figures"
FIG_DIR.mkdir(exist_ok=True)
RAW_PATH = OUT / "rq3b_pagination_episode_metrics_raw.csv"
(OUT / "pagination_robustness_configuration.json").write_text(
    json.dumps({"signature": CONFIG_SIGNATURE, **CONFIG}, indent=2), encoding="utf-8"
)

# ------------------------------------ ORIGINAL RQ3B CHECKPOINT --------------------------------------
model_restore = pd.read_csv(MODEL_RESTORE_AUDIT_PATH)
if not {"dataset", "model_source"}.issubset(model_restore.columns):
    raise RuntimeError("RQ3B model restore audit does not contain dataset/model_source fields.")
for ds in DATASETS:
    row = model_restore.loc[model_restore.dataset.astype(str).eq(ds["name"])]
    if len(row) != 1 or str(row.iloc[0].model_source) != "saved_RQ3A_model_artifact":
        raise RuntimeError(
            f"The completed RQ3B run did not use the saved RQ3A fitted model for {ds['name']}. "
            "This robustness test is designed to retain the exact saved models; stopping rather than silently refitting."
        )

# ------------------------------------ FEATURE / MODEL UTILITIES ------------------------------------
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
        "arrival_baseline_seconds": 1.0, "op_counts": op_counts,
    }


def build_feature_bundle(frame, refstats):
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
        "obs_out_of_order": out_of_order,
    }, index=d.index).replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32)
    return d, activity, observation


def score_iforest_ensemble(models, matrix):
    return np.mean(np.vstack([-model.score_samples(matrix) for model in models]), axis=0)


def simulate_fault(frame, mode, severity, seed):
    # Exact copy of the RQ3B/RQ3A fault episode logic; no labels enter the simulator.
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
        else:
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
    else:
        raise ValueError(f"Unsupported RQ3B fault mode: {mode}")
    d["obs_ts"] = pd.to_datetime(d.obs_ts, utc=True, errors="coerce")
    d["arrival_ts"] = pd.to_datetime(d.arrival_ts, utc=True, errors="coerce")
    meta = {
        "mode": mode, "requested_severity": float(severity),
        "actual_drop_fraction": float(len(hidden) / max(1, len(frame))),
        "affected_observed_fraction": float(d._fault_event.mean()) if len(d) else 0.0,
        "input_events": int(len(frame)), "observed_events": int(len(d)), "hidden_events": int(len(hidden)),
    }
    return d, hidden, meta


def build_node_rankings(selection_events):
    if list(selection_events.columns) != SELECTION_COLUMNS:
        raise RuntimeError(f"Selection columns do not match allowlist: {list(selection_events.columns)}")
    bad = [c for c in selection_events.columns if any(token in c.lower() for token in FORBIDDEN_SELECTION_TOKENS)]
    if bad:
        raise RuntimeError(f"Forbidden selection fields reached node ranking: {bad}")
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
    combined_event = (
        COMBINED_ACTIVITY_WEIGHT * selection_events.activity_rank.to_numpy(float)
        + COMBINED_RELIABILITY_WEIGHT * selection_events.fault_probability.to_numpy(float)
    )
    src["event_combined_score"] = combined_event
    dst["event_combined_score"] = combined_event
    return pd.concat([src, dst], ignore_index=True).groupby("node_id", as_index=False).agg(
        activity_score=("activity_rank", "max"),
        reliability_score=("fault_probability", "max"),
        combined_score=("event_combined_score", "max"),
        observed_incident_event_degree=("neighbor_id", "size"),
        unique_observed_neighbours=("neighbor_id", "nunique"),
    )


def stable_ranking(node_table, score_column):
    return node_table.sort_values([score_column, "node_id"], ascending=[False, True], kind="mergesort").node_id.astype(str).tolist()

# ------------------------------------ LOAD SAVED POPULATIONS / MODELS -------------------------------
EXPECTED_POPULATION = {
    d["name"]: {"total": d["rows"], "train": d["train"], "validation": d["validation"],
                "test": d["test"], "test_proxy_positive": d["positive"]} for d in DATASETS
}
RESTORED = {}
for ds_index, ds in enumerate(DATASETS):
    name, slug = ds["name"], ds["slug"]
    pop_path = RECONSTRUCTED_DIR / f"{slug}_sample_audit_reconstructed.csv.gz"
    model_path = RQ3A_RUN / "audits" / f"{slug}_rq3_models.joblib"
    if not pop_path.is_file():
        raise FileNotFoundError(f"Reconstructed population saved by completed RQ3B is missing: {pop_path}")
    if not model_path.is_file():
        raise FileNotFoundError(f"Saved RQ3A fitted model bundle is missing: {model_path}")
    print(f"[RESTORE] {name}: loading the saved reconstructed RQ3A population and saved RQ3A models...", flush=True)
    dtypes = {
        "src_id": "string", "dst_id": "string", "operation": "string", "src_type": "string",
        "dst_type": "string", "event_uuid": "string", "split": "string",
        "partition_date": "string", "window_id": "string",
    }
    full = pd.read_csv(pop_path, compression="gzip", dtype=dtypes, keep_default_na=False, low_memory=False)
    required = {"src_id", "dst_id", "ts_utc", "operation", "src_type", "dst_type", "event_uuid", "split", "event_row_id", "y_event"}
    missing = sorted(required - set(full.columns))
    if missing:
        raise RuntimeError(f"Saved reconstructed population {name} is missing columns: {missing}")
    # CSV round-tripping can serialize valid pandas timestamps with mixed precision
    # (whole seconds, milliseconds, microseconds, nanoseconds) and mixed ISO separators.
    # pandas' default format inference may parse the first pattern and mark later valid
    # patterns as NaT. Use the explicit mixed-format parser; never drop rows.
    raw_ts = full["ts_utc"].astype("string").str.strip()
    parsed_ts = pd.to_datetime(raw_ts, format="mixed", utc=True, errors="coerce")
    if parsed_ts.isna().any():
        # A second ISO-8601 pass covers valid variants not recognized by mixed inference.
        bad_mask = parsed_ts.isna()
        iso_retry = pd.to_datetime(raw_ts.loc[bad_mask], format="ISO8601", utc=True, errors="coerce")
        parsed_ts.loc[bad_mask] = iso_retry
    if parsed_ts.isna().any():
        bad_values = raw_ts.loc[parsed_ts.isna()].drop_duplicates().head(12).tolist()
        raise RuntimeError(
            f"Saved reconstructed population {name} still contains {int(parsed_ts.isna().sum())} "
            f"unparseable timestamp strings after mixed/ISO-8601 parsing. No rows were dropped. "
            f"Examples: {bad_values}"
        )
    full["ts_utc"] = parsed_ts
    full["event_row_id"] = pd.to_numeric(full["event_row_id"], errors="raise").astype(np.int64)
    full["y_event"] = pd.to_numeric(full["y_event"], errors="raise").astype(np.int8)
    if full.event_row_id.duplicated().any():
        raise RuntimeError(f"Duplicate event_row_id in saved {name} reconstructed population.")
    print(
        f"  [TIMESTAMP PARSE] {name}: rows={len(full):,}; valid UTC timestamps={int(full.ts_utc.notna().sum()):,}; "
        "mixed ISO-8601 precision handled; no rows dropped.", flush=True
    )
    observed = {
        "total": int(len(full)), "train": int(full.split.eq("train").sum()),
        "validation": int(full.split.eq("validation").sum()), "test": int(full.split.eq("test").sum()),
        "test_proxy_positive": int(full.loc[full.split.eq("test"), "y_event"].sum()),
    }
    if observed != EXPECTED_POPULATION[name]:
        raise RuntimeError(f"Saved {name} population differs from the completed RQ3A log. Expected={EXPECTED_POPULATION[name]} Found={observed}")

    model_bundle = joblib.load(model_path)
    if not isinstance(model_bundle, dict) or not {"iforest_models", "reliability_model"}.issubset(model_bundle):
        raise RuntimeError(f"Saved RQ3A model artifact has an unexpected schema: {model_path}")
    if len(model_bundle["iforest_models"]) != 3:
        raise RuntimeError(f"Expected 3 RQ3A Isolation Forest models for {name}; found {len(model_bundle['iforest_models'])}")
    if "activity_features" in model_bundle and list(model_bundle["activity_features"]) != ACT_COLS:
        raise RuntimeError(f"Saved RQ3A activity feature schema mismatch for {name}.")
    if "observation_features" in model_bundle and list(model_bundle["observation_features"]) != OBS_COLS:
        raise RuntimeError(f"Saved RQ3A reliability feature schema mismatch for {name}.")

    train_raw = full.loc[full.split.eq("train")].copy()
    validation_raw = full.loc[full.split.eq("validation")].copy()
    test_raw = full.loc[full.split.eq("test")].copy().sort_values(["ts_utc", "event_uuid"], kind="mergesort").reset_index(drop=True)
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
    # Smoke-test deserialization and feature compatibility without changing/fitting either model.
    _ = score_iforest_ensemble(model_bundle["iforest_models"], x_validation[:min(20, len(x_validation))])
    _ = model_bundle["reliability_model"].predict_proba(x_validation_observation[:min(20, len(x_validation_observation))])
    validation_activity_scores = score_iforest_ensemble(model_bundle["iforest_models"], x_validation)
    record_budgets = sorted(set(max(1, int(math.ceil(len(test_raw) * f))) for f in RECORD_BUDGET_FRACTIONS))
    history = pd.concat([train_nolabel, validation_nolabel], ignore_index=True)
    RESTORED[name] = {
        "test_raw": test_raw, "test_nolabel": test_nolabel, "history": history, "refs": refs,
        "iforest_models": model_bundle["iforest_models"],
        "reliability_model": model_bundle["reliability_model"],
        "validation_activity_scores": validation_activity_scores,
        "record_budgets": record_budgets,
    }
    print(f"  {name}: population={len(full):,}; test={len(test_raw):,}; budgets={record_budgets}; saved models loaded; no model fitting.", flush=True)
    del full, train_raw, validation_raw, train_nolabel, validation_nolabel, train_validation
    del validation_features, validation_activity, validation_observation, x_validation, x_validation_observation, model_bundle

# ------------------------------------ PAGINATION ORDERS ---------------------------------------------
def _stable_node_seed(dataset_name, episode_seed, node_id):
    token = f"{PAGINATION_SEED}|{dataset_name}|{episode_seed}|{node_id}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(token).digest()[:8], "little", signed=False)


def build_pagination_orders(test_raw, dataset_name, episode_seed):
    """Return node->event-id arrays for all three oracle page orders; labels are not read."""
    by_node = defaultdict(list)
    ts_ns = pd.to_datetime(test_raw.ts_utc, utc=True).astype("int64").to_numpy()
    bucket_ids = (ts_ns // (900 * 10**9)).astype(np.int64)
    for eid, src, dst, bucket in zip(
        test_raw.event_row_id.to_numpy(np.int64),
        test_raw.src_id.astype(str).to_numpy(),
        test_raw.dst_id.astype(str).to_numpy(),
        bucket_ids,
    ):
        by_node[src].append((int(eid), int(bucket)))
        if dst != src:
            by_node[dst].append((int(eid), int(bucket)))

    chronological, seeded_random, time_stratified = {}, {}, {}
    for node, pairs in by_node.items():
        # An event occurs at most once in the adjacency of a given endpoint.
        unique = {int(eid): int(bucket) for eid, bucket in pairs}
        ids = np.asarray(sorted(unique), dtype=np.int64)
        chronological[node] = ids
        rng = np.random.default_rng(_stable_node_seed(dataset_name, episode_seed, node))
        seeded_random[node] = rng.permutation(ids).astype(np.int64, copy=False)

        # Time-stratified: round-robin over ascending 15-minute buckets. Records remain
        # chronological within each bucket; no attack labels or hidden IDs are referenced.
        groups = defaultdict(list)
        for eid in ids:
            groups[unique[int(eid)]].append(int(eid))
        ordered_buckets = sorted(groups)
        for b in ordered_buckets:
            groups[b].sort()
        positions = {b: 0 for b in ordered_buckets}
        active = deque(ordered_buckets)
        stratified_ids = []
        while active:
            b = active.popleft()
            pos = positions[b]
            values = groups[b]
            stratified_ids.append(values[pos])
            pos += 1
            positions[b] = pos
            if pos < len(values):
                active.append(b)
        time_stratified[node] = np.asarray(stratified_ids, dtype=np.int64)

    return {
        "chronological": chronological,
        "seeded_random": seeded_random,
        "time_stratified_15m": time_stratified,
    }


def evaluate_ordering_equal_records(order_nodes, adjacency, budgets, event_lookup, hidden_positive_total, hidden_total):
    """Exact RQ3B retrieval semantics, with only per-node record-return order changed."""
    max_budget = int(max(budgets))
    seen = set()
    nodes_queried = 0
    duplicate_returns = 0
    hidden_retrieved = 0
    positive_retrieved = 0
    budget_set = set(map(int, budgets))
    snapshots = {}
    for node in order_nodes:
        if len(seen) >= max_budget:
            break
        nodes_queried += 1
        incident_ids = adjacency.get(str(node), np.empty(0, dtype=np.int64))
        for event_id in incident_ids:
            event_id = int(event_id)
            if event_id in seen:
                duplicate_returns += 1
                continue
            seen.add(event_id)
            is_hidden, y_value = event_lookup[event_id]
            if is_hidden:
                hidden_retrieved += 1
                positive_retrieved += int(y_value == 1)
            current_count = len(seen)
            if current_count in budget_set:
                precision = positive_retrieved / max(1, current_count)
                conditional_precision = positive_retrieved / max(1, hidden_retrieved)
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
                    "conditional_attack_precision_among_hidden_records": float(conditional_precision),
                    "f1_at_record_budget": float(f1),
                    "attack_positive_records_per_1000_inspected": float(1000.0 * precision),
                }
            if current_count >= max_budget:
                break
        if len(seen) >= max_budget:
            break
    missing = [int(b) for b in budgets if int(b) not in snapshots]
    if missing:
        raise RuntimeError(f"Could not reach record budgets {missing}; unique records inspected={len(seen)} of {max_budget}.")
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
if RAW_PATH.is_file() and RAW_PATH.stat().st_size > 0:
    existing = pd.read_csv(RAW_PATH)
    required_checkpoint = {"dataset", "fault_mode", "severity", "repeat", "pagination_method", "policy", "record_budget"}
    if not required_checkpoint.issubset(existing.columns):
        raise RuntimeError("Existing robustness checkpoint has an incompatible schema; refusing to append.")
    valid_indexes = []
    for vals, group in existing.groupby(["dataset", "fault_mode", "severity", "repeat"], sort=False):
        ds_name = str(vals[0])
        expected_budgets = set(RESTORED[ds_name]["record_budgets"])
        got = set((str(r.pagination_method), str(r.policy), int(r.record_budget)) for r in group[["pagination_method", "policy", "record_budget"]].itertuples(index=False))
        target = {(method, policy, budget) for method in PAGINATION_METHODS for policy in POLICIES for budget in expected_budgets}
        if len(group) == len(target) and got == target:
            done_episodes.add(episode_key(*vals))
            valid_indexes.extend(group.index.tolist())
    if len(valid_indexes) != len(existing):
        existing = existing.loc[valid_indexes].copy()
        existing.to_csv(RAW_PATH, index=False)
        print("[RESUME] Removed incomplete/duplicate episode rows from the checkpoint.", flush=True)
    print(f"[RESUME] {len(done_episodes)}/675 complete pagination episodes already saved.", flush=True)

TOTAL_EPISODES = len(DATASETS) * len(RQ3_FAULT_MODES) * len(DROP_SEVERITIES) * CORRUPTION_REPEATS
START_TIME = time.perf_counter()
EPISODE_COUNTER = len(done_episodes)
RANKING_AUDIT_ROWS = []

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

                # 1. Same synthetic corruption episode as RQ3B.
                corrupted_observed, hidden_nolabel, fault_meta = simulate_fault(
                    test_original_nolabel, mode, severity, episode_seed
                )
                if hidden_nolabel.empty:
                    raise RuntimeError(f"No hidden events for {name}/{mode}/{severity}/repeat={repeat}.")

                # 2. Same scoring pipeline, same saved models, same TRAIN+VALIDATION history.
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
                    raise RuntimeError(f"Scored/observed alignment mismatch for {name}/{mode}/{severity}/repeat={repeat}.")
                activity_scores = score_iforest_ensemble(bundle["iforest_models"], x_activity_test)
                activity_percentiles = percentile_rank(validation_scores, activity_scores)
                fault_probabilities = bundle["reliability_model"].predict_proba(x_observation_test)[:, 1]

                # 3. Build the exact same label-free selection input and node rankings ONCE.
                selection_events = pd.DataFrame({
                    "src_id": scored_test.src_id.astype(str).to_numpy(),
                    "dst_id": scored_test.dst_id.astype(str).to_numpy(),
                    "activity_rank": np.asarray(activity_percentiles, dtype=float),
                    "fault_probability": np.asarray(fault_probabilities, dtype=float),
                })[SELECTION_COLUMNS]
                node_table = build_node_rankings(selection_events)
                candidate_nodes = node_table.node_id.astype(str).to_numpy()
                if not len(candidate_nodes):
                    raise RuntimeError(f"No observed candidate nodes for {name}/{mode}/{severity}/repeat={repeat}.")
                orderings = {policy: stable_ranking(node_table, score_col) for policy, score_col in RANKING_COLUMNS.items()}
                random_rng = np.random.default_rng(episode_seed + 900000)
                random_orderings = [random_rng.permutation(candidate_nodes).astype(str).tolist() for _ in range(RANDOM_DRAWS)]
                ranking_hash_payload = "\n".join(
                    f"{policy}|" + "|".join(orderings[policy]) for policy in sorted(orderings)
                ) + "\nrandom|" + "\n".join("|".join(x) for x in random_orderings)
                ranking_hash = hashlib.sha256(ranking_hash_payload.encode("utf-8")).hexdigest()

                # 4. Freeze rankings, then build pagination with an explicit label-free projection.
                # The pagination builder cannot receive y_event, split, event UUIDs, or hidden flags.
                pagination_input = full_test[["event_row_id", "src_id", "dst_id", "ts_utc"]].copy()
                pagination_orders = build_pagination_orders(pagination_input, name, episode_seed)
                del pagination_input

                # Only after rankings and pagination orders are frozen do labels/hidden flags enter.
                hidden_ids = set(hidden_nolabel.event_row_id.astype(np.int64).tolist())
                ref_y = full_test[["event_row_id", "y_event"]].copy()
                hidden_flags = ref_y.event_row_id.isin(hidden_ids).to_numpy(bool)
                y_values = ref_y.y_event.to_numpy(np.int8)
                event_ids = ref_y.event_row_id.to_numpy(np.int64)
                event_lookup = {
                    int(eid): (bool(is_hidden), int(y))
                    for eid, is_hidden, y in zip(event_ids, hidden_flags, y_values)
                }
                hidden_total = int(hidden_flags.sum())
                hidden_positive_total = int(y_values[hidden_flags].sum())
                if hidden_total != len(hidden_nolabel):
                    raise RuntimeError(f"Hidden-event ID reconciliation failed for {name}/{mode}/{severity}/repeat={repeat}.")

                # 5. Same per-episode seeded pagination schedule is shared by every policy.
                episode_rows = []
                for pagination_method in PAGINATION_METHODS:
                    adjacency = pagination_orders[pagination_method]
                    for policy in [p for p in POLICIES if p != "random"]:
                        snapshots = evaluate_ordering_equal_records(
                            orderings[policy], adjacency, budgets, event_lookup, hidden_positive_total, hidden_total
                        )
                        auc_value = normalized_recovery_auc(snapshots, budgets)
                        for budget in budgets:
                            episode_rows.append({
                                "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                                "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                                "pagination_method": pagination_method, "policy": policy,
                                "record_budget": int(budget), "random_draw_count": 1,
                                **snapshots[int(budget)], "normalized_recovery_auc": float(auc_value),
                                "actual_drop_fraction": float(fault_meta["actual_drop_fraction"]),
                                "observed_fraction": float(len(corrupted_observed) / max(1, len(full_test))),
                                "ranking_sha256": ranking_hash,
                            })

                    random_draw_snapshots = []
                    random_draw_aucs = []
                    for random_order in random_orderings:
                        snapshots = evaluate_ordering_equal_records(
                            random_order, adjacency, budgets, event_lookup, hidden_positive_total, hidden_total
                        )
                        random_draw_snapshots.append(snapshots)
                        random_draw_aucs.append(normalized_recovery_auc(snapshots, budgets))
                    for budget in budgets:
                        draw_rows = [s[int(budget)] for s in random_draw_snapshots]
                        metrics_to_average = [
                            "actual_records_inspected", "reference_population_fraction_inspected", "actual_nodes_queried",
                            "duplicate_records_encountered", "hidden_records_recovered", "hidden_positive_records_recovered",
                            "hidden_records_available", "hidden_positive_records_available", "hidden_record_recovery_rate",
                            "hidden_attack_event_recall", "precision_at_record_budget",
                            "conditional_attack_precision_among_hidden_records", "f1_at_record_budget",
                            "attack_positive_records_per_1000_inspected",
                        ]
                        mean_metrics = {m: float(np.mean([r[m] for r in draw_rows])) for m in metrics_to_average}
                        mean_metrics.update({
                            f"random_draw_sd_{m}": float(np.std([r[m] for r in draw_rows], ddof=1))
                            for m in metrics_to_average
                        })
                        episode_rows.append({
                            "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                            "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                            "pagination_method": pagination_method, "policy": "random",
                            "record_budget": int(budget), "random_draw_count": int(RANDOM_DRAWS),
                            **mean_metrics, "normalized_recovery_auc": float(np.mean(random_draw_aucs)),
                            "random_draw_sd_normalized_recovery_auc": float(np.std(random_draw_aucs, ddof=1)),
                            "actual_drop_fraction": float(fault_meta["actual_drop_fraction"]),
                            "observed_fraction": float(len(corrupted_observed) / max(1, len(full_test))),
                            "ranking_sha256": ranking_hash,
                        })

                # One atomic episode checkpoint: 3 pagination modes x 5 policies x 4 budgets = 60 rows.
                episode_frame = pd.DataFrame(episode_rows)
                expected_rows = len(PAGINATION_METHODS) * len(POLICIES) * len(budgets)
                if len(episode_frame) != expected_rows:
                    raise RuntimeError(f"Episode output row count incorrect: expected {expected_rows}, got {len(episode_frame)}")
                episode_frame.to_csv(RAW_PATH, mode="a", header=not RAW_PATH.exists(), index=False)
                done_episodes.add(key)
                EPISODE_COUNTER += 1
                RANKING_AUDIT_ROWS.append({
                    "dataset": name, "fault_mode": mode, "severity": float(severity), "repeat": int(repeat),
                    "episode_seed": int(episode_seed), "candidate_nodes": int(len(candidate_nodes)),
                    "ranking_sha256": ranking_hash, "same_rankings_reused_for_all_pagination_methods": True,
                    "hidden_events_used_before_ranking_freeze": False,
                })
                if EPISODE_COUNTER % 5 == 0 or EPISODE_COUNTER == TOTAL_EPISODES:
                    print(
                        f"[ROBUSTNESS progress] {EPISODE_COUNTER}/{TOTAL_EPISODES} | {name} | {mode} | "
                        f"severity={severity:.2f} | repeat={repeat + 1}/{CORRUPTION_REPEATS} | "
                        f"pagination={PAGINATION_METHODS} | episode={(time.perf_counter()-ep_start):.1f}s | "
                        f"elapsed={(time.perf_counter()-START_TIME)/60:.1f}min",
                        flush=True,
                    )
                del corrupted_observed, hidden_nolabel, scoring_input, scored_all, activity_all, observation_all
                del scored_test, x_activity_test, x_observation_test, selection_events, node_table
                del pagination_orders, event_lookup, ref_y, hidden_flags, y_values, event_ids
                del random_draw_snapshots, random_draw_aucs, episode_rows, episode_frame, orderings, random_orderings

# ------------------------------------ VERIFY COMPLETION ---------------------------------------------
if not RAW_PATH.is_file() or RAW_PATH.stat().st_size == 0:
    raise RuntimeError("No pagination robustness results were written.")
raw = pd.read_csv(RAW_PATH)
actual_episodes = raw[["dataset", "fault_mode", "severity", "repeat"]].drop_duplicates().shape[0]
if actual_episodes != TOTAL_EPISODES:
    raise RuntimeError(f"Pagination robustness run incomplete: {actual_episodes}/{TOTAL_EPISODES} episodes. Checkpoint saved; rerun this cell to resume.")

# ------------------------------------ CHRONOLOGICAL REPRODUCTION CHECK -------------------------------
baseline = pd.read_csv(BASELINE_METRICS_PATH)
KEYS = ["dataset", "fault_mode", "severity", "repeat", "policy", "record_budget"]
CHECK_METRICS = [
    "actual_records_inspected", "actual_nodes_queried", "duplicate_records_encountered",
    "hidden_records_recovered", "hidden_positive_records_recovered", "hidden_attack_event_recall",
    "precision_at_record_budget", "conditional_attack_precision_among_hidden_records", "normalized_recovery_auc",
]
required_baseline = set(KEYS + CHECK_METRICS)
if not required_baseline.issubset(baseline.columns):
    raise RuntimeError(f"Original RQ3B baseline CSV lacks columns: {sorted(required_baseline - set(baseline.columns))}")
chronological = raw.loc[raw.pagination_method.eq("chronological")].copy()
chronological = chronological[KEYS + CHECK_METRICS]
base_cmp = baseline[KEYS + CHECK_METRICS].merge(
    chronological, on=KEYS, how="outer", suffixes=("_rq3b_original", "_reproduced"), indicator=True
)
check_rows = []
for metric in CHECK_METRICS:
    left = pd.to_numeric(base_cmp[f"{metric}_rq3b_original"], errors="coerce")
    right = pd.to_numeric(base_cmp[f"{metric}_reproduced"], errors="coerce")
    both = base_cmp._merge.eq("both") & left.notna() & right.notna()
    # Use a tight numeric tolerance for all columns. Random-policy node-query counts
    # are averages over 20 draws and can be floating-point values in the CSV.
    matched = both & np.isclose(left, right, rtol=0.0, atol=1e-10, equal_nan=False)
    check_rows.append({
        "metric": metric, "matched_rows": int(matched.sum()), "total_joined_rows": int(len(base_cmp)),
        "max_absolute_difference": float(np.nanmax(np.abs(left[both] - right[both]))) if both.any() else np.nan,
        "status": "PASS" if bool(matched.all()) and base_cmp._merge.eq("both").all() else "MISMATCH",
    })
chronology_check = pd.DataFrame(check_rows)
chronology_check.to_csv(OUT / "rq3b_chronological_baseline_reproduction_check.csv", index=False)
chronology_pass = bool(chronology_check.status.eq("PASS").all() and base_cmp._merge.eq("both").all())
print("[BASELINE CHECK] Chronological replay matches original RQ3B:", "PASS" if chronology_pass else "MISMATCH", flush=True)
if not chronology_pass:
    base_cmp.to_csv(OUT / "rq3b_chronological_baseline_row_differences.csv", index=False)
    raise RuntimeError(
        "The reproduced chronological pagination does not exactly match saved RQ3B metrics. "
        "No pagination robustness inference will be finalized. Inspect the baseline reproduction CSVs."
    )

# ------------------------------------ RANKING AUDIT -------------------------------------------------
# Each episode has one ranking hash across all three page-order conditions. This verifies that
# pagination is the only changed factor in this experiment.
rhash = raw.groupby(["dataset", "fault_mode", "severity", "repeat"], as_index=False).agg(
    n_pagination_methods=("pagination_method", "nunique"),
    n_ranking_hashes=("ranking_sha256", "nunique"),
    ranking_sha256=("ranking_sha256", "first"),
)
if not (rhash.n_pagination_methods.eq(3).all() and rhash.n_ranking_hashes.eq(1).all()):
    raise RuntimeError("Ranking hash audit failed: rankings differed across pagination modes.")
rhash["same_rankings_reused_across_pagination_methods"] = True
rhash.to_csv(OUT / "rq3b_pagination_ranking_identity_audit.csv", index=False)

# ------------------------------------ STATISTICAL UTILITIES ------------------------------------------
def stratified_bootstrap_ci(frame, value_column, strata=("fault_mode", "severity"), seed=BOOTSTRAP_SEED, reps=BOOTSTRAP_REPS):
    work = frame[list(strata) + [value_column]].dropna()
    groups = []
    for _, group in work.groupby(list(strata), sort=True):
        vals = group[value_column].to_numpy(float)
        vals = vals[np.isfinite(vals)]
        if len(vals):
            groups.append(vals)
    if not groups:
        return np.nan, np.nan
    rng = np.random.default_rng(seed)
    boot = np.empty(reps, dtype=float)
    for b in range(reps):
        boot[b] = np.mean([rng.choice(g, size=len(g), replace=True).mean() for g in groups])
    return tuple(float(x) for x in np.quantile(boot, [0.025, 0.975]))


def holm_adjust(p_values):
    p = np.asarray(p_values, dtype=float)
    if not len(p):
        return p
    order = np.argsort(p)
    adjusted = np.empty(len(p), dtype=float)
    running = 0.0
    for rank, idx in enumerate(order):
        value = min(1.0, (len(p) - rank) * p[idx])
        running = max(running, value)
        adjusted[idx] = running
    return adjusted


def paired_test(frame, value_column, seed):
    d = frame["delta"].to_numpy(float)
    lo, hi = stratified_bootstrap_ci(frame, "delta", seed=seed)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            p = float(wilcoxon(frame["left"].to_numpy(float), frame["right"].to_numpy(float),
                               alternative="two-sided", zero_method="wilcox", method="auto").pvalue)
        if not np.isfinite(p):
            p = 1.0
    except Exception:
        p = 1.0
    return float(np.mean(d)), float(np.std(d, ddof=1)) if len(d) > 1 else np.nan, lo, hi, p

# One row per episode / policy / pagination mode; average the four budgets inside the episode.
EPISODE_KEYS = ["dataset", "fault_mode", "severity", "repeat", "pagination_method", "policy"]
auc_episode = raw[EPISODE_KEYS + ["normalized_recovery_auc"]].drop_duplicates(EPISODE_KEYS)
episode_policy = raw.groupby(EPISODE_KEYS, as_index=False).agg(
    mean_recall_across_record_budgets=("hidden_attack_event_recall", "mean"),
    mean_precision_across_record_budgets=("precision_at_record_budget", "mean"),
    mean_conditional_hidden_precision_across_record_budgets=("conditional_attack_precision_among_hidden_records", "mean"),
    mean_f1_across_record_budgets=("f1_at_record_budget", "mean"),
    mean_nodes_queried=("actual_nodes_queried", "mean"),
    mean_duplicates=("duplicate_records_encountered", "mean"),
    mean_unique_records_inspected=("actual_records_inspected", "mean"),
)
episode_policy = episode_policy.merge(auc_episode, on=EPISODE_KEYS, how="left", validate="one_to_one")
episode_policy.to_csv(OUT / "rq3b_pagination_episode_policy_means.csv", index=False)

# Per-record-budget descriptive statistics.
BUDGET_METRICS = [
    "hidden_attack_event_recall", "precision_at_record_budget",
    "conditional_attack_precision_among_hidden_records", "f1_at_record_budget",
    "normalized_recovery_auc", "actual_nodes_queried", "duplicate_records_encountered",
]
summary_rows = []
for (dataset, pagination_method, policy, budget), group in raw.groupby(
    ["dataset", "pagination_method", "policy", "record_budget"], sort=True
):
    test_n = RESTORED[dataset]["test_raw"].shape[0]
    row = {
        "dataset": dataset, "pagination_method": pagination_method, "policy": policy,
        "record_budget": int(budget), "record_budget_fraction": float(budget / test_n),
        "n_corruption_episodes": int(group[["fault_mode", "severity", "repeat"]].drop_duplicates().shape[0]),
    }
    for metric in BUDGET_METRICS:
        vals = group[metric].to_numpy(float)
        lo, hi = stratified_bootstrap_ci(group, metric, seed=BOOTSTRAP_SEED + len(summary_rows) * 31)
        row[f"{metric}_mean"] = float(np.nanmean(vals))
        row[f"{metric}_sd"] = float(np.nanstd(vals, ddof=1)) if np.isfinite(vals).sum() > 1 else np.nan
        row[f"{metric}_ci95_low"] = lo
        row[f"{metric}_ci95_high"] = hi
    summary_rows.append(row)
per_budget_summary = pd.DataFrame(summary_rows)
per_budget_summary.to_csv(OUT / "rq3b_pagination_aggregate_by_record_budget.csv", index=False)

# Overall per-platform / policy / pagination summary.
OVERALL_METRICS = [
    "mean_recall_across_record_budgets", "mean_precision_across_record_budgets",
    "mean_conditional_hidden_precision_across_record_budgets", "mean_f1_across_record_budgets",
    "normalized_recovery_auc", "mean_nodes_queried", "mean_duplicates", "mean_unique_records_inspected",
]
overall_rows = []
for (dataset, pagination_method, policy), group in episode_policy.groupby(["dataset", "pagination_method", "policy"], sort=True):
    row = {"dataset": dataset, "pagination_method": pagination_method, "policy": policy,
           "n_episode_conditions": int(group[["fault_mode", "severity", "repeat"]].drop_duplicates().shape[0])}
    for metric in OVERALL_METRICS:
        vals = group[metric].to_numpy(float)
        lo, hi = stratified_bootstrap_ci(group, metric, seed=BOOTSTRAP_SEED + len(overall_rows) * 47)
        row[f"{metric}_mean"] = float(np.nanmean(vals))
        row[f"{metric}_sd"] = float(np.nanstd(vals, ddof=1)) if np.isfinite(vals).sum() > 1 else np.nan
        row[f"{metric}_ci95_low"] = lo
        row[f"{metric}_ci95_high"] = hi
    overall_rows.append(row)
overall = pd.DataFrame(overall_rows)
overall.to_csv(OUT / "rq3b_pagination_overall_policy_summary.csv", index=False)

# ------------------------------------ PAIRED PAGINATION EFFECTS -------------------------------------
# Primary family: recall + normalized AUC. Secondary family: record-budget precision.
pagination_comparisons = []
pagination_primary_p = []
pagination_secondary_p = []
for (dataset, policy), group in episode_policy.groupby(["dataset", "policy"], sort=True):
    wide = group.pivot(index=["fault_mode", "severity", "repeat"], columns="pagination_method")    for alternative in ["seeded_random", "time_stratified_15m"]:
        for metric in ["mean_recall_across_record_budgets", "normalized_recovery_auc", "mean_precision_across_record_budgets"]:
            left_name, right_name = "chronological", alternative
            left = wide[(metric, left_name)]
            right = wide[(metric, right_name)]
            paired = pd.DataFrame({"left": left, "right": right}).dropna().reset_index()
            paired["delta"] = paired["right"] - paired["left"]
            mean_d, sd_d, lo, hi, p = paired_test(paired, "delta", BOOTSTRAP_SEED + len(pagination_comparisons) * 19)
            item = {
                "dataset": dataset, "policy": policy, "metric": metric,
                "comparison": f"{alternative}_minus_chronological",
                "n_paired_episode_conditions": int(len(paired)), "mean_paired_delta": mean_d,
                "sd_paired_delta": sd_d, "paired_stratified_bootstrap_ci95_low": lo,
                "paired_stratified_bootstrap_ci95_high": hi, "wilcoxon_p_value": p,
            }
            pagination_comparisons.append(item)
            if metric in ["mean_recall_across_record_budgets", "normalized_recovery_auc"]:
                pagination_primary_p.append(p)
            else:
                pagination_secondary_p.append(p)

pagination_pairs = pd.DataFrame(pagination_comparisons)
# Distinct Holm families: primary recall/AUC comparisons, and secondary precision comparisons.
primary_mask = pagination_pairs.metric.isin(["mean_recall_across_record_budgets", "normalized_recovery_auc"])
secondary_mask = pagination_pairs.metric.eq("mean_precision_across_record_budgets")
pagination_pairs.loc[primary_mask, "holm_adjusted_p_value"] = holm_adjust(pagination_pairs.loc[primary_mask, "wilcoxon_p_value"].to_numpy(float))
pagination_pairs.loc[secondary_mask, "holm_adjusted_p_value"] = holm_adjust(pagination_pairs.loc[secondary_mask, "wilcoxon_p_value"].to_numpy(float))
pagination_pairs["holm_significant_0_05"] = pagination_pairs.holm_adjusted_p_value < 0.05
pagination_pairs["ci_positive"] = pagination_pairs.paired_stratified_bootstrap_ci95_low > 0
pagination_pairs["ci_negative"] = pagination_pairs.paired_stratified_bootstrap_ci95_high < 0
pagination_pairs.to_csv(OUT / "rq3b_pagination_paired_comparisons.csv", index=False)

# ------------------------------------ POLICY COMPARISONS UNDER EACH PAGINATION -----------------------
policy_comparisons = []
for (dataset, pagination_method), group in episode_policy.groupby(["dataset", "pagination_method"], sort=True):
    for metric in ["mean_recall_across_record_budgets", "normalized_recovery_auc", "mean_precision_across_record_budgets"]:
        wide = group.pivot(index=["fault_mode", "severity", "repeat"], columns="policy", values=metric)
        for competitor in ["activity_only", "degree_based", "random"]:
            paired = pd.DataFrame({
                "left": wide["combined_activity_reliability"],
                "right": wide[competitor],
            }).dropna().reset_index()
            paired["delta"] = paired.left - paired.right
            mean_d, sd_d, lo, hi, p = paired_test(paired, "delta", BOOTSTRAP_SEED + 12000 + len(policy_comparisons) * 23)
            policy_comparisons.append({
                "dataset": dataset, "pagination_method": pagination_method, "metric": metric,
                "comparison": f"combined_activity_reliability_minus_{competitor}",
                "n_paired_episode_conditions": int(len(paired)), "mean_paired_delta": mean_d,
                "sd_paired_delta": sd_d, "paired_stratified_bootstrap_ci95_low": lo,
                "paired_stratified_bootstrap_ci95_high": hi, "wilcoxon_p_value": p,
            })
policy_pairs = pd.DataFrame(policy_comparisons)
policy_primary_mask = policy_pairs.metric.isin(["mean_recall_across_record_budgets", "normalized_recovery_auc"])
policy_secondary_mask = policy_pairs.metric.eq("mean_precision_across_record_budgets")
policy_pairs.loc[policy_primary_mask, "holm_adjusted_p_value"] = holm_adjust(policy_pairs.loc[policy_primary_mask, "wilcoxon_p_value"].to_numpy(float))
policy_pairs.loc[policy_secondary_mask, "holm_adjusted_p_value"] = holm_adjust(policy_pairs.loc[policy_secondary_mask, "wilcoxon_p_value"].to_numpy(float))
policy_pairs["holm_significant_0_05"] = policy_pairs.holm_adjusted_p_value < 0.05
policy_pairs["ci_positive"] = policy_pairs.paired_stratified_bootstrap_ci95_low > 0
policy_pairs["ci_negative"] = policy_pairs.paired_stratified_bootstrap_ci95_high < 0
policy_pairs.to_csv(OUT / "rq3b_policy_paired_comparisons_by_pagination.csv", index=False)

# ------------------------------------ PLOTS ---------------------------------------------------------
for ds in DATASETS:
    dataset = ds["name"]
    for method in PAGINATION_METHODS:
        plot_data = per_budget_summary[
            per_budget_summary.dataset.eq(dataset) & per_budget_summary.pagination_method.eq(method)
        ]
        fig, ax = plt.subplots(figsize=(9.5, 5.5))
        for policy in POLICIES:
            g = plot_data.loc[plot_data.policy.eq(policy)].sort_values("record_budget_fraction")
            if g.empty:
                continue
            x = g.record_budget_fraction.to_numpy(float) * 100
            y = g.hidden_attack_event_recall_mean.to_numpy(float)
            ax.plot(x, y, marker="o", linewidth=2, label=policy.replace("_", " "))
            lo = g.hidden_attack_event_recall_ci95_low.to_numpy(float)
            hi = g.hidden_attack_event_recall_ci95_high.to_numpy(float)
            ax.fill_between(x, lo, hi, alpha=0.08)
        ax.set_title(f"{dataset}: recall vs record budget — {method}")
        ax.set_xlabel("Reference TEST records inspected (%)")
        ax.set_ylabel("Hidden attack-event recall (endpoint-touch proxy)")
        ax.set_ylim(bottom=0)
        ax.grid(True, alpha=0.25)
        ax.legend(fontsize=8, ncol=2)
        fig.tight_layout()
        fig.savefig(FIG_DIR / f"{dataset.lower()}_{method}_recall_budget.png", dpi=170)
        plt.show()
        plt.close(fig)

# Pagination-only comparison plot of the combined policy and activity-only.
for ds in DATASETS:
    dataset = ds["name"]
    fig, ax = plt.subplots(figsize=(9.5, 5.5))
    for policy in ["activity_only", "combined_activity_reliability", "random", "degree_based"]:
        g = episode_policy.loc[
            episode_policy.dataset.eq(dataset) & episode_policy.policy.eq(policy)
        ].groupby("pagination_method").mean_recall_across_record_budgets.mean()
        if not g.empty:
            vals = [float(g.get(m, np.nan)) for m in PAGINATION_METHODS]
            ax.plot(PAGINATION_METHODS, vals, marker="o", linewidth=2, label=policy.replace("_", " "))
    ax.set_title(f"{dataset}: sensitivity to oracle pagination order")
    ax.set_ylabel("Mean hidden attack-event recall across record budgets")
    ax.grid(True, alpha=0.25)
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / f"{dataset.lower()}_pagination_sensitivity.png", dpi=170)
    plt.show()
    plt.close(fig)

# ------------------------------------ REPORT / ARCHIVE ----------------------------------------------
report = []
report += [
    "# NEXUS RQ3B — Pagination-order robustness",
    "",
    f"RQ3A source: `{RQ3A_RUN}`",
    f"RQ3B baseline: `{RQ3B_RUN}`",
    f"Robustness output: `{OUT}`",
    f"Chronological reproduction check: **{'PASS' if chronology_pass else 'FAIL'}**",
    f"Completed corruption episodes: {actual_episodes}/{TOTAL_EPISODES}",
    "",
    "## Locked design",
    "The exact reconstructed RQ3A sampled populations and saved RQ3A fitted models are reused. The fault simulator, episode seeds, feature construction, rankings, candidate endpoints, five policies, 20 random node orderings, and four unique-record budgets are unchanged. The sole intervention is per-node oracle response pagination.",
    "",
    "## Pagination methods",
    "- `chronological`: ascending `event_row_id`; this is the original RQ3B protocol and must reproduce the saved RQ3B episode metrics exactly.",
    "- `seeded_random`: deterministic random ordering per node and episode; seed derives only from fixed seed, dataset, episode seed and node ID. The same node-response order is shared by every policy in that episode.",
    "- `time_stratified_15m`: round-robin across 15-minute event-time strata; records stay chronological within each stratum. No labels or hidden-event IDs are used to construct either alternative order.",
    "",
    "## Overall policy summary",
]
report.append(overall[[
    "dataset", "pagination_method", "policy", "mean_recall_across_record_budgets_mean",
    "mean_precision_across_record_budgets_mean", "normalized_recovery_auc_mean",
    "mean_nodes_queried_mean", "mean_duplicates_mean",
]].to_string(index=False))
report += ["", "## Paired pagination sensitivity", "Positive deltas favour the alternative pagination method over chronological pagination."]
report.append(pagination_pairs[[
    "dataset", "policy", "metric", "comparison", "mean_paired_delta",
    "paired_stratified_bootstrap_ci95_low", "paired_stratified_bootstrap_ci95_high",
    "wilcoxon_p_value", "holm_adjusted_p_value", "holm_significant_0_05",
]].to_string(index=False))
report += ["", "## Combined-policy contrasts under each pagination method"]
report.append(policy_pairs[[
    "dataset", "pagination_method", "metric", "comparison", "mean_paired_delta",
    "paired_stratified_bootstrap_ci95_low", "paired_stratified_bootstrap_ci95_high",
    "wilcoxon_p_value", "holm_adjusted_p_value", "holm_significant_0_05",
]].to_string(index=False))
report += [
    "",
    "## Interpretation guardrails",
    "- Event positives are ThreaTrace node-level endpoint-touch proxies, not independently verified malicious-event labels.",
    "- The oracle represents an independent retained evidence source/backfill service; it does not reconstruct records from the same lossy stream.",
    "- This is post-window forensic triage, not online event-by-event incident response.",
    "- Pagination modes are label-independent. The chronological mode must reproduce the saved RQ3B raw metrics before any robustness comparison is accepted.",
    "- Random node orderings remain averaged within each corruption episode; they are not additional independent episodes.",
    "- Confidence intervals are stratified by fault mode × severity. Holm correction is applied separately to primary recall/AUC and secondary precision test families.",
    "",
    "## Output files",
    "- `rq3b_pagination_episode_metrics_raw.csv`: one row per episode, pagination mode, policy and record budget.",
    "- `rq3b_pagination_aggregate_by_record_budget.csv`: per-budget means, SDs and stratified CIs.",
    "- `rq3b_pagination_overall_policy_summary.csv`: overall dataset/pagination/policy summaries.",
    "- `rq3b_pagination_paired_comparisons.csv`: alternative pagination vs chronological paired tests.",
    "- `rq3b_policy_paired_comparisons_by_pagination.csv`: combined-policy contrasts under each pagination method.",
    "- `rq3b_chronological_baseline_reproduction_check.csv`: exact reproduction check against completed RQ3B.",
    "- `rq3b_pagination_ranking_identity_audit.csv`: verifies the same ranking hash is used across all pagination methods.",
    "- `figures/`: recall-budget and pagination-sensitivity plots.",
]
REPORT_PATH = OUT / "rq3b_pagination_robustness_report.md"
REPORT_PATH.write_text("\n".join(report), encoding="utf-8")

ZIP_PATH = OUT.with_suffix(".zip")
with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for path in OUT.rglob("*"):
        if path.is_file():
            zf.write(path, arcname=str(Path(OUT.name) / path.relative_to(OUT)))

print("\n" + "=" * 104)
print("NEXUS RQ3B PAGINATION ROBUSTNESS | COMPLETE")
print("=" * 104)
print(f"Episodes: {actual_episodes}/{TOTAL_EPISODES}")
print(f"Chronological reproduction: {'PASS' if chronology_pass else 'FAIL'}")
print(f"Output directory: {OUT}")
print(f"Results ZIP: {ZIP_PATH}")
print(f"Runtime this session: {(time.perf_counter()-START_TIME)/60:.2f} minutes")
print("\nOverall policy summary:")
display(overall[[
    "dataset", "pagination_method", "policy", "mean_recall_across_record_budgets_mean",
    "mean_precision_across_record_budgets_mean", "normalized_recovery_auc_mean",
    "mean_nodes_queried_mean", "mean_duplicates_mean",
]])
print("\nPaired pagination comparisons:")
display(pagination_pairs[[
    "dataset", "policy", "metric", "comparison", "mean_paired_delta",
    "paired_stratified_bootstrap_ci95_low", "paired_stratified_bootstrap_ci95_high",
    "holm_adjusted_p_value", "holm_significant_0_05",
]])
print("\nChronological baseline verification:")
display(chronology_check)
print("\n[IMPORTANT] This analysis changes only the within-node oracle response order.")
print("[IMPORTANT] Oracle/backfill simulation; not recovery from the same lossy collector stream.")
print("[IMPORTANT] Labels remain ThreaTrace endpoint-touch proxies, not verified event-level attack truth.")