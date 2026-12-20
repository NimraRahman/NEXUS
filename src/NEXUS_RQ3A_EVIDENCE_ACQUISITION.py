# ==================================================================================================
# NEXUS RQ3 — SECURITY-AWARE EVIDENCE ACQUISITION UNDER INCOMPLETE PROVENANCE OBSERVATIONS
# Complete, self-contained Google Colab experiment (single notebook cell).
#
# RESEARCH QUESTION
# Under a fixed investigation budget, can prioritizing OBSERVED provenance entities using
# activity and observation-reliability signals recover more hidden attack-associated events than
# activity-only, reliability-only, observed-degree and random selection?
#
# DESIGN
# - Reuses the NEXUS three-dataset DARPA TC E3 population, strict-forward split, ThreaTrace UUID
#   mapping and 140-events-per-15-minute deterministic sampling policy.
# - Fits all predictive components using TRAIN data only; clean VALIDATION data calibrates the
#   activity-score percentile reference; TEST labels are never supplied to scoring/selection.
# - Evaluates random loss, burst loss and event-type-dependent loss at 15%, 30%, 50% severities.
# - 25 independent corruption repetitions per dataset/fault/severity condition.
# - Five strategies: activity-only, reliability-only, activity+reliability, degree-based, random.
# - 20 random orderings per corruption episode; all strategies share the same candidate nodes.
# - Budgets: 10, 25, 50, 100 observed nodes.
# - Paired episode-level bootstrap confidence intervals and paired deltas versus activity-only.
#
# CRITICAL INTERPRETATION LIMIT
# The experiment's "hidden-event recovery" is an ORACLE/BACKFILL simulation: querying an observed
# node is assumed to return records incident to that node from an independent retained evidence
# source. A genuinely deleted event cannot be recreated from the same lossy collector stream.
# Therefore the result measures prioritization value under an explicit evidence-query oracle, not
# real-world reconstruction of irretrievably lost records.
#
# LABEL LIMIT
# ThreaTrace labels are NODE-level. Event positives are ENDPOINT-TOUCH PROXIES (an event touches a
# labelled node), not independently verified malicious-event ground truth.
#
# OUTPUTS
# - raw episode/budget results (including individual random draws)
# - episode-averaged results (random draws averaged within each corruption repetition)
# - aggregate metrics and paired deltas with bootstrap CIs
# - overall per-dataset paired summary, selection/leakage audit, configuration, plots, report, ZIP
# - separate output directory; does not overwrite previous NEXUS results
# ==================================================================================================

import os, sys, re, json, time, math, random, shutil, subprocess, warnings, zipfile
from pathlib import Path
from datetime import datetime
from collections import defaultdict
import importlib.util
from importlib import metadata

warnings.filterwarnings("ignore")


# ------------------------------------ GOOGLE DRIVE STORAGE -------------------------------------------
# Mount Drive before creating or downloading any project files.
from google.colab import drive
drive.mount("/content/drive")
MYDRIVE_ROOT = Path("/content/drive/MyDrive")
if not MYDRIVE_ROOT.exists():
    raise FileNotFoundError("Google Drive was mounted, but /content/drive/MyDrive is unavailable.")

# ------------------------------------ CONFIGURATION ------------------------------------------------
SEED = 42
MAX_EVENTS_PER_15M = 140
N_ESTIMATORS = 120
IF_MAX_SAMPLES = 4096
MODEL_SEEDS = [17, 42, 73]
CORRUPTION_REPEATS = 25
RANDOM_DRAWS = 20
QUERY_BUDGETS = [10, 25, 50, 100]
DROP_SEVERITIES = [0.15, 0.30, 0.50]
RQ3_FAULT_MODES = ["random_event_loss", "burst_loss", "event_type_dependent_loss"]
TRAIN_RELIABILITY_FAULT_MODES = [
    "random_event_loss", "burst_loss", "source_specific_loss",
    "event_type_dependent_loss", "delayed_events", "clock_drift", "incomplete_attributes"
]
COMBINED_ACTIVITY_WEIGHT = 0.60
COMBINED_RELIABILITY_WEIGHT = 0.40
MAX_FAULT_TRAIN_ROWS_PER_EPISODE = 5000
MAX_FAULT_MODEL_TRAIN_ROWS = 50000
BOOTSTRAP_REPS = 3000
BOOTSTRAP_SEED = 20261219
CHECKPOINT_EVERY_EPISODES = 1

# Single project root in Google Drive; keep each persistent component in its own folder.
PROJECT_ROOT = MYDRIVE_ROOT / "NEXUS"
DATA_ROOT = PROJECT_ROOT / "01_DATASETS" / "NEXUS_DATASETS"
PIDSMaker_SOURCE = PROJECT_ROOT / "02_SOURCE" / "PIDSMaker_source"
RESULTS_ROOT = PROJECT_ROOT / "03_RESULTS" / "NEXUS_RQ3_RESULTS"

# Create the project structure before downloading datasets, cloning PIDSMaker or saving results.
for _p in [PROJECT_ROOT, DATA_ROOT.parent, PIDSMaker_SOURCE.parent, RESULTS_ROOT]:
    _p.mkdir(parents=True, exist_ok=True)

RUN_STAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
OUT = RESULTS_ROOT / f"RQ3_EVIDENCE_ACQUISITION_{RUN_STAMP}"
for _p in [OUT, OUT / "figures", OUT / "audits"]:
    _p.mkdir(parents=True, exist_ok=True)

DATASETS = [
    {"name": "FIVEDIRECTIONS_E3", "slug": "fivedirections_e3", "gt_dir": "E3-FIVEDIRECTIONS", "platform": "Windows"},
    {"name": "THEIA_E3", "slug": "theia_e3", "gt_dir": "E3-THEIA", "platform": "Linux"},
    {"name": "CADETS_E3", "slug": "cadets_e3", "gt_dir": "E3-CADETS", "platform": "FreeBSD"},
]

random.seed(SEED)

# ------------------------------------ DEPENDENCY SETUP ------------------------------------------------
def pip_install(packages, label):
    print(f"[SETUP] Installing missing {label}: {packages}", flush=True)
    subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"] + list(packages))

CORE_PACKAGES = {
    "numpy": "numpy", "pandas": "pandas", "duckdb": "duckdb",
    "sklearn": "scikit-learn", "scipy": "scipy", "psutil": "psutil",
    "joblib": "joblib", "matplotlib": "matplotlib",
    "huggingface_hub": "huggingface-hub", "yaml": "PyYAML",
    # PIDSMaker's configuration pipeline imports yacs.config (CfgNode).
    # PIDSMaker is installed with --no-deps to protect the user's PyTorch/CUDA build,
    # so install this lightweight runtime dependency explicitly when it is absent.
    "yacs": "yacs",
    "tqdm": "tqdm", "requests": "requests", "fsspec": "fsspec", "tabulate": "tabulate",
}
_missing = [pkg for module, pkg in CORE_PACKAGES.items() if importlib.util.find_spec(module) is None]
if _missing:
    pip_install(_missing, "scientific/data packages (including PIDSMaker runtime dependencies)")
else:
    print("[SETUP] Scientific/data packages and required PIDSMaker helpers already available; keeping installed versions.", flush=True)

try:
    _pidsmaker_version = metadata.version("pidsmaker")
except metadata.PackageNotFoundError:
    _pidsmaker_version = None
if _pidsmaker_version != "6.0.0":
    # Do not let PIDSMaker installation replace a user's CUDA/CPU PyTorch installation.
    subprocess.check_call([
        sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
        "--no-deps", "pidsmaker==6.0.0"
    ])
    _pidsmaker_version = metadata.version("pidsmaker")
print(f"[SETUP] PIDSMaker: {_pidsmaker_version}; no PyTorch/CUDA changes requested.", flush=True)

import numpy as np
import pandas as pd
import duckdb
import psutil
import joblib
import matplotlib.pyplot as plt
from scipy.stats import t as student_t
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from IPython.display import display, Markdown
from pidsmaker.config.config import DATASET_DEFAULT_CONFIG
from pidsmaker.datasets import download as pids_download, missing_files, resolve_database

if _pidsmaker_version != "6.0.0":
    raise RuntimeError(f"Expected PIDSMaker 6.0.0, found {_pidsmaker_version}.")

PROC = psutil.Process(os.getpid())
START = time.perf_counter()
TOTAL_RAM_GB = psutil.virtual_memory().total / (1024 ** 3)
np.random.seed(SEED)
print("=" * 104)
print("NEXUS RQ3 | SECURITY-AWARE EVIDENCE ACQUISITION")
print("=" * 104)
print(f"Python {sys.version.split()[0]} | NumPy {np.__version__} | Pandas {pd.__version__} | DuckDB {duckdb.__version__}")
print(f"Total RAM {TOTAL_RAM_GB:.2f} GB | CPU cores {os.cpu_count()} | output {OUT}")

# ------------------------------------ SMALL UTILITIES ------------------------------------------------
def rss_gb():
    return float(PROC.memory_info().rss / (1024 ** 3))


def qtile(a, q=0.99):
    x = np.asarray(a, dtype=float)
    x = x[np.isfinite(x)]
    return float(np.quantile(x, q)) if len(x) else float("inf")


def percentile_rank(reference, values):
    ref = np.sort(np.asarray(reference, dtype=float))
    vals = np.asarray(values, dtype=float)
    if not len(ref):
        return np.zeros(len(vals), dtype=float)
    return np.searchsorted(ref, vals, side="right") / float(len(ref))


def bounded_bootstrap_ci(values, seed, bounds=(0.0, 1.0), reps=BOOTSTRAP_REPS):
    x = np.asarray(values, dtype=float)
    x = x[np.isfinite(x)]
    if not len(x):
        return np.nan, np.nan
    if len(x) == 1:
        return float(x[0]), float(x[0])
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(x), size=(reps, len(x)))
    means = x[idx].mean(axis=1)
    lo, hi = np.quantile(means, [0.025, 0.975])
    if bounds is not None:
        lo = max(bounds[0], float(lo))
        hi = min(bounds[1], float(hi))
    return float(lo), float(hi)


def paired_bootstrap_ci(deltas, seed, reps=BOOTSTRAP_REPS):
    x = np.asarray(deltas, dtype=float)
    x = x[np.isfinite(x)]
    if not len(x):
        return np.nan, np.nan
    if len(x) == 1:
        return float(x[0]), float(x[0])
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(x), size=(reps, len(x)))
    means = x[idx].mean(axis=1)
    return tuple(float(v) for v in np.quantile(means, [0.025, 0.975]))




def stratified_bootstrap_ci(frame, value_column, strata_columns, seed, bounds=None, reps=BOOTSTRAP_REPS):
    """Bootstrap within fault/severity strata so no scenario is over-weighted."""
    work = frame[strata_columns + [value_column]].dropna()
    groups = [g[value_column].to_numpy(float) for _, g in work.groupby(strata_columns, sort=True)]
    groups = [x[np.isfinite(x)] for x in groups]
    groups = [x for x in groups if len(x)]
    if not groups:
        return np.nan, np.nan
    rng = np.random.default_rng(seed)
    boot_means = np.empty(reps, dtype=float)
    for b in range(reps):
        stratum_means = [rng.choice(values, size=len(values), replace=True).mean() for values in groups]
        boot_means[b] = float(np.mean(stratum_means))
    lo, hi = np.quantile(boot_means, [0.025, 0.975])
    if bounds is not None:
        lo = max(bounds[0], float(lo))
        hi = min(bounds[1], float(hi))
    return float(lo), float(hi)

def summarise_values(values, seed, bounds=(0.0, 1.0)):
    x = np.asarray(values, dtype=float)
    x = x[np.isfinite(x)]
    if not len(x):
        return {"n_episodes": 0, "mean": np.nan, "sd": np.nan, "ci95_low": np.nan, "ci95_high": np.nan}
    lo, hi = bounded_bootstrap_ci(x, seed, bounds=bounds)
    return {
        "n_episodes": int(len(x)), "mean": float(x.mean()),
        "sd": float(x.std(ddof=1)) if len(x) > 1 else np.nan,
        "ci95_low": lo, "ci95_high": hi,
    }


def append_csv(rows, path):
    if not rows:
        return
    frame = pd.DataFrame(rows)
    frame.to_csv(path, mode="a", header=not path.exists(), index=False)


# ------------------------------------ PIDSMaker DATA / MANIFEST --------------------------------------
def ds_config(name):
    for key, value in DATASET_DEFAULT_CONFIG.items():
        if str(key).upper() == name.upper():
            return value
    raise KeyError(f"PIDSMaker configuration missing dataset {name}")


def entry_path(item):
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        for key in ("path", "file", "filename", "relative_path"):
            if item.get(key):
                return str(item[key])
    return None


def manifest_paths(directory, manifest, table):
    result = []
    for item in manifest.get("tables", {}).get(table, {}).get("files", []):
        raw = entry_path(item)
        if not raw:
            continue
        path = Path(raw)
        candidates = [path] if path.is_absolute() else [directory / path, directory / table / path.name]
        found = next((p.resolve() for p in candidates if p.exists()), None)
        if found:
            result.append(str(found))
    return sorted(set(result))


def ensure_data():
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
    incomplete = []
    for ds in DATASETS:
        database = resolve_database(ds["name"])
        missing = missing_files(database, datasets_dir=str(DATA_ROOT))
        if missing:
            incomplete.append((ds["name"], missing))
        else:
            print(f"{ds['name']}: complete official dataset already available.", flush=True)
    if incomplete:
        free_gb = shutil.disk_usage(DATA_ROOT.parent).free / (1024 ** 3)
        print(f"[DATA] {len(incomplete)} dataset(s) need downloading/resuming; free disk={free_gb:.2f} GB")
        if free_gb < 8:
            raise RuntimeError("At least 8 GB free disk space is required to download/repair the three E3 datasets.")
        for name, missing in incomplete:
            print(f"[DATA] Downloading/resuming {name}; missing files={len(missing)}", flush=True)
            pids_download(name, datasets_dir=str(DATA_ROOT), force=False)
            left = missing_files(resolve_database(name), datasets_dir=str(DATA_ROOT))
            if left:
                raise RuntimeError(f"{name} still has {len(left)} missing files after download; first={left[0]}")


ensure_data()
INFO = {}
for ds in DATASETS:
    directory = DATA_ROOT / ds["slug"]
    manifest_path = directory / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Dataset manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text())
    tables = {name: manifest_paths(directory, manifest, name) for name in [
        "event_table", "file_node_table", "netflow_node_table", "subject_node_table"
    ]}
    if any(not paths for paths in tables.values()):
        raise RuntimeError(f"Manifest table validation failed for {ds['name']}: { {k:len(v) for k,v in tables.items()} }")
    date_to_paths = defaultdict(list)
    for path in tables["event_table"]:
        match = re.search(r"part-(\d{4}-\d{2}-\d{2})\.parquet$", Path(path).name)
        if match:
            date_to_paths[match.group(1)].append(path)
    if not date_to_paths:
        raise RuntimeError(f"No date-partitioned event Parquet files found for {ds['name']}.")
    INFO[ds["name"]] = {
        **ds, "dir": directory, "manifest": manifest, "tables": tables,
        "date_to_paths": dict(date_to_paths), "config": ds_config(ds["name"])
    }
    print(f"{ds['name']}: {len(date_to_paths)} event partitions; manifest valid.")

# ------------------------------------ THREATRACE NODE MAPPING ----------------------------------------
if not (PIDSMaker_SOURCE / "ground_truth").exists():
    if PIDSMaker_SOURCE.exists():
        shutil.rmtree(PIDSMaker_SOURCE)
    subprocess.check_call([
        "git", "clone", "--depth", "1",
        "https://github.com/ubc-provenance/PIDSMaker.git", str(PIDSMaker_SOURCE)
    ])

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
GT = {}
GT_AUDIT = []
for ds in DATASETS:
    name = ds["name"]
    gt_file = PIDSMaker_SOURCE / "ground_truth" / "threatrace" / ds["gt_dir"] / "ground_truth.txt"
    if not gt_file.exists():
        raise FileNotFoundError(f"ThreaTrace ground-truth file missing: {gt_file}")
    uuids = {value.lower() for value in UUID_RE.findall(gt_file.read_text(errors="ignore"))}
    if not uuids:
        raise RuntimeError(f"No UUID annotations were parsed from {gt_file}")
    con = duckdb.connect()
    con.register("gt_uuid_frame", pd.DataFrame({"uuid": sorted(uuids)}))
    mapped_nodes, table_counts = set(), {}
    try:
        for table in ["subject_node_table", "file_node_table", "netflow_node_table"]:
            paths = INFO[name]["tables"][table]
            parquet_list = "[" + ",".join("'" + p.replace("'", "''") + "'" for p in paths) + "]"
            cols = {str(row[0]).lower() for row in con.execute(
                f"DESCRIBE SELECT * FROM read_parquet({parquet_list}, union_by_name=true)"
            ).fetchall()}
            if not {"index_id", "node_uuid"}.issubset(cols):
                raise RuntimeError(f"Missing index_id/node_uuid fields in {name}/{table}")
            rows = con.execute(
                f"SELECT DISTINCT CAST(n.index_id AS VARCHAR) "
                f"FROM read_parquet({parquet_list}, union_by_name=true) n "
                f"INNER JOIN gt_uuid_frame g ON lower(CAST(n.node_uuid AS VARCHAR))=g.uuid"
            ).fetchall()
            ids = {str(row[0]) for row in rows if row[0] is not None}
            table_counts[table] = len(ids)
            mapped_nodes.update(ids)
    finally:
        con.close()
    GT[name] = {"uuids": uuids, "nodes": mapped_nodes, "file": str(gt_file)}
    GT_AUDIT.append({"dataset": name, "uuid_count": len(uuids), "mapped_node_count": len(mapped_nodes),
                     "mapping_fraction": len(mapped_nodes) / max(1, len(uuids)), **table_counts})
    print(f"{name}: ThreaTrace UUIDs={len(uuids):,}; mapped nodes={len(mapped_nodes):,}; table counts={table_counts}")
pd.DataFrame(GT_AUDIT).to_csv(OUT / "audits" / "ground_truth_mapping.csv", index=False)

# ------------------------------------ STRICT-FORWARD SPLITS ------------------------------------------
def clean_dates(values):
    result = []
    for value in values or []:
        try:
            result.append(pd.Timestamp(str(value)).strftime("%Y-%m-%d"))
        except Exception:
            pass
    return sorted(set(result))


def strict_split(config, available_dates):
    available = clean_dates(available_dates)
    available_set = set(available)
    train_config = clean_dates(config.get("train_dates", []))
    val_config = clean_dates(config.get("val_dates", []))
    test_config = clean_dates(config.get("test_dates", []))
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
        "available_dates": available
    }


SPLITS = {}
SPLIT_AUDIT = []
for ds in DATASETS:
    name = ds["name"]
    split = strict_split(INFO[name]["config"], INFO[name]["date_to_paths"].keys())
    SPLITS[name] = split
    SPLIT_AUDIT.append({"dataset": name, **{k: json.dumps(v) if isinstance(v, list) else v for k, v in split.items()}})
    print(f"{name}: train={split['train_dates']} | validation={split['validation_date']} | test={split['test_dates']} ({split['split_source']})")
pd.DataFrame(SPLIT_AUDIT).to_csv(OUT / "audits" / "strict_forward_split_audit.csv", index=False)

# ------------------------------------ DUCKDB PARQUET SAMPLING ----------------------------------------
def qi(value):
    return '"' + str(value).replace('"', '""') + '"'


def parquet_source(paths):
    return "[" + ",".join("'" + str(p).replace("'", "''") + "'" for p in paths) + "]"


def schema_of(paths):
    con = duckdb.connect()
    try:
        return {str(row[0]): str(row[1]) for row in con.execute(
            f"DESCRIBE SELECT * FROM read_parquet({parquet_source(paths)}, union_by_name=true)"
        ).fetchall()}
    finally:
        con.close()


def col_match(columns, candidates, required=True):
    lower = {str(value).lower(): str(value) for value in columns}
    for candidate in candidates:
        if candidate.lower() in lower:
            return lower[candidate.lower()]
    if required:
        raise KeyError(f"Could not match any of {candidates} in schema {columns}")
    return None


def timestamp_expression(column, source_type=None):
    raw = qi(column)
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


# Confirm all four common epoch units map to the same UTC timestamp before scanning the datasets.
_tscon = duckdb.connect()
try:
    _tscon.execute("SET TimeZone='UTC'")
    _check = _tscon.execute("""
        SELECT make_timestamp_ns(1523145600000000000::BIGINT),
               make_timestamp_ns(1523145600000000::BIGINT * 1000),
               make_timestamp_ns(1523145600000::BIGINT * 1000000),
               make_timestamp_ns(1523145600::BIGINT * 1000000000)
    """).fetchone()
    if len(set(_check)) != 1:
        raise RuntimeError(f"DuckDB timestamp-unit self-test failed: {_check}")
finally:
    _tscon.close()
print("[CHECK] DuckDB timestamp-unit self-test passed.")


def sample_day(dataset_name, day, paths):
    schema = schema_of(paths)
    columns = list(schema)
    src_col = col_match(columns, ["src_index_id", "src_id", "source_id"])
    dst_col = col_match(columns, ["dst_index_id", "dst_id", "destination_id"])
    time_col = col_match(columns, ["timestamp_rec", "timestamp", "ts", "time"])
    op_col = col_match(columns, ["operation", "event_type", "type", "edge_type"], required=False)
    uuid_col = col_match(columns, ["event_uuid", "uuid", "event_id"], required=False)
    src_type_col = col_match(columns, ["src_node", "src_type", "source_type"], required=False)
    dst_type_col = col_match(columns, ["dst_node", "dst_type", "destination_type"], required=False)
    op_expr = f"CAST({qi(op_col)} AS VARCHAR)" if op_col else "'UNKNOWN'"
    uuid_expr = f"CAST({qi(uuid_col)} AS VARCHAR)" if uuid_col else (
        f"concat_ws('|', CAST({qi(src_col)} AS VARCHAR), CAST({qi(dst_col)} AS VARCHAR), "
        f"CAST({qi(time_col)} AS VARCHAR), {op_expr})"
    )
    src_type_expr = f"CAST({qi(src_type_col)} AS VARCHAR)" if src_type_col else "'UNKNOWN'"
    dst_type_expr = f"CAST({qi(dst_type_col)} AS VARCHAR)" if dst_type_col else "'UNKNOWN'"
    ts_expr = timestamp_expression(time_col, schema.get(time_col))
    query = f"""
        WITH parsed AS (
            SELECT CAST({qi(src_col)} AS VARCHAR) AS src_id,
                   CAST({qi(dst_col)} AS VARCHAR) AS dst_id,
                   {ts_expr} AS ts_utc,
                   {op_expr} AS operation,
                   {src_type_expr} AS src_type,
                   {dst_type_expr} AS dst_type,
                   {uuid_expr} AS event_uuid
            FROM read_parquet({parquet_source(paths)}, union_by_name=true)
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
        raise RuntimeError(f"No sampled records for {dataset_name} on {day}; timestamp source type={schema.get(time_col)}")
    result["ts_utc"] = pd.to_datetime(result["ts_utc"], utc=True, errors="coerce")
    result = result.dropna(subset=["ts_utc"])
    defaults = {
        "src_id": "__MISSING_SRC__", "dst_id": "__MISSING_DST__", "operation": "UNKNOWN",
        "src_type": "UNKNOWN", "dst_type": "UNKNOWN", "event_uuid": ""
    }
    for column, default in defaults.items():
        result[column] = result[column].fillna(default).astype(str)
    result["dataset"] = dataset_name
    result["partition_date"] = day
    return result


RAW = {}
SAMPLE_AUDIT = []
for ds in DATASETS:
    name = ds["name"]
    split = SPLITS[name]
    roles = {day: "train" for day in split["train_dates"]}
    roles[split["validation_date"]] = "validation"
    roles.update({day: "test" for day in split["test_dates"]})
    parts = []
    for day, role in sorted(roles.items()):
        paths = INFO[name]["date_to_paths"].get(day, [])
        if not paths:
            raise RuntimeError(f"Manifest lacks partition {day} for {name}")
        frame = sample_day(name, day, paths)
        frame["split"] = role
        parts.append(frame)
    frame = pd.concat(parts, ignore_index=True).sort_values(["ts_utc", "event_uuid"], kind="mergesort").reset_index(drop=True)
    frame["event_row_id"] = np.arange(len(frame), dtype=np.int64)
    gt_nodes = GT[name]["nodes"]
    frame["y_event"] = ((frame.src_id.isin(gt_nodes)) | (frame.dst_id.isin(gt_nodes))).astype(np.int8)
    frame["window_id"] = (frame.ts_utc.astype("int64") // (900 * 10**9)).astype(str)
    RAW[name] = frame
    audit = {
        "dataset": name, "platform": ds["platform"], "sampled_events": len(frame),
        "train_events": int((frame.split == "train").sum()),
        "validation_events": int((frame.split == "validation").sum()),
        "test_events": int((frame.split == "test").sum()),
        "test_proxy_positive_events": int(frame.loc[frame.split == "test", "y_event"].sum()),
        "sample_cap_per_15m": MAX_EVENTS_PER_15M,
        "event_label_definition": "ThreaTrace endpoint-touch proxy"
    }
    SAMPLE_AUDIT.append(audit)
    # Save a compact sampled population audit. The full audit includes labels and is not passed to ranking.
    frame.to_csv(OUT / "audits" / f"{name.lower()}_sample_audit.csv.gz", index=False, compression="gzip")
    print(f"{name}: sampled={len(frame):,}; test={audit['test_events']:,}; test proxy positives={audit['test_proxy_positive_events']:,}", flush=True)
pd.DataFrame(SAMPLE_AUDIT).to_csv(OUT / "audits" / "sampled_population.csv", index=False)

# ------------------------------------ ACTIVITY / OBSERVABILITY FEATURES ------------------------------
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
    # All sequential counts/inter-arrival features are causal in observed arrival order.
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

# ------------------------------------ BASELINE SCORING / FAULT SIMULATOR -----------------------------
def fit_iforest(activity_matrix, seed):
    if len(activity_matrix) < 2:
        raise RuntimeError("Insufficient training events for Isolation Forest")
    model = IsolationForest(
        n_estimators=N_ESTIMATORS, max_samples=min(IF_MAX_SAMPLES, len(activity_matrix)),
        contamination="auto", random_state=int(seed), n_jobs=2
    )
    model.fit(activity_matrix)
    return model


def score_iforest_ensemble(models, matrix):
    return np.mean(np.vstack([-model.score_samples(matrix) for model in models]), axis=0)


def event_type_signature(frame):
    return (
        frame.operation.fillna("UNKNOWN").astype(str) + "|" +
        frame.src_type.fillna("UNKNOWN").astype(str) + "|" +
        frame.dst_type.fillna("UNKNOWN").astype(str)
    )


FAULT_MODES_ALL = TRAIN_RELIABILITY_FAULT_MODES
DROP_MODES = {"random_event_loss", "burst_loss", "source_specific_loss", "event_type_dependent_loss"}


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
        raise RuntimeError("Reliability model training did not produce clean and corrupted observations")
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

# ------------------------------------ LEAKAGE-SAFE NODE RANKING --------------------------------------
SELECTION_COLUMNS = ["src_id", "dst_id", "activity_rank", "fault_probability"]
FORBIDDEN_SELECTION_TOKENS = {
    "y_event", "y_attack_window_proxy", "gt_label", "ground_truth", "event_uuid",
    "event_row_id", "_fault_event", "hidden", "threatrace", "label", "split"
}
POLICIES = ["activity_only", "reliability_only", "combined_activity_reliability", "degree_based", "random"]


def build_node_rankings(selection_events):
    # This function deliberately receives ONLY the four permitted event-level fields.
    if list(selection_events.columns) != SELECTION_COLUMNS:
        raise RuntimeError(f"Selection input columns differ from the allowlist: {list(selection_events.columns)}")
    bad = [column for column in selection_events.columns if any(token in column.lower() for token in FORBIDDEN_SELECTION_TOKENS)]
    if bad:
        raise RuntimeError(f"Forbidden fields reached the selection stage: {bad}")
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
    # Fuse signals at the EVENT level first, then take the maximum incident-event score
    # for each node. This avoids combining the activity maximum from one event with the
    # fault-risk maximum from a different event.
    event_combined = (
        COMBINED_ACTIVITY_WEIGHT * selection_events.activity_rank.to_numpy(float) +
        COMBINED_RELIABILITY_WEIGHT * selection_events.fault_probability.to_numpy(float)
    )
    src["event_combined_score"] = event_combined
    dst["event_combined_score"] = event_combined
    incident = pd.concat([src, dst], ignore_index=True)
    nodes = incident.groupby("node_id", as_index=False).agg(
        activity_score=("activity_rank", "max"),
        reliability_score=("fault_probability", "max"),
        combined_score=("event_combined_score", "max"),
        observed_incident_event_degree=("neighbor_id", "size"),
        unique_observed_neighbours=("neighbor_id", "nunique"),
    )
    return nodes


def stable_ranking(node_table, score_column):
    ordered = node_table.sort_values([score_column, "node_id"], ascending=[False, True], kind="mergesort")
    return ordered.node_id.astype(str).tolist()


def assert_selection_inputs_are_clean():
    # Static contract test for the information boundary.
    assert SELECTION_COLUMNS == ["src_id", "dst_id", "activity_rank", "fault_probability"]
    assert all(not any(token in c.lower() for token in FORBIDDEN_SELECTION_TOKENS) for c in SELECTION_COLUMNS)
    probe = pd.DataFrame({
        "src_id": ["a", "b", "c"], "dst_id": ["b", "c", "a"],
        "activity_rank": [0.9, 0.2, 0.5], "fault_probability": [0.1, 0.8, 0.3]
    })
    nodes = build_node_rankings(probe)
    assert len(nodes) == 3 and np.isfinite(nodes.combined_score).all()
    return {
        "status": "PASS",
        "selection_function_inputs": SELECTION_COLUMNS,
        "ground_truth_available_to_selection": False,
        "hidden_event_identifiers_available_to_selection": False,
        "event_labels_available_to_selection": False,
        "fault_injection_mask_available_to_selection": False,
        "candidate_nodes_source": "endpoints of actually observed test events only",
        "aggregation": "maximum incident-event score per node; combined score is fused per event before node-level maximum; degree is observed incident event-record count",
        "combined_score": f"max over incident events of ({COMBINED_ACTIVITY_WEIGHT:.2f}*event_activity_percentile + {COMBINED_RELIABILITY_WEIGHT:.2f}*event_fault_probability)"
    }


LEAKAGE_AUDIT = assert_selection_inputs_are_clean()
(OUT / "audits" / "selection_leakage_audit.json").write_text(json.dumps(LEAKAGE_AUDIT, indent=2))
print("[AUDIT] Selection allowlist/leakage contract passed.")

# ------------------------------------ ORACLE METRICS FOR SELECTED NODES ------------------------------
def endpoint_index(values, candidate_index):
    return candidate_index.get_indexer(pd.Series(values).astype(str))


def recovered_rank(src_idx, dst_idx, rank_by_candidate):
    src_rank = np.full(len(src_idx), np.inf, dtype=float)
    dst_rank = np.full(len(dst_idx), np.inf, dtype=float)
    valid_src = src_idx >= 0
    valid_dst = dst_idx >= 0
    src_rank[valid_src] = rank_by_candidate[src_idx[valid_src]]
    dst_rank[valid_dst] = rank_by_candidate[dst_idx[valid_dst]]
    return np.minimum(src_rank, dst_rank)


def evaluate_ordering(order_indices, candidate_count, budgets, hidden_src_idx, hidden_dst_idx,
                      hidden_eval_src, hidden_eval_dst, hidden_y, all_src_idx, all_dst_idx,
                      observed_src_idx, observed_dst_idx, hidden_gt_node_count, hidden_gt_node_set,
                      candidate_nodes, ranking_runtime_ms):
    rank_by_candidate = np.full(candidate_count, np.inf, dtype=float)
    order_indices = np.asarray(order_indices, dtype=np.int64)
    rank_by_candidate[order_indices] = np.arange(len(order_indices), dtype=float)
    hidden_first_query_rank = recovered_rank(hidden_src_idx, hidden_dst_idx, rank_by_candidate)
    all_first_query_rank = recovered_rank(all_src_idx, all_dst_idx, rank_by_candidate)
    observed_first_query_rank = recovered_rank(observed_src_idx, observed_dst_idx, rank_by_candidate)
    hidden_y = np.asarray(hidden_y, dtype=np.int8)
    hidden_positive_count = int(hidden_y.sum())
    if hidden_gt_node_set:
        hidden_gt_node_set = set(hidden_gt_node_set)
    rows = []
    recall_curve = [0.0]
    budget_x = [0.0]
    budget_denominator = max(1, min(max(budgets), candidate_count))    query_eval_start = time.perf_counter()
    for budget in budgets:
        k = min(int(budget), candidate_count)
        recovered_hidden_mask = hidden_first_query_rank < k
        recovered_all_mask = all_first_query_rank < k
        recovered_observed_mask = observed_first_query_rank < k
        recovered_hidden_count = int(recovered_hidden_mask.sum())
        recovered_positive_count = int(hidden_y[recovered_hidden_mask].sum())
        precision = recovered_positive_count / max(1, recovered_hidden_count)
        recall = recovered_positive_count / max(1, hidden_positive_count)
        f1 = 2 * precision * recall / max(1e-12, precision + recall) if (precision + recall) > 0 else 0.0
        hidden_event_rate = recovered_hidden_count / max(1, len(hidden_y))
        recovered_gt_nodes = set()
        if hidden_gt_node_set and recovered_positive_count:
            selected_positive = recovered_hidden_mask & (hidden_y == 1)
            pos_src = np.asarray(hidden_eval_src, dtype=str)[selected_positive]
            pos_dst = np.asarray(hidden_eval_dst, dtype=str)[selected_positive]
            recovered_gt_nodes = (set(map(str, pos_src)) | set(map(str, pos_dst))) & hidden_gt_node_set
        attack_node_recall = len(recovered_gt_nodes) / max(1, hidden_gt_node_count)
        rows.append({
            "query_budget": int(budget), "actual_nodes_queried": int(k),
            "n_observed_candidate_nodes": int(candidate_count),
            "hidden_events_available": int(len(hidden_y)),
            "hidden_events_recovered": recovered_hidden_count,
            "hidden_event_recovery_rate": float(hidden_event_rate),
            "hidden_positive_events": hidden_positive_count,
            "recovered_positive_events": recovered_positive_count,
            "hidden_attack_event_recall": float(recall),
            "recovered_event_precision": float(precision),
            "f1_at_budget": float(f1),
            "unique_hidden_attack_nodes_available": int(hidden_gt_node_count),
            "unique_hidden_attack_nodes_recovered": int(len(recovered_gt_nodes)),
            "unique_hidden_attack_node_recall": float(attack_node_recall),
            "reference_event_records_returned": int(recovered_all_mask.sum()),
            "observed_event_records_returned": int(recovered_observed_mask.sum()),
            "hidden_event_records_returned": recovered_hidden_count,
            "ranking_runtime_ms": float(ranking_runtime_ms),
        })
        recall_curve.append(float(recall))
        budget_x.append(float(k) / budget_denominator)
    normalized_auc = float(np.trapezoid(np.asarray(recall_curve), np.asarray(budget_x))) if len(recall_curve) > 1 else 0.0
    for row in rows:
        row["normalized_recovery_auc"] = normalized_auc
        row["query_evaluation_runtime_ms"] = float((time.perf_counter() - query_eval_start) * 1000.0)
    return rows, normalized_auc


# ------------------------------------ FIT TRAIN-ONLY MODELS ------------------------------------------
MODEL_BUNDLES = {}
for ds_index, ds in enumerate(DATASETS):
    name = ds["name"]
    full = RAW[name]
    train_raw = full[full.split == "train"].copy()
    validation_raw = full[full.split == "validation"].copy()
    test_raw = full[full.split == "test"].copy()
    if min(len(train_raw), len(validation_raw), len(test_raw)) == 0:
        raise RuntimeError(f"Empty train/validation/test split for {name}")

    # Labels and event identifiers are removed from all model inputs.
    # Training/validation IDs are unnecessary and removed. Test event_row_id is retained ONLY
    # in the isolated evaluation branch so hidden labels can be reattached after selection.
    train_drop = [c for c in ["y_event", "event_row_id", "window_id", "y_attack_window_proxy"] if c in train_raw.columns]
    validation_drop = [c for c in ["y_event", "event_row_id", "window_id", "y_attack_window_proxy"] if c in validation_raw.columns]
    test_drop = [c for c in ["y_event", "window_id", "y_attack_window_proxy"] if c in test_raw.columns]
    train_nolabel = train_raw.drop(columns=train_drop).copy()
    validation_nolabel = validation_raw.drop(columns=validation_drop).copy()
    test_nolabel = test_raw.drop(columns=test_drop).copy()
    train_nolabel = init_observation_columns(train_nolabel)
    validation_nolabel = init_observation_columns(validation_nolabel)
    test_nolabel = init_observation_columns(test_nolabel)

    refs = train_reference_stats(train_nolabel)
    train_features, train_activity, train_observation = build_feature_bundle(train_nolabel, refs)
    train_mask = train_features.split.astype(str).eq("train").to_numpy()
    X_train = train_activity.loc[train_mask, ACT_COLS].to_numpy(np.float32)
    iforest_models = [fit_iforest(X_train, seed + ds_index * 100) for seed in MODEL_SEEDS]

    train_validation = pd.concat([train_nolabel, validation_nolabel], ignore_index=True)
    validation_features, validation_activity, _ = build_feature_bundle(train_validation, refs)
    validation_mask = validation_features.split.astype(str).eq("validation").to_numpy()
    X_validation = validation_activity.loc[validation_mask, ACT_COLS].to_numpy(np.float32)
    validation_activity_scores = score_iforest_ensemble(iforest_models, X_validation)

    # Reliability model sees clean/synthetically degraded TRAIN observations only.
    reliability_model = train_reliability_model(train_nolabel, refs, SEED + 500 + ds_index)

    MODEL_BUNDLES[name] = {
        "train_nolabel": train_nolabel,
        "validation_nolabel": validation_nolabel,
        "test_nolabel": test_nolabel,
        "refs": refs,
        "iforest_models": iforest_models,
        "reliability_model": reliability_model,
        "validation_activity_scores": validation_activity_scores,
        "train_event_count": len(train_nolabel),
        "validation_event_count": len(validation_nolabel),
        "test_event_count": len(test_nolabel),
    }
    joblib.dump({
        "iforest_models": iforest_models, "reliability_model": reliability_model,
        "activity_features": ACT_COLS, "observation_features": OBS_COLS,
        "training_scope": "train split only", "reliability_training": "clean plus synthetic faults applied to train split only",
    }, OUT / "audits" / f"{name.lower()}_rq3_models.joblib")
    print(f"[MODEL] {name}: train={len(train_raw):,}, validation={len(validation_raw):,}, test={len(test_raw):,}; train-only models fitted.", flush=True)

# ------------------------------------ MAIN RQ3 EPISODES ------------------------------------------------
RAW_METRICS_PATH = OUT / "rq3_episode_metrics_raw.csv"
AUC_RAW_PATH = OUT / "rq3_episode_auc_raw.csv"
SELECTED_NODES_PATH = OUT / "rq3_deterministic_selected_nodes.csv.gz"

TOTAL_EPISODES = len(DATASETS) * len(RQ3_FAULT_MODES) * len(DROP_SEVERITIES) * CORRUPTION_REPEATS
completed_episodes = 0
for ds_index, ds in enumerate(DATASETS):
    name = ds["name"]
    bundle = MODEL_BUNDLES[name]
    full = RAW[name]
    test_raw = full[full.split == "test"].copy().sort_values(["ts_utc", "event_uuid"], kind="mergesort").reset_index(drop=True)
    test_labels = test_raw[["event_row_id", "y_event"]].copy()
    gt_nodes = set(map(str, GT[name]["nodes"]))
    history = pd.concat([bundle["train_nolabel"], bundle["validation_nolabel"]], ignore_index=True)
    validation_scores = bundle["validation_activity_scores"]
    test_original_nolabel = bundle["test_nolabel"]

    for mode_index, mode in enumerate(RQ3_FAULT_MODES):
        for severity_index, severity in enumerate(DROP_SEVERITIES):
            for repeat in range(CORRUPTION_REPEATS):
                episode_seed = SEED + 700000 + ds_index * 100000 + mode_index * 10000 + severity_index * 1000 + repeat
                corruption_start = time.perf_counter()

                # The fault simulator gets test records WITHOUT labels or identifiers usable by ranking.
                corrupted_observed, hidden_nolabel, fault_meta = simulate_fault(
                    test_original_nolabel, mode, severity, episode_seed
                )
                if hidden_nolabel.empty:
                    print(f"[WARNING] {name}/{mode}/{severity}/repeat={repeat}: no hidden records; skipping.")
                    continue

                # Scoring features are built from train+validation history and OBSERVED test events only.
                scoring_input = pd.concat([history, corrupted_observed.drop(columns=[
                    c for c in ["event_row_id", "y_event", "y_attack_window_proxy", "_fault_event", "window_id"]
                    if c in corrupted_observed.columns
                ])], ignore_index=True)
                scored_all, activity_all, observation_all = build_feature_bundle(scoring_input, bundle["refs"])
                test_mask = scored_all.split.astype(str).eq("test").to_numpy()
                scored_test = scored_all.loc[test_mask].copy().reset_index(drop=True)
                X_activity_test = activity_all.loc[test_mask, ACT_COLS].to_numpy(np.float32)
                X_observation_test = observation_all.loc[test_mask, OBS_COLS].to_numpy(np.float32)
                if len(scored_test) != len(corrupted_observed):
                    raise RuntimeError(f"Scored/observed event alignment mismatch for {name}/{mode}/{severity}/{repeat}")

                activity_scores = score_iforest_ensemble(bundle["iforest_models"], X_activity_test)
                activity_percentiles = percentile_rank(validation_scores, activity_scores)
                fault_probabilities = bundle["reliability_model"].predict_proba(X_observation_test)[:, 1]

                # Strict information firewall: the ranking function receives only these four columns.
                ranking_start = time.perf_counter()
                selection_events = pd.DataFrame({
                    "src_id": scored_test.src_id.astype(str).to_numpy(),
                    "dst_id": scored_test.dst_id.astype(str).to_numpy(),
                    "activity_rank": np.asarray(activity_percentiles, dtype=float),
                    "fault_probability": np.asarray(fault_probabilities, dtype=float),
                })[SELECTION_COLUMNS]
                if len(selection_events) != len(corrupted_observed):
                    raise RuntimeError("Selection input length differs from observed test records")
                node_table = build_node_rankings(selection_events)
                candidate_nodes = node_table.node_id.astype(str).to_numpy()
                candidate_index = pd.Index(candidate_nodes)
                if not len(candidate_nodes):
                    raise RuntimeError("No observed endpoint nodes available for evidence acquisition")

                # The deterministic rankings all operate on exactly the same observed candidate set.
                node_scoring_runtime_ms = float((time.perf_counter() - ranking_start) * 1000.0)
                fault_scoring_runtime_ms = float((ranking_start - corruption_start) * 1000.0)
                ranking_columns = {
                    "activity_only": "activity_score",
                    "reliability_only": "reliability_score",
                    "combined_activity_reliability": "combined_score",
                    "degree_based": "observed_incident_event_degree",
                }
                rankings = {}
                policy_ranking_runtime = {}
                for policy_name, score_column in ranking_columns.items():
                    policy_start = time.perf_counter()
                    rankings[policy_name] = stable_ranking(node_table, score_column)
                    policy_ranking_runtime[policy_name] = float((time.perf_counter() - policy_start) * 1000.0)

                # Only now, AFTER every observed-only ranking is finalized, expose the hidden labels
                # and hidden endpoints to the evaluator. Nothing below this boundary changes rankings.
                hidden_eval = hidden_nolabel[["src_id", "dst_id", "event_row_id"]].merge(
                    test_labels, on="event_row_id", how="left", validate="one_to_one"
                )
                if hidden_eval.y_event.isna().any():
                    raise RuntimeError("Some hidden test records did not match their held-aside evaluation labels")
                hidden_eval["y_event"] = hidden_eval.y_event.astype(np.int8)

                # Evaluation endpoint arrays are created only AFTER deterministic orderings exist.
                hidden_eval_src = hidden_eval.src_id.astype(str).to_numpy()
                hidden_eval_dst = hidden_eval.dst_id.astype(str).to_numpy()
                hidden_src_idx = endpoint_index(hidden_eval_src, candidate_index)
                hidden_dst_idx = endpoint_index(hidden_eval_dst, candidate_index)
                hidden_y = hidden_eval.y_event.to_numpy(np.int8)
                hidden_positive = hidden_eval.loc[hidden_eval.y_event == 1]
                hidden_gt_node_set = (
                    set(hidden_positive.src_id.astype(str)) | set(hidden_positive.dst_id.astype(str))
                ) & gt_nodes
                hidden_gt_node_count = len(hidden_gt_node_set)

                all_eval_src = test_raw.src_id.astype(str).to_numpy()
                all_eval_dst = test_raw.dst_id.astype(str).to_numpy()
                all_src_idx = endpoint_index(all_eval_src, candidate_index)
                all_dst_idx = endpoint_index(all_eval_dst, candidate_index)

                # Observed full-population records can be used for analyst-cost accounting only.
                observed_ids = set(corrupted_observed.event_row_id.astype(int).tolist())
                observed_eval = test_raw[test_raw.event_row_id.astype(int).isin(observed_ids)]
                observed_src_idx = endpoint_index(observed_eval.src_id.astype(str).to_numpy(), candidate_index)
                observed_dst_idx = endpoint_index(observed_eval.dst_id.astype(str).to_numpy(), candidate_index)

                scenario_rows = []
                scenario_auc_rows = []
                selected_node_audit_rows = []

                # Evaluate each deterministic strategy.
                for policy, ordered_nodes in rankings.items():
                    order_idx = candidate_index.get_indexer(pd.Series(ordered_nodes).astype(str))
                    metric_rows, auc_value = evaluate_ordering(
                        order_idx, len(candidate_nodes), QUERY_BUDGETS,
                        hidden_src_idx, hidden_dst_idx, hidden_eval_src, hidden_eval_dst, hidden_y,
                        all_src_idx, all_dst_idx, observed_src_idx, observed_dst_idx,
                        hidden_gt_node_count, hidden_gt_node_set, candidate_nodes, policy_ranking_runtime[policy]
                    )
                    for row in metric_rows:
                        row.update({
                            "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                            "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                            "policy": policy, "random_draw": -1,
                            "actual_drop_fraction": fault_meta["actual_drop_fraction"],
                            "observed_fraction": len(corrupted_observed) / max(1, len(test_raw)),
                            "n_hidden_proxy_positive": int(hidden_y.sum()),
                            "fault_simulation_and_feature_scoring_runtime_ms": fault_scoring_runtime_ms,
                            "node_scoring_runtime_ms": node_scoring_runtime_ms,
                            "policy_ranking_runtime_ms": policy_ranking_runtime[policy],
                        })
                    scenario_rows.extend(metric_rows)
                    scenario_auc_rows.append({
                        "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                        "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                        "policy": policy, "random_draw": -1,
                        "normalized_recovery_auc": float(auc_value),
                        "candidate_nodes": int(len(candidate_nodes)),
                        "ranking_runtime_ms": policy_ranking_runtime[policy]
                    })

                    # Save deterministic top-node selections at each budget for reproducibility.
                    for budget in QUERY_BUDGETS:
                        for rank_pos, node_id in enumerate(ordered_nodes[:min(budget, len(ordered_nodes))], start=1):
                            selected_node_audit_rows.append({
                                "dataset": name, "fault_mode": mode, "severity": float(severity),
                                "repeat": int(repeat), "episode_seed": int(episode_seed),
                                "policy": policy, "query_budget": int(budget),
                                "selection_rank": int(rank_pos), "node_id": str(node_id)
                            })

                # Random baseline: 20 random permutations per episode; each permutation is nested across budgets.
                random_rng = np.random.default_rng(episode_seed + 900000)
                for draw in range(RANDOM_DRAWS):
                    random_rank_start = time.perf_counter()
                    random_order_idx = random_rng.permutation(len(candidate_nodes))
                    random_ranking_runtime_ms = float((time.perf_counter() - random_rank_start) * 1000.0)
                    metric_rows, auc_value = evaluate_ordering(
                        random_order_idx, len(candidate_nodes), QUERY_BUDGETS,
                        hidden_src_idx, hidden_dst_idx, hidden_eval_src, hidden_eval_dst, hidden_y,
                        all_src_idx, all_dst_idx, observed_src_idx, observed_dst_idx,
                        hidden_gt_node_count, hidden_gt_node_set, candidate_nodes, random_ranking_runtime_ms
                    )
                    for row in metric_rows:
                        row.update({
                            "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                            "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                            "policy": "random", "random_draw": int(draw),
                            "actual_drop_fraction": fault_meta["actual_drop_fraction"],
                            "observed_fraction": len(corrupted_observed) / max(1, len(test_raw)),
                            "n_hidden_proxy_positive": int(hidden_y.sum()),
                            "fault_simulation_and_feature_scoring_runtime_ms": fault_scoring_runtime_ms,
                            "node_scoring_runtime_ms": node_scoring_runtime_ms,
                            "policy_ranking_runtime_ms": random_ranking_runtime_ms,
                        })
                    scenario_rows.extend(metric_rows)
                    scenario_auc_rows.append({
                        "dataset": name, "platform": ds["platform"], "fault_mode": mode,
                        "severity": float(severity), "repeat": int(repeat), "episode_seed": int(episode_seed),
                        "policy": "random", "random_draw": int(draw),
                        "normalized_recovery_auc": float(auc_value),
                        "candidate_nodes": int(len(candidate_nodes)), "ranking_runtime_ms": random_ranking_runtime_ms
                    })

                append_csv(scenario_rows, RAW_METRICS_PATH)
                append_csv(scenario_auc_rows, AUC_RAW_PATH)
                if selected_node_audit_rows:
                    pd.DataFrame(selected_node_audit_rows).to_csv(
                        SELECTED_NODES_PATH, mode="at", header=not SELECTED_NODES_PATH.exists(),
                        index=False, compression="gzip"
                    )

                completed_episodes += 1
                print(
                    f"[RQ3 progress] {completed_episodes}/{TOTAL_EPISODES} | {name} | {mode} | "
                    f"severity={severity:.2f} | repetition={repeat + 1}/{CORRUPTION_REPEATS} | "
                    f"observed={len(corrupted_observed):,}/{len(test_raw):,} | "
                    f"hidden proxy positives={int(hidden_y.sum()):,} | "
                    f"elapsed={(time.perf_counter() - START) / 60:.1f} min | RSS={rss_gb():.2f} GB",
                    flush=True
                )

# ------------------------------------ AGGREGATION / PAIRED STATISTICS --------------------------------
if not RAW_METRICS_PATH.exists() or not AUC_RAW_PATH.exists():
    raise RuntimeError("No RQ3 results were produced. Check the preceding error or progress output.")
raw = pd.read_csv(RAW_METRICS_PATH)
auc_raw = pd.read_csv(AUC_RAW_PATH)

EPISODE_KEYS = ["dataset", "fault_mode", "severity", "repeat", "policy", "query_budget"]
METRICS_TO_SUMMARISE = [
    "hidden_attack_event_recall", "recovered_event_precision", "f1_at_budget",
    "hidden_event_recovery_rate", "unique_hidden_attack_node_recall",
    "reference_event_records_returned", "observed_event_records_returned",
    "hidden_event_records_returned", "actual_nodes_queried", "observed_fraction",
    "actual_drop_fraction", "ranking_runtime_ms",
    "fault_simulation_and_feature_scoring_runtime_ms", "node_scoring_runtime_ms",
    "policy_ranking_runtime_ms", "query_evaluation_runtime_ms"
]
# Random draws are averaged inside each corruption episode; they are NOT treated as 20 extra
# independent corruption repetitions in the paired confidence intervals.
episode_means = raw.groupby(EPISODE_KEYS, as_index=False)[METRICS_TO_SUMMARISE].mean()
episode_means.to_csv(OUT / "rq3_episode_metrics_mean.csv", index=False)

AUC_EPISODE_KEYS = ["dataset", "fault_mode", "severity", "repeat", "policy"]
auc_episode_means = auc_raw.groupby(AUC_EPISODE_KEYS, as_index=False).agg(
    normalized_recovery_auc=("normalized_recovery_auc", "mean"),
    candidate_nodes=("candidate_nodes", "first"),
    ranking_runtime_ms=("ranking_runtime_ms", "first")
)
auc_episode_means.to_csv(OUT / "rq3_episode_auc_mean.csv", index=False)

# Aggregate means/CIs across independent corruption repetitions for each dataset/fault/severity/budget.
aggregate_rows = []
AGG_KEYS = ["dataset", "fault_mode", "severity", "policy", "query_budget"]
for keys, group in episode_means.groupby(AGG_KEYS, sort=True):
    row = dict(zip(AGG_KEYS, keys))
    row["n_corruption_repetitions"] = int(group.repeat.nunique())
    for metric in METRICS_TO_SUMMARISE:
        bounds = (0.0, 1.0) if metric in {
            "hidden_attack_event_recall", "recovered_event_precision", "f1_at_budget",
            "hidden_event_recovery_rate", "unique_hidden_attack_node_recall",
            "observed_fraction", "actual_drop_fraction"
        } else None
        summary = summarise_values(group[metric].to_numpy(), BOOTSTRAP_SEED + len(aggregate_rows) * 19, bounds=bounds)
        row[f"{metric}_mean"] = summary["mean"]
        row[f"{metric}_sd"] = summary["sd"]
        row[f"{metric}_ci95_low"] = summary["ci95_low"]
        row[f"{metric}_ci95_high"] = summary["ci95_high"]
    aggregate_rows.append(row)
aggregates = pd.DataFrame(aggregate_rows)
aggregates.to_csv(OUT / "rq3_aggregate_metrics.csv", index=False)

# Paired comparisons: within each exact corruption episode, compare each policy with activity-only.
paired_rows = []
for (dataset, fault_mode, severity, budget), group in episode_means.groupby(
    ["dataset", "fault_mode", "severity", "query_budget"], sort=True
):
    wide = group.pivot(index="repeat", columns="policy", values="hidden_attack_event_recall")
    if "activity_only" not in wide:
        continue
    for policy in ["reliability_only", "combined_activity_reliability", "degree_based", "random"]:
        if policy not in wide:
            continue
        paired = wide[["activity_only", policy]].dropna()
        delta = (paired[policy] - paired["activity_only"]).to_numpy(float)
        lo, hi = paired_bootstrap_ci(delta, BOOTSTRAP_SEED + len(paired_rows) * 31)
        paired_rows.append({
            "dataset": dataset, "fault_mode": fault_mode, "severity": float(severity),
            "query_budget": int(budget), "comparison": f"{policy}_minus_activity_only",
            "metric": "hidden_attack_event_recall", "n_paired_corruption_repetitions": int(len(delta)),
            "mean_paired_delta": float(np.mean(delta)) if len(delta) else np.nan,
            "sd_paired_delta": float(np.std(delta, ddof=1)) if len(delta) > 1 else np.nan,
            "paired_bootstrap_ci95_low": lo, "paired_bootstrap_ci95_high": hi,
            "win_rate_vs_activity": float(np.mean(delta > 0)) if len(delta) else np.nan,
            "tie_rate_vs_activity": float(np.mean(delta == 0)) if len(delta) else np.nan,
        })

# Repeat the paired comparison for normalized recovery AUC, a summary of the entire budget curve.
for (dataset, fault_mode, severity), group in auc_episode_means.groupby(["dataset", "fault_mode", "severity"], sort=True):
    wide = group.pivot(index="repeat", columns="policy", values="normalized_recovery_auc")
    if "activity_only" not in wide:
        continue
    for policy in ["reliability_only", "combined_activity_reliability", "degree_based", "random"]:
        if policy not in wide:
            continue
        paired = wide[["activity_only", policy]].dropna()
        delta = (paired[policy] - paired["activity_only"]).to_numpy(float)
        lo, hi = paired_bootstrap_ci(delta, BOOTSTRAP_SEED + len(paired_rows) * 37)
        paired_rows.append({
            "dataset": dataset, "fault_mode": fault_mode, "severity": float(severity),
            "query_budget": "AUC", "comparison": f"{policy}_minus_activity_only",
            "metric": "normalized_recovery_auc", "n_paired_corruption_repetitions": int(len(delta)),
            "mean_paired_delta": float(np.mean(delta)) if len(delta) else np.nan,
            "sd_paired_delta": float(np.std(delta, ddof=1)) if len(delta) > 1 else np.nan,
            "paired_bootstrap_ci95_low": lo, "paired_bootstrap_ci95_high": hi,
            "win_rate_vs_activity": float(np.mean(delta > 0)) if len(delta) else np.nan,
            "tie_rate_vs_activity": float(np.mean(delta == 0)) if len(delta) else np.nan,
        })
paired_df = pd.DataFrame(paired_rows)
paired_df.to_csv(OUT / "rq3_paired_deltas.csv", index=False)

# Overall per-dataset comparison. Average each episode over four budgets first, so budgets are not
# falsely counted as independent repetitions. There are up to 3 fault types * 3 severities * 25 seeds.
overall_episode = episode_means.groupby(
    ["dataset", "fault_mode", "severity", "repeat", "policy"], as_index=False
).agg(
    mean_recall_across_budgets=("hidden_attack_event_recall", "mean"),
    mean_precision_across_budgets=("recovered_event_precision", "mean"),
    mean_f1_across_budgets=("f1_at_budget", "mean"),
    mean_unique_node_recall_across_budgets=("unique_hidden_attack_node_recall", "mean"),
    mean_records_returned_across_budgets=("reference_event_records_returned", "mean"),
)
overall_auc = auc_episode_means[["dataset", "fault_mode", "severity", "repeat", "policy", "normalized_recovery_auc"]]
overall_episode = overall_episode.merge(
    overall_auc, on=["dataset", "fault_mode", "severity", "repeat", "policy"], how="left"
)
overall_rows = []
for dataset, group in overall_episode.groupby("dataset", sort=True):
    for policy in ["activity_only", "reliability_only", "combined_activity_reliability", "degree_based", "random"]:
        pg = group[group.policy == policy]
        row = {"dataset": dataset, "policy": policy}
        for metric in ["mean_recall_across_budgets", "mean_precision_across_budgets", "mean_f1_across_budgets",
                       "mean_unique_node_recall_across_budgets", "normalized_recovery_auc", "mean_records_returned_across_budgets"]:
            bounds = (0, 1) if metric in ["mean_recall_across_budgets", "mean_precision_across_budgets", "mean_f1_across_budgets",
                                        "mean_unique_node_recall_across_budgets", "normalized_recovery_auc"] else None
            summary = summarise_values(pg[metric].to_numpy(), BOOTSTRAP_SEED + len(overall_rows) * 43, bounds=bounds)
            stratum_lo, stratum_hi = stratified_bootstrap_ci(
                pg, metric, ["fault_mode", "severity"], BOOTSTRAP_SEED + len(overall_rows) * 59, bounds=bounds
            )
            row[f"{metric}_mean"] = summary["mean"]
            row[f"{metric}_sd"] = summary["sd"]
            row[f"{metric}_ci95_low"] = stratum_lo
            row[f"{metric}_ci95_high"] = stratum_hi
        row["n_episode_conditions"] = int(pg[["fault_mode", "severity", "repeat"]].drop_duplicates().shape[0])
        overall_rows.append(row)
overall_df = pd.DataFrame(overall_rows)

# Overall paired deltas over episode conditions, again averaging all budgets within an episode.
overall_delta_rows = []
for dataset, group in overall_episode.groupby("dataset", sort=True):
    wide_recall = group.pivot(index=["fault_mode", "severity", "repeat"], columns="policy", values="mean_recall_across_budgets")
    wide_auc = group.pivot(index=["fault_mode", "severity", "repeat"], columns="policy", values="normalized_recovery_auc")
    for metric_name, wide in [("mean_recall_across_budgets", wide_recall), ("normalized_recovery_auc", wide_auc)]:
        for competitor in ["activity_only", "degree_based", "random"]:
            if competitor not in wide:
                continue
            for policy in ["reliability_only", "combined_activity_reliability", "degree_based", "random"]:
                if policy == competitor or policy not in wide:
                    continue
                paired = wide[[competitor, policy]].dropna().reset_index()
                paired["delta"] = paired[policy] - paired[competitor]
                delta = paired["delta"].to_numpy(float)
                lo, hi = stratified_bootstrap_ci(
                    paired, "delta", ["fault_mode", "severity"], BOOTSTRAP_SEED + len(overall_delta_rows) * 47
                )
                overall_delta_rows.append({
                    "dataset": dataset, "comparison": f"{policy}_minus_{competitor}", "metric": metric_name,
                    "n_paired_episode_conditions": int(len(delta)),
                    "mean_paired_delta": float(np.mean(delta)) if len(delta) else np.nan,
                    "sd_paired_delta": float(np.std(delta, ddof=1)) if len(delta) > 1 else np.nan,
                    "paired_bootstrap_ci95_low": lo, "paired_bootstrap_ci95_high": hi,
                    "win_rate_vs_competitor": float(np.mean(delta > 0)) if len(delta) else np.nan,
                })

overall_delta_df = pd.DataFrame(overall_delta_rows)
overall_df.to_csv(OUT / "rq3_overall_policy_summary.csv", index=False)
overall_delta_df.to_csv(OUT / "rq3_overall_paired_summary.csv", index=False)

# ------------------------------------ PLOTS -----------------------------------------------------------
# Plot equal-weight means across fault/severity conditions for each dataset and strategy.
plot_data = episode_means.groupby(["dataset", "policy", "query_budget"], as_index=False).agg(
    recall=("hidden_attack_event_recall", "mean"), precision=("recovered_event_precision", "mean"),
    f1=("f1_at_budget", "mean")
)
for ds in DATASETS:
    name = ds["name"]
    subset = plot_data[plot_data.dataset == name]
    if subset.empty:
        continue
    plt.figure(figsize=(9, 5))
    for policy in POLICIES:
        values = subset[subset.policy == policy].sort_values("query_budget")
        if not values.empty:
            plt.plot(values.query_budget, values.recall, marker="o", label=policy)
    plt.xlabel("Investigation budget (observed nodes queried)")
    plt.ylabel("Hidden attack-event recall")
    plt.title(f"RQ3 evidence recovery by budget — {name}")
    plt.xticks(QUERY_BUDGETS)
    plt.ylim(0, 1)
    plt.grid(alpha=0.25)
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT / "figures" / f"rq3_recall_by_budget_{name.lower()}.png", dpi=170, bbox_inches="tight")
    plt.show()
    plt.close()

# Overall normalized recovery-AUC by policy and dataset.
auc_plot = auc_episode_means.groupby(["dataset", "policy"], as_index=False).normalized_recovery_auc.mean()
if not auc_plot.empty:
    pivot = auc_plot.pivot(index="dataset", columns="policy", values="normalized_recovery_auc")
    ax = pivot.plot(kind="bar", figsize=(10, 5))
    ax.set_ylabel("Normalized recovery AUC")
    ax.set_title("RQ3 — Evidence recovery efficiency across investigation budgets")
    ax.set_ylim(0, 1)
    plt.xticks(rotation=0)
    plt.tight_layout()
    plt.savefig(OUT / "figures" / "rq3_normalized_recovery_auc.png", dpi=170, bbox_inches="tight")
    plt.show()
    plt.close()

# Precision/recall trade-off at budget 100.
trade = plot_data[plot_data.query_budget == max(QUERY_BUDGETS)]
if not trade.empty:
    plt.figure(figsize=(8, 6))
    for policy in POLICIES:
        sub = trade[trade.policy == policy]
        if not sub.empty:
            plt.scatter(sub.recall, sub.precision, label=policy)
            for row in sub.itertuples():
                plt.annotate(row.dataset.replace("_E3", ""), (row.recall, row.precision), fontsize=7)
    plt.xlabel("Hidden attack-event recall @ 100")
    plt.ylabel("Recovered-event precision @ 100")
    plt.title("RQ3 — Recall/precision trade-off at budget 100")
    plt.xlim(0, 1)
    plt.ylim(0, 1)
    plt.grid(alpha=0.25)
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT / "figures" / "rq3_precision_recall_tradeoff.png", dpi=170, bbox_inches="tight")
    plt.show()
    plt.close()

# ------------------------------------ CONFIGURATION AND RESEARCH REPORT --------------------------------
config = {
    "study": "NEXUS RQ3 — Security-aware evidence acquisition under incomplete provenance observations",
    "run_stamp": RUN_STAMP,
    "seed": SEED,
    "datasets": [ds["name"] for ds in DATASETS],
    "platforms": {ds["name"]: ds["platform"] for ds in DATASETS},
    "sample_cap_per_15m": MAX_EVENTS_PER_15M,
    "split_policy": "PIDSMaker dataset-config strict chronological split; same NEXUS observation-study split logic",
    "fault_modes": RQ3_FAULT_MODES,
    "fault_severities": DROP_SEVERITIES,
    "corruption_repetitions_per_condition": CORRUPTION_REPEATS,
    "random_orderings_per_corruption_episode": RANDOM_DRAWS,
    "budgets": QUERY_BUDGETS,
    "policies": POLICIES,
    "combined_score": {
        "activity_weight": COMBINED_ACTIVITY_WEIGHT,
        "reliability_weight": COMBINED_RELIABILITY_WEIGHT,
        "definition": "For each observed event: 0.60 * activity percentile + 0.40 * predicted observation-fault probability; each node receives the maximum combined score across its incident observed events. Activity-only and fault-risk-only node scores are the maxima of their respective incident-event scores."
    },
    "activity_model": "three-seed Isolation Forest fitted on TRAIN only; activity percentile reference from clean VALIDATION only",
    "reliability_model": "Random Forest clean-vs-synthetic-observation-fault classifier trained on TRAIN only; no attack labels, ThreaTrace labels, fault mode or injected severity used as features. The reliability_only policy ranks higher predicted observation-fault probability first (i.e., higher suspected observation risk).",
    "degree_baseline": "observed incident event-record count per candidate node (not unique-neighbour degree)",
    "candidate_nodes": "endpoints of actually observed TEST events only; shared candidate set across all five policies",
    "selection_fields": SELECTION_COLUMNS,
    "forbidden_selection_fields": sorted(FORBIDDEN_SELECTION_TOKENS),
    "hidden_labels_used_for_selection": False,
    "threatrace_labels_used_for_selection": False,
    "hidden_event_identifiers_used_for_selection": False,
    "event_label_definition": "ThreaTrace node-level labels converted to event endpoint-touch proxies; not verified malicious-event truth",
    "recovery_semantics": "Oracle/backfill simulation: a query on an observed node is assumed to return all reference-population event records incident to that node, including records hidden by the simulated collector fault. This requires an independent retained evidence source; it does not recreate records irretrievably lost from the same collector.",
    "primary_metrics": ["hidden_attack_event_recall", "recovered_event_precision", "f1_at_budget", "normalized_recovery_auc"],
    "secondary_metrics": ["hidden_event_recovery_rate", "unique_hidden_attack_node_recall", "reference_event_records_returned", "runtime"],
    "confidence_intervals": f"paired episode-level bootstrap percentile 95% CI; {BOOTSTRAP_REPS} bootstrap resamples; random draws averaged within corruption repetition",
    "overall_bootstrap_strata": ["fault_mode", "severity"],
    "multiple_comparison_correction": "not applied; treat subgroup CIs as descriptive and prioritize the pre-specified per-dataset overall comparisons",
    "ram_total_gb": TOTAL_RAM_GB,
    "runtime_minutes": (time.perf_counter() - START) / 60,
    "limitations": [
        "Synthetic corruption does not establish real-world provenance collector fault distributions.",
        "Hidden-event recovery assumes a separate evidence-query/backfill oracle; it is not physical reconstruction from an irretrievably lossy stream.",
        "Event labels are endpoint-touch proxies from node-level ThreaTrace annotations, not official event-level ground truth.",
        "Source-specific loss is excluded from the RQ3 primary evaluation because the earlier affected-source coverage audit was invalid; it remains in the reliability model's synthetic training repertoire only.",
        "Degree is defined as observed incident event-record count; unique-neighbour count is retained as a descriptive candidate-node attribute.",
        "The experiment measures post-window forensic triage over the observed TEST interval, not strict online event-by-event response.",
        "The reliability estimator is trained on synthetic corruption and can confuse workload changes with collection degradation.",
    ]
}
(OUT / "rq3_experiment_config.json").write_text(json.dumps(config, indent=2, default=str))

# Determine whether the pre-registered combined strategy improves recall and AUC against both
# activity-only and degree-based baselines. This is a descriptive decision rule, not a causal claim.
def decision_for(dataset, metric, competitor):
    match = overall_delta_df[
        (overall_delta_df.dataset == dataset) &
        (overall_delta_df.metric == metric) &
        (overall_delta_df.comparison == f"combined_activity_reliability_minus_{competitor}")
    ]
    if match.empty:
        return "NOT_AVAILABLE"
    row = match.iloc[0]
    return "POSITIVE_CI" if row.paired_bootstrap_ci95_low > 0 else (
        "NEGATIVE_CI" if row.paired_bootstrap_ci95_high < 0 else "INCONCLUSIVE"
    )

report = []
report.append("# NEXUS RQ3 — Security-aware evidence acquisition")
report.append(f"\nRun: `{RUN_STAMP}`")
report.append(f"\nTotal sampled events: {sum(len(frame) for frame in RAW.values()):,}")
report.append(f"\nCompleted corruption episodes: {completed_episodes:,} / {TOTAL_EPISODES:,}")
report.append(f"\nCorruption repetitions per dataset/fault/severity: {CORRUPTION_REPEATS}")
report.append(f"\nRandom orderings per episode: {RANDOM_DRAWS}")
report.append("\n## Primary overall results")
report.append("\nThe table reports the mean over corruption conditions and the four budgets. Random draws are averaged within each corruption episode. Overall confidence intervals are bootstrapped within fault-mode × severity strata so each of the nine conditions has equal weight. See `rq3_overall_policy_summary.csv` for CIs and `rq3_overall_paired_summary.csv` for paired deltas.")
if not overall_df.empty:
    keep = ["dataset", "policy", "mean_recall_across_budgets_mean", "mean_precision_across_budgets_mean",
            "mean_f1_across_budgets_mean", "normalized_recovery_auc_mean", "mean_records_returned_across_budgets_mean"]
    report.append("\n" + overall_df[keep].to_markdown(index=False))
report.append("\n## Combined strategy versus activity-only, degree-based and random baselines")
if not overall_delta_df.empty:
    sub = overall_delta_df[
        overall_delta_df.comparison.isin([
            "combined_activity_reliability_minus_activity_only",
            "combined_activity_reliability_minus_degree_based",
            "combined_activity_reliability_minus_random"
        ])
    ]
    report.append("\n" + sub.to_markdown(index=False))
report.append("\n## Decision rule")
report.append("\nA preliminary contribution is supported only if the combined policy improves recall AND normalized recovery AUC over activity-only, degree-based AND random selection, with paired 95% bootstrap CIs above zero in at least two platforms, while reporting precision and record-return cost. CIs are not multiplicity-adjusted. This rule is descriptive and should not be interpreted as proof of real-world operational benefit.")
supporting_datasets = []
for ds in DATASETS:
    name = ds["name"]
    recall_vs_activity = decision_for(name, "mean_recall_across_budgets", "activity_only")
    recall_vs_degree = decision_for(name, "mean_recall_across_budgets", "degree_based")
    auc_vs_activity = decision_for(name, "normalized_recovery_auc", "activity_only")
    auc_vs_degree = decision_for(name, "normalized_recovery_auc", "degree_based")
    recall_vs_random = decision_for(name, "mean_recall_across_budgets", "random")
    auc_vs_random = decision_for(name, "normalized_recovery_auc", "random")
    passed = all(v == "POSITIVE_CI" for v in [
        recall_vs_activity, recall_vs_degree, recall_vs_random,
        auc_vs_activity, auc_vs_degree, auc_vs_random
    ])
    if passed:
        supporting_datasets.append(name)
    report.append(
        f"\n- {name}: Recall CI — combined vs activity = **{recall_vs_activity}**, "
        f"vs degree = **{recall_vs_degree}**, vs random = **{recall_vs_random}**; "
        f"recovery-AUC CI — vs activity = **{auc_vs_activity}**, "
        f"vs degree = **{auc_vs_degree}**, vs random = **{auc_vs_random}**."
    )
if len(supporting_datasets) >= 2:
    report.append(f"\n**Preliminary criterion met:** combined selection has positive paired CIs for recall and recovery AUC versus activity and degree baselines in {len(supporting_datasets)} platforms: {', '.join(supporting_datasets)}.")
else:
    report.append(f"\n**Preliminary criterion not met:** only {len(supporting_datasets)} platform(s) met the strict combined-vs-activity-and-degree criterion. Present the result as mixed or inconclusive rather than claiming validated superiority.")
report.append("\n## Leakage and information-boundary audit")
report.append("\n- Selection function inputs are restricted to `src_id`, `dst_id`, `activity_rank`, `fault_probability`.")
report.append("- Hidden event labels, ThreaTrace labels, hidden event identifiers and fault-injection masks are excluded from ranking.")
report.append("- Candidate nodes come only from endpoints of actually observed test events.")
report.append("- Activity and reliability models are trained using TRAIN records only; validation activity scores calibrate rank percentiles.")
report.append("- Overall paired confidence intervals resample corruption repetitions within each fault-mode × severity stratum; random draws are averaged within each episode. Multiple-comparison correction is not applied.")
report.append("\n## Critical interpretation limitations")
report.extend([f"- {item}" for item in config["limitations"]])
report.append("\n## Files")
report.extend([
    "- `rq3_episode_metrics_raw.csv`: deterministic policy results and each individual random draw.",
    "- `rq3_episode_metrics_mean.csv`: random draws averaged within each corruption repetition.",
    "- `rq3_aggregate_metrics.csv`: per-condition means, SDs and bounded bootstrap confidence intervals.",
    "- `rq3_paired_deltas.csv`: condition-specific paired improvements versus activity-only.",
    "- `rq3_overall_policy_summary.csv`: dataset-level average performance across conditions/budgets.",
    "- `rq3_overall_paired_summary.csv`: overall paired comparisons versus activity-only, degree-based and random baselines.",
    "- `rq3_deterministic_selected_nodes.csv.gz`: auditable node selections for deterministic strategies.",
    "- `audits/selection_leakage_audit.json`: selection information-boundary contract.",
])
(OUT / "rq3_research_report.md").write_text("\n".join(report), encoding="utf-8")

# ------------------------------------ PACKAGE ---------------------------------------------------------
zip_path = RESULTS_ROOT / f"NEXUS_RQ3_EVIDENCE_ACQUISITION_{RUN_STAMP}.zip"
if zip_path.exists():
    zip_path.unlink()
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=5) as archive:
    for path in OUT.rglob("*"):
        if path.is_file():
            archive.write(path, arcname=str(Path(OUT.name) / path.relative_to(OUT)))

print("\n" + "=" * 104)
print("NEXUS RQ3 — COMPLETE")
print("=" * 104)
print(f"Output directory: {OUT}")
print(f"ZIP archive: {zip_path}")
print(f"Episodes: {completed_episodes:,}/{TOTAL_EPISODES:,}")
print(f"Total sampled events: {sum(len(frame) for frame in RAW.values()):,}")
print(f"Runtime: {(time.perf_counter() - START) / 60:.2f} minutes")
print(f"Final RSS: {rss_gb():.2f} GB")
print("\nOverall policy summary:")
if not overall_df.empty:
    display(overall_df[[
        "dataset", "policy", "mean_recall_across_budgets_mean",
        "mean_precision_across_budgets_mean", "mean_f1_across_budgets_mean",
        "normalized_recovery_auc_mean", "mean_records_returned_across_budgets_mean"
    ]].round(4))
print("\nOverall paired comparisons:")
if not overall_delta_df.empty:
    display(overall_delta_df.round(4))
print("\nResearch report:")
display(Markdown((OUT / "rq3_research_report.md").read_text()))
print("\n[IMPORTANT] Hidden-event recovery uses an explicit query/backfill oracle and ThreaTrace endpoint-touch labels.")
print("[IMPORTANT] The results do not prove that lost events can be reconstructed from the same lossy collector.")