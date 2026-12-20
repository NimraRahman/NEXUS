# ==================================================================================================
# NEXUS V2 — COMPLETE THREE-PLATFORM REAL PROVENANCE PIPELINE
# Single-cell Google Colab implementation
#
# Datasets:
#   FIVEDIRECTIONS_E3 (Windows)
#   THEIA_E3          (Linux)
#   CADETS_E3         (FreeBSD)
#
# Research components:
#   RQ1  Event-, node- and 15-minute-window anomaly ranking
#   RQ2  Robustness to synthetic event loss + separate simulated observability-fault diagnosis
#   RQ3  Ensemble uncertainty and risk/coverage (selective prediction)
#   RQ4  Budgeted evidence acquisition using expected information gain (EIG)
#   RQ5  Leave-one-dataset-out cross-domain transfer
#   RQ6  End-to-end runtime and memory profile
#
# Critical corrections/design safeguards:
#   1. risk_coverage_rows is initialized as a LIST; RQ3 appends result rows.
#   2. Splits are strict-forward and created BEFORE features are computed.
#   3. Causal features use only preceding sampled events; no future event counts.
#   4. ThreaTrace UUIDs are mapped to node index_id values before endpoint labels are made.
#   5. ThreaTrace labels are node-level; event/window labels are explicitly marked proxy-derived.
#   6. Injected observability faults are simulations, NOT real sensor-fault ground truth.
#   7. EIG models behavioural atypicality, NOT attack probability.
#   8. Does not downgrade/reinstall the working Colab scientific stack.
#   9. Normalizes PIDSMaker int64 timestamp_rec epoch-nanoseconds before sampling.
#
# Expected existing data root:
#   /content/NEXUS_DATASETS/{fivedirections_e3,theia_e3,cadets_e3}
#
# Output:
#   /content/NEXUS_V2_RESULTS/NEXUS_V2_<timestamp>/
#   /content/NEXUS_V2_THREE_OS_RESULTS.zip
# ==================================================================================================

import os, sys, json, re, time, math, random, shutil, zipfile, hashlib, subprocess, warnings, platform
from pathlib import Path
from datetime import datetime
from collections import defaultdict

warnings.filterwarnings("ignore")

# --------------------------------------------------------------------------------------------------
# 0. Runtime / dependencies — verify only; DO NOT downgrade pandas, numpy or pyarrow.
# --------------------------------------------------------------------------------------------------
print("=" * 110)
print("NEXUS V2 | THREE-PLATFORM REAL PROVENANCE RESEARCH")
print("=" * 110)

REQUIRED = {
    "numpy": "numpy",
    "pandas": "pandas",
    "duckdb": "duckdb",
    "pyarrow": "pyarrow",
    "sklearn": "scikit-learn",
    "matplotlib": "matplotlib",
    "psutil": "psutil",
    "joblib": "joblib",
}
missing = []
for module, package in REQUIRED.items():
    try:
        __import__(module)
    except Exception:
        missing.append(package)
if missing:
    raise RuntimeError(
        "Missing packages: " + ", ".join(missing) +
        ". Install only these missing packages in a separate cell, then rerun. "
        "This pipeline intentionally does not downgrade the existing PIDSMaker stack."
    )

import numpy as np
import pandas as pd
import duckdb
import matplotlib.pyplot as plt
import psutil
import joblib

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    average_precision_score, roc_auc_score, f1_score, precision_score,
    recall_score, balanced_accuracy_score, brier_score_loss
)
from IPython.display import display, Markdown

SEED = 42
random.seed(SEED)
np.random.seed(SEED)

DATA_ROOT = Path("/content/NEXUS_DATASETS")
PIDSMaker_SOURCE = Path("/content/PIDSMaker_source")
RESULTS_ROOT = Path("/content/NEXUS_V2_RESULTS")
RUN_STAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
OUTPUT_DIR = RESULTS_ROOT / f"NEXUS_V2_{RUN_STAMP}"
FIG_DIR = OUTPUT_DIR / "figures"
MODEL_DIR = OUTPUT_DIR / "models"
AUDIT_DIR = OUTPUT_DIR / "audits"
for p in [OUTPUT_DIR, FIG_DIR, MODEL_DIR, AUDIT_DIR]:
    p.mkdir(parents=True, exist_ok=True)

# Sampling and model settings are deliberately configurable.
MAX_EVENTS_PER_15M = 140
N_SEEDS = 3
N_ESTIMATORS = 120
IF_MAX_SAMPLES = 4096
VALIDATION_TAIL_QUANTILE = 0.99
BOOTSTRAP_REPS = 100
FAULT_DROP_RATES = [0.00, 0.15, 0.30, 0.50, 0.70]
EIG_BUDGETS = [10, 25, 50, 100]
RANDOM_QUERY_REPS = 20

DATASETS = [
    {
        "name": "FIVEDIRECTIONS_E3",
        "slug": "fivedirections_e3",
        "gt_dir": "E3-FIVEDIRECTIONS",
        "platform": "Windows",
    },
    {
        "name": "THEIA_E3",
        "slug": "theia_e3",
        "gt_dir": "E3-THEIA",
        "platform": "Linux",
    },
    {
        "name": "CADETS_E3",
        "slug": "cadets_e3",
        "gt_dir": "E3-CADETS",
        "platform": "FreeBSD",
    },
]

PROCESS = psutil.Process(os.getpid())
PIPELINE_START = time.perf_counter()
STAGE_TIMES = []
RESOURCE_ROWS = []

def rss_gb():
    return float(PROCESS.memory_info().rss / (1024 ** 3))

def stage_start():
    return time.perf_counter(), rss_gb()

def stage_end(name, token, extra=None):
    start_t, start_mem = token
    row = {
        "stage": name,
        "seconds": round(time.perf_counter() - start_t, 3),
        "rss_gb_start": round(start_mem, 4),
        "rss_gb_end": round(rss_gb(), 4),
    }
    if extra:
        row.update(extra)
    STAGE_TIMES.append(row)
    print(f"[{name}] {row['seconds']:.1f}s | RSS {row['rss_gb_start']:.2f} -> {row['rss_gb_end']:.2f} GB")
    return row

# --------------------------------------------------------------------------------------------------
# 1. PIDSMaker configuration and manifest-driven dataset discovery
# --------------------------------------------------------------------------------------------------
try:
    from pidsmaker.config.config import DATASET_DEFAULT_CONFIG
except Exception as exc:
    raise RuntimeError(
        "Could not import pidsmaker.config.config.DATASET_DEFAULT_CONFIG. "
        "Confirm PIDSMaker 6.x is installed in this runtime."
    ) from exc

def get_dataset_config(dataset_name):
    for key, value in DATASET_DEFAULT_CONFIG.items():
        if str(key).upper() == dataset_name.upper():
            return value
    raise KeyError(f"{dataset_name} is not present in PIDSMaker DATASET_DEFAULT_CONFIG.")

def _entry_to_path(entry):
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        for k in ("path", "file", "filename", "relative_path"):
            if entry.get(k):
                return str(entry[k])
    return None

def manifest_table_files(dataset_dir, manifest, table_name):
    tables = manifest.get("tables", {})
    if table_name not in tables:
        raise KeyError(f"{dataset_dir}: manifest has no table '{table_name}'.")
    entries = tables[table_name].get("files", [])
    if not isinstance(entries, list):
        raise TypeError(f"{dataset_dir}: manifest tables[{table_name}].files is not a list.")
    out = []
    for entry in entries:
        raw = _entry_to_path(entry)
        if not raw:
            continue
        p = Path(raw)
        candidates = [p] if p.is_absolute() else [dataset_dir / p, dataset_dir / table_name / p.name]
        resolved = next((x.resolve() for x in candidates if x.exists()), None)
        if resolved is not None:
            out.append(str(resolved))
    return sorted(set(out))

def ensure_datasets():
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
    unresolved = []
    for spec in DATASETS:
        ddir = DATA_ROOT / spec["slug"]
        mpath = ddir / "manifest.json"
        if not mpath.exists():
            unresolved.append(spec["name"])
            continue
        try:
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            for table in ("event_table", "file_node_table", "netflow_node_table", "subject_node_table"):
                paths = manifest_table_files(ddir, manifest, table)
                if not paths:
                    unresolved.append(spec["name"])
                    break
        except Exception:
            unresolved.append(spec["name"])

    if unresolved:
        print("Dataset repair required for:", sorted(set(unresolved)))
        try:
            from pidsmaker.datasets import download as pidsmaker_download
            for name in sorted(set(unresolved)):
                print("Requesting official PIDSMaker download:", name)
                pidsmaker_download(name, datasets_dir=str(DATA_ROOT), force=False)
        except Exception as exc:
            raise RuntimeError(
                "One or more datasets are incomplete and the installed PIDSMaker download API "
                "could not repair them. Check /content/NEXUS_DATASETS and PIDSMaker 6.x. "
                f"Underlying error: {exc}"
            ) from exc

ensure_datasets()

DATASET_INFO = {}
for spec in DATASETS:
    ddir = DATA_ROOT / spec["slug"]
    mpath = ddir / "manifest.json"
    if not mpath.exists():
        raise FileNotFoundError(f"Missing manifest: {mpath}")
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    table_files = {
        table: manifest_table_files(ddir, manifest, table)
        for table in ("event_table", "file_node_table", "netflow_node_table", "subject_node_table")
    }
    if any(not files for files in table_files.values()):
        raise RuntimeError(f"Manifest-driven file validation failed for {spec['name']}: {table_files}")
    event_paths = table_files["event_table"]
    date_to_paths = defaultdict(list)
    for path in event_paths:
        m = re.search(r"part-(\d{4}-\d{2}-\d{2})\.parquet$", Path(path).name)
        if m:
            date_to_paths[m.group(1)].append(path)
    if not date_to_paths:
        raise RuntimeError(f"No date-partitioned event Parquet files found in {spec['name']} manifest.")
    DATASET_INFO[spec["name"]] = {
        **spec,
        "dir": ddir,
        "manifest": manifest,
        "table_files": table_files,
        "date_to_paths": dict(date_to_paths),
        "config": get_dataset_config(spec["name"]),
    }
    print(
        f"{spec['name']}: event partitions={len(date_to_paths)}, "
        f"node files={sum(len(table_files[t]) for t in ('file_node_table','netflow_node_table','subject_node_table'))}, "
        f"manifest valid"
    )

# --------------------------------------------------------------------------------------------------
# 2. ThreaTrace UUID ground truth and node-index mapping
# --------------------------------------------------------------------------------------------------
def ensure_pidmaker_source():
    if PIDSMaker_SOURCE.exists() and (PIDSMaker_SOURCE / "ground_truth").exists():
        return
    if PIDSMaker_SOURCE.exists() and not any(PIDSMaker_SOURCE.iterdir()):
        PIDSMaker_SOURCE.rmdir()
    if not PIDSMaker_SOURCE.exists():
        print("Cloning PIDSMaker ground-truth files...")
        subprocess.check_call([
            "git", "clone", "--depth", "1",
            "https://github.com/ubc-provenance/PIDSMaker.git",
            str(PIDSMaker_SOURCE)
        ])

ensure_pidmaker_source()

UUID_PATTERN = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

def read_threatrace_uuids(dataset_spec):
    path = (
        PIDSMaker_SOURCE / "ground_truth" / "threatrace" /
        dataset_spec["gt_dir"] / "ground_truth.txt"
    )
    if not path.exists():
        raise FileNotFoundError(
            f"ThreaTrace label file not found: {path}. "
            "Do not silently replace it with another label source."
        )
    raw = path.read_text(encoding="utf-8", errors="ignore")
    uuids = {x.lower() for x in UUID_PATTERN.findall(raw)}
    if not uuids:
        raise RuntimeError(f"No UUIDs were parsed from {path}.")
    return uuids, path

def map_uuids_to_node_ids(dataset_name, uuid_set):
    info = DATASET_INFO[dataset_name]
    con = duckdb.connect(database=":memory:")
    uuid_frame = pd.DataFrame({"node_uuid_norm": sorted(uuid_set)})
    con.register("gt_uuid_frame", uuid_frame)
    pieces = []
    by_table = {}
    try:
        for table in ("subject_node_table", "file_node_table", "netflow_node_table"):
            files = info["table_files"][table]
            source = "[" + ",".join("'" + p.replace("'", "''") + "'" for p in files) + "]"
            cols = {str(r[0]).lower() for r in con.execute(
                f"DESCRIBE SELECT * FROM read_parquet({source}, union_by_name=true)"
            ).fetchall()}
            if not {"index_id", "node_uuid"}.issubset(cols):
                raise RuntimeError(f"{dataset_name}/{table} lacks index_id/node_uuid: {sorted(cols)}")
            q = f"""
                SELECT DISTINCT CAST(n.index_id AS VARCHAR) AS node_id
                FROM read_parquet({source}, union_by_name=true) n
                INNER JOIN gt_uuid_frame g
                  ON lower(CAST(n.node_uuid AS VARCHAR)) = g.node_uuid_norm
            """
            got = con.execute(q).df()
            ids = set(got["node_id"].dropna().astype(str).tolist())
            by_table[table] = len(ids)
            pieces.extend(ids)
    finally:
        con.close()
    mapped = set(pieces)
    return mapped, by_table

GROUND_TRUTH = {}
GT_AUDIT = []
for spec in DATASETS:
    uuids, gt_path = read_threatrace_uuids(spec)
    node_ids, by_table = map_uuids_to_node_ids(spec["name"], uuids)
    GROUND_TRUTH[spec["name"]] = {
        "uuids": uuids,
        "node_ids": node_ids,
        "source": str(gt_path),
        "by_table": by_table,
    }
    GT_AUDIT.append({
        "dataset": spec["name"],
        "platform": spec["platform"],
        "threatrace_uuid_count": len(uuids),
        "mapped_node_count": len(node_ids),
        "mapped_subject_nodes": by_table["subject_node_table"],
        "mapped_file_nodes": by_table["file_node_table"],
        "mapped_netflow_nodes": by_table["netflow_node_table"],
        "mapping_fraction": len(node_ids) / max(1, len(uuids)),
        "label_source": str(gt_path),
    })
    print(
        f"{spec['name']} ThreaTrace: UUIDs={len(uuids):,}; mapped nodes={len(node_ids):,}; "
        f"subject/file/netflow={by_table['subject_node_table']:,}/"
        f"{by_table['file_node_table']:,}/{by_table['netflow_node_table']:,}"
    )

pd.DataFrame(GT_AUDIT).to_csv(AUDIT_DIR / "ground_truth_mapping_audit.csv", index=False)

# --------------------------------------------------------------------------------------------------
# 3. Strict-forward date splitting — split raw days BEFORE sampling/features
# --------------------------------------------------------------------------------------------------
def clean_date_list(values):
    out = []
    for x in (values or []):
        try:
            out.append(pd.Timestamp(str(x)).strftime("%Y-%m-%d"))
        except Exception:
            pass
    return sorted(set(out))

def build_strict_forward_split(config, available_dates):
    """Build a chronological train/validation/test split from manifest dates.

    Priority:
      1. Keep the configured validation day when at least one configured
         training day exists before it and at least one configured test day
         exists after it.
      2. Otherwise use the last available configured training day as
         validation, provided at least one earlier configured training day
         remains for fitting.
      3. If PIDSMaker's configured training dates are absent/incomplete in
         the local manifest, fall back to the last available non-test day
         before a configured test day. Earlier available non-test days become
         training days. This is strictly chronological and is explicitly
         recorded as a protocol deviation in the split audit.

    This fallback is designed for incomplete partition availability such as
    FIVEDIRECTIONS_E3, where the configured validation day can be present but
    every configured training day before it is missing.
    """
    available_list = clean_date_list(list(available_dates))
    available = set(available_list)
    cfg_train = clean_date_list(config.get("train_dates", []))
    cfg_val = clean_date_list(config.get("val_dates", []))
    cfg_test = clean_date_list(config.get("test_dates", []))

    train_available = sorted(set(cfg_train) & available)
    val_available = sorted(set(cfg_val) & available)
    test_available = sorted(set(cfg_test) & available)

    if not test_available:
        raise RuntimeError(
            "No configured test dates are available in the manifest. "
            f"configured_test={cfg_test}; available_dates={available_list}"
        )

    # (1) Use an official validation day only when the split is actually viable.
    official_candidates = []
    for val_day in val_available:
        prior_train = [d for d in train_available if d < val_day]
        later_test = [d for d in test_available if d > val_day]
        if prior_train and later_test:
            official_candidates.append(val_day)

    if official_candidates:
        val_day = max(official_candidates)
        train_days = [d for d in train_available if d < val_day]
        test_days = [d for d in test_available if d > val_day]
        split_source = "official_validation_date"
        training_source = "configured_training_dates"
        split_note = "Configured train/validation/test dates were available and chronologically viable."

    else:
        # (2) If the configured validation day cannot be used, a later
        # configured training day can serve as validation when there are at
        # least two configured training dates before the first test date.
        first_test = min(test_available)
        configured_pretest_train = [d for d in train_available if d < first_test]

        if len(configured_pretest_train) >= 2:
            val_day = max(configured_pretest_train)
            train_days = [d for d in configured_pretest_train if d < val_day]
            test_days = [d for d in test_available if d > val_day]
            split_source = "last_configured_training_day_validation_fallback"
            training_source = "configured_training_dates"
            split_note = (
                "Configured validation date was unavailable or had no prior configured training day; "
                "the last available configured training day was reassigned to validation."
            )
        else:
            # (3) Last resort: use the manifest's observed chronological dates.
            # Exclude all configured test days from the pre-test pool so a date
            # intended for testing can never leak into training or validation.
            fallback = None
            configured_test_set = set(cfg_test)
            for candidate_test in test_available:
                pretest_pool = [
                    d for d in available_list
                    if d < candidate_test and d not in configured_test_set
                ]
                if len(pretest_pool) >= 2:
                    fallback = (candidate_test, pretest_pool)
                    break

            if fallback is None:
                raise RuntimeError(
                    "Cannot construct a strict chronological split, even with the "
                    "manifest-date fallback. Need at least two available non-test "
                    "dates before a configured test date. "
                    f"configured_train={cfg_train}; configured_validation={cfg_val}; "
                    f"configured_test={cfg_test}; available_dates={available_list}; "
                    f"available_configured_train={train_available}; "
                    f"available_configured_validation={val_available}; "
                    f"available_configured_test={test_available}"
                )

            candidate_test, pretest_pool = fallback
            val_day = max(pretest_pool)
            train_days = [d for d in pretest_pool if d < val_day]
            test_days = [d for d in test_available if d > val_day]
            split_source = "manifest_dates_fallback_due_to_incomplete_config"
            training_source = "all_available_non_test_dates_before_validation"
            split_note = (
                "Configured dates did not provide a viable strict-forward split. "
                "Training and validation were reassigned using manifest-available "
                "non-test dates before the first viable configured test date. "
                f"Fallback anchor test date: {candidate_test}."
            )

    if not train_days or not test_days:
        raise RuntimeError(
            "Invalid strict-forward split after fallback. "
            f"train={train_days}, validation={val_day}, test={test_days}, "
            f"available_dates={available_list}"
        )

    # Enforce strict ordering as a final invariant.
    if not (max(train_days) < val_day < min(test_days)):
        raise RuntimeError(
            "Strict-forward invariant failed: expected max(train) < validation < min(test). "
            f"train={train_days}, validation={val_day}, test={test_days}"
        )

    selected = set(train_days + [val_day] + test_days)
    excluded = sorted(available - selected)
    return {
        "train_dates": train_days,
        "validation_date": val_day,
        "test_dates": test_days,
        "excluded_available_dates": excluded,
        "split_source": split_source,
        "training_source": training_source,
        "split_note": split_note,
        "configured_train_dates": cfg_train,
        "configured_validation_dates": cfg_val,
        "configured_test_dates": cfg_test,
        "available_dates": available_list,
    }
SPLITS = {}
SPLIT_AUDIT = []
for spec in DATASETS:
    name = spec["name"]
    split = build_strict_forward_split(
        DATASET_INFO[name]["config"],
        DATASET_INFO[name]["date_to_paths"].keys()
    )
    SPLITS[name] = split
    SPLIT_AUDIT.append({"dataset": name, **{
        k: json.dumps(v) if isinstance(v, list) else v for k, v in split.items()
    }})
    print(
        f"{name}: train={split['train_dates']} | validation={split['validation_date']} "
        f"({split['split_source']}) | test={split['test_dates']} | excluded={split['excluded_available_dates']}"
    )
pd.DataFrame(SPLIT_AUDIT).to_csv(AUDIT_DIR / "strict_forward_split_audit.csv", index=False)

# --------------------------------------------------------------------------------------------------
# 4. Manifest-driven deterministic 15-minute stratified event sampling
# --------------------------------------------------------------------------------------------------
def quote_ident(name):
    return '"' + str(name).replace('"', '""') + '"'

def parquet_source(paths):
    return "[" + ",".join("'" + str(p).replace("'", "''") + "'" for p in paths) + "]"

def describe_parquet(paths):
    con = duckdb.connect(database=":memory:")
    try:
        return [str(r[0]) for r in con.execute(
            f"DESCRIBE SELECT * FROM read_parquet({parquet_source(paths)}, union_by_name=true)"
        ).fetchall()]
    finally:
        con.close()

def find_col(cols, candidates, required=True, purpose="column"):
    lower = {str(c).lower(): str(c) for c in cols}
    for c in candidates:
        if c.lower() in lower:
            return lower[c.lower()]
    if required:
        raise KeyError(f"Could not identify {purpose}. Available columns: {cols}")
    return None

def describe_parquet_schema(paths):
    """Return {column_name: DuckDB type} using manifest-listed Parquet files."""
    con = duckdb.connect(database=":memory:")
    try:
        rows = con.execute(
            f"DESCRIBE SELECT * FROM read_parquet({parquet_source(paths)}, union_by_name=true)"
        ).fetchall()
        return {str(r[0]): str(r[1]) for r in rows}
    finally:
        con.close()

def duckdb_timestamp_expression(column_name):
    """Normalize PIDSMaker timestamp_rec values to UTC-naive TIMESTAMP.

    PIDSMaker's DARPA provenance event tables store timestamp_rec as int64
    nanoseconds since Unix epoch. Casting that int64 directly to TIMESTAMP
    returns NULL in DuckDB, which previously caused the FIVEDIRECTIONS sampler
    to produce zero rows. The magnitude branches also support epoch us/ms/s and
    ordinary timestamp/date strings, so the reader remains schema-tolerant.
    """
    raw = quote_ident(column_name)
    numeric = f"TRY_CAST({raw} AS DOUBLE)"
    numeric_bigint = f"TRY_CAST({raw} AS BIGINT)"
    textual_timestamp = (
        f"COALESCE(TRY_CAST({raw} AS TIMESTAMP), "
        f"CAST(TRY_CAST({raw} AS TIMESTAMPTZ) AS TIMESTAMP))"
    )
    return f"""CASE
        WHEN {numeric} IS NULL THEN {textual_timestamp}
        WHEN ABS({numeric}) >= 1e17
            THEN make_timestamp_ns({numeric_bigint})
        WHEN ABS({numeric}) >= 1e14
            THEN make_timestamp({numeric_bigint})
        WHEN ABS({numeric}) >= 1e11
            THEN make_timestamp_ms({numeric_bigint})
        ELSE CAST(to_timestamp({numeric}) AS TIMESTAMP)
    END"""

def sample_day_files(dataset_name, day, paths):
    schema = describe_parquet_schema(paths)
    cols = list(schema.keys())
    src_c = find_col(cols, ["src_index_id", "src_id", "source_id"], True, "source endpoint ID")
    dst_c = find_col(cols, ["dst_index_id", "dst_id", "destination_id"], True, "destination endpoint ID")
    ts_c = find_col(cols, ["timestamp_rec", "timestamp", "ts", "time"], True, "event timestamp")
    op_c = find_col(cols, ["operation", "event_type", "type", "edge_type"], False, "operation")
    id_c = find_col(cols, ["event_uuid", "uuid", "event_id"], False, "event UUID")
    src_type_c = find_col(cols, ["src_node", "src_type", "source_type"], False, "source type")
    dst_type_c = find_col(cols, ["dst_node", "dst_type", "destination_type"], False, "destination type")

    op_expr = f"CAST({quote_ident(op_c)} AS VARCHAR)" if op_c else "'UNKNOWN'"
    uid_expr = f"CAST({quote_ident(id_c)} AS VARCHAR)" if id_c else (
        f"concat_ws('|', CAST({quote_ident(src_c)} AS VARCHAR), "
        f"CAST({quote_ident(dst_c)} AS VARCHAR), CAST({quote_ident(ts_c)} AS VARCHAR), {op_expr})"
    )
    st_expr = f"CAST({quote_ident(src_type_c)} AS VARCHAR)" if src_type_c else "'UNKNOWN'"
    dt_expr = f"CAST({quote_ident(dst_type_c)} AS VARCHAR)" if dst_type_c else "'UNKNOWN'"
    source = parquet_source(paths)
    ts_expr = duckdb_timestamp_expression(ts_c)

    # Parse timestamps before ranking. This prevents an int64 nanosecond epoch
    # from being rejected by TRY_CAST(int64 AS TIMESTAMP).
    query = f"""
        WITH parsed AS (
            SELECT
                CAST({quote_ident(src_c)} AS VARCHAR) AS src_id,
                CAST({quote_ident(dst_c)} AS VARCHAR) AS dst_id,
                {ts_expr} AS ts_utc,
                {op_expr} AS operation,
                {st_expr} AS src_type,
                {dt_expr} AS dst_type,
                {uid_expr} AS event_uuid
            FROM read_parquet({source}, union_by_name=true)
        ), ranked AS (
            SELECT
                *,
                ROW_NUMBER() OVER (
                    PARTITION BY CAST(FLOOR(epoch(ts_utc) / 900.0) AS BIGINT)
                    ORDER BY md5(COALESCE(event_uuid, '')), event_uuid
                ) AS sampling_rank
            FROM parsed
            WHERE ts_utc IS NOT NULL
        )
        SELECT src_id, dst_id, ts_utc, operation, src_type, dst_type, event_uuid
        FROM ranked
        WHERE sampling_rank <= {int(MAX_EVENTS_PER_15M)}
    """
    con = duckdb.connect(database=":memory:")
    try:
        sampled = con.execute(query).df()
        if sampled.empty:
            # Small diagnostic sample, not a second full scan.
            raw_examples = con.execute(
                f"SELECT CAST({quote_ident(ts_c)} AS VARCHAR) "
                f"FROM read_parquet({source}, union_by_name=true) "
                f"WHERE {quote_ident(ts_c)} IS NOT NULL LIMIT 5"
            ).fetchall()
            raise RuntimeError(
                f"Timestamp normalization returned zero sample rows for "
                f"{dataset_name} partition {day}. Timestamp column={ts_c!r}, "
                f"Parquet type={schema.get(ts_c)!r}, raw examples={raw_examples}. "
                "For PIDSMaker DARPA provenance data, timestamp_rec is expected "
                "to be Unix-epoch nanoseconds and is now normalized accordingly. "
                "Check the manifest-listed partition if the examples do not look "
                "like epoch timestamps."
            )
    finally:
        con.close()

    sampled["dataset"] = dataset_name
    sampled["partition_date"] = day
    sampled["ts_utc"] = pd.to_datetime(sampled["ts_utc"], utc=True, errors="coerce")
    sampled = sampled.dropna(subset=["ts_utc"])
    sampled["src_id"] = sampled["src_id"].fillna("__MISSING_SRC__").astype(str)
    sampled["dst_id"] = sampled["dst_id"].fillna("__MISSING_DST__").astype(str)
    sampled["operation"] = sampled["operation"].fillna("UNKNOWN").astype(str)
    sampled["src_type"] = sampled["src_type"].fillna("UNKNOWN").astype(str)
    sampled["dst_type"] = sampled["dst_type"].fillna("UNKNOWN").astype(str)
    sampled["event_uuid"] = sampled["event_uuid"].fillna("").astype(str)
    return sampled

SAMPLED = {}
SAMPLE_AUDIT = []
sample_token = stage_start()
for spec in DATASETS:
    name = spec["name"]
    split = SPLITS[name]
    date_split = {}
    for d in split["train_dates"]:
        date_split[d] = "train"
    date_split[split["validation_date"]] = "validation"
    for d in split["test_dates"]:
        date_split[d] = "test"

    day_frames = []
    for day in sorted(date_split):
        paths = DATASET_INFO[name]["date_to_paths"].get(day, [])
        if not paths:
            continue
        day_df = sample_day_files(name, day, paths)
        if day_df.empty:
            continue
        day_df["split"] = date_split[day]
        day_frames.append(day_df)

    if not day_frames:
        raise RuntimeError(f"No events were sampled for {name}.")
    df = pd.concat(day_frames, ignore_index=True)
    df = df.sort_values(["ts_utc", "event_uuid"], kind="mergesort").reset_index(drop=True)

    gt_nodes = GROUND_TRUTH[name]["node_ids"]
    df["y_event_threatrace_endpoint_proxy"] = (
        df["src_id"].isin(gt_nodes) | df["dst_id"].isin(gt_nodes)
    ).astype(np.int8)

    config = DATASET_INFO[name]["config"]
    tz_name = config.get("timezone", "UTC")
    local_ts = df["ts_utc"].dt.tz_convert(tz_name)
    df["ts_local"] = local_ts

    attack_intervals = []
    for item in config.get("attack_to_time_window", []) or []:
        if not isinstance(item, (list, tuple)) or len(item) < 3:
            continue
        start = pd.Timestamp(str(item[1]))
        end = pd.Timestamp(str(item[2]))
        if start.tzinfo is None:
            start = start.tz_localize(tz_name)
        else:
            start = start.tz_convert(tz_name)
        if end.tzinfo is None:
            end = end.tz_localize(tz_name)
        else:
            end = end.tz_convert(tz_name)
        attack_intervals.append((start, end))

    in_window = np.zeros(len(df), dtype=bool)
    for start, end in attack_intervals:
        in_window |= ((local_ts >= start) & (local_ts <= end)).to_numpy()
    df["in_configured_attack_window"] = in_window.astype(np.int8)
    df["y_event_attack_window_proxy"] = (
        df["y_event_threatrace_endpoint_proxy"].astype(bool) & in_window
    ).astype(np.int8)
    df["window_id"] = (df["ts_utc"].astype("int64") // (900 * 10**9)).astype(str)

    SAMPLED[name] = {
        "df": df,
        "attack_intervals": [(str(a), str(b)) for a, b in attack_intervals],
        "timezone": tz_name,
    }
    for split_name in ("train", "validation", "test"):
        sub = df[df["split"] == split_name]
        SAMPLE_AUDIT.append({
            "dataset": name,
            "platform": spec["platform"],
            "split": split_name,
            "events_sampled": len(sub),
            "endpoint_proxy_positive_events": int(sub["y_event_threatrace_endpoint_proxy"].sum()),
            "attack_window_proxy_positive_events": int(sub["y_event_attack_window_proxy"].sum()),
            "unique_15m_windows": int(sub["window_id"].nunique()),
        })
    print(
        f"{name}: sampled={len(df):,} | "
        f"train={int((df.split=='train').sum()):,}, "
        f"val={int((df.split=='validation').sum()):,}, "
        f"test={int((df.split=='test').sum()):,} | "
        f"attack-window events={int(df['y_event_attack_window_proxy'].sum()):,}"
    )

pd.DataFrame(SAMPLE_AUDIT).to_csv(AUDIT_DIR / "sampled_event_summary.csv", index=False)
stage_end("manifest_validation_sampling", sample_token, {
    "total_sampled_events": int(sum(len(x["df"]) for x in SAMPLED.values()))
})

# --------------------------------------------------------------------------------------------------
# 5. Causal feature engineering — strictly historical, no future aggregation
# --------------------------------------------------------------------------------------------------
def add_hashed_one_hot(frame, raw_col, prefix, n_buckets):
    values = frame[raw_col].fillna("UNKNOWN").astype(str)
    hashed = pd.util.hash_pandas_object(values, index=False).to_numpy(dtype=np.uint64)
    bucket = (hashed % np.uint64(n_buckets)).astype(np.int16)
    for i in range(n_buckets):
        frame[f"{prefix}_{i:02d}"] = (bucket == i).astype(np.float32)

NUMERIC_FEATURES = [
    "prior_src_count_log", "prior_dst_count_log", "prior_pair_count_log",
    "prior_minute_count_log", "src_interarrival_log", "hour_sin", "hour_cos"
]
CATEGORICAL_FEATURES = (
    [f"op_{i:02d}" for i in range(16)] +
    [f"src_type_{i:02d}" for i in range(4)] +
    [f"dst_type_{i:02d}" for i in range(4)]
)
FEATURE_COLS = NUMERIC_FEATURES + CATEGORICAL_FEATURES

def build_causal_features(df):
    d = df.copy()
    d = d.sort_values(["ts_utc", "event_uuid"], kind="mergesort").reset_index(drop=True)

    # These are counts of prior sampled observations only; current event excluded.
    d["prior_src_count_log"] = np.log1p(d.groupby("src_id", sort=False).cumcount()).astype(np.float32)
    d["prior_dst_count_log"] = np.log1p(d.groupby("dst_id", sort=False).cumcount()).astype(np.float32)

    pair_key = d["src_id"].astype(str) + "\x1f" + d["dst_id"].astype(str)
    d["prior_pair_count_log"] = np.log1p(pair_key.groupby(pair_key, sort=False).cumcount()).astype(np.float32)

    minute_key = d["ts_utc"].dt.floor("min").astype(str)
    d["prior_minute_count_log"] = np.log1p(minute_key.groupby(minute_key, sort=False).cumcount()).astype(np.float32)

    prev_src_time = d.groupby("src_id", sort=False)["ts_utc"].shift(1)
    interarrival = (d["ts_utc"] - prev_src_time).dt.total_seconds()
    d["src_interarrival_log"] = np.log1p(interarrival.clip(lower=0).fillna(0)).astype(np.float32)

    hour = (
        d["ts_utc"].dt.hour.astype(float) +
        d["ts_utc"].dt.minute.astype(float) / 60.0 +
        d["ts_utc"].dt.second.astype(float) / 3600.0
    )
    d["hour_sin"] = np.sin(2 * np.pi * hour / 24.0).astype(np.float32)
    d["hour_cos"] = np.cos(2 * np.pi * hour / 24.0).astype(np.float32)

    add_hashed_one_hot(d, "operation", "op", 16)
    add_hashed_one_hot(d, "src_type", "src_type", 4)
    add_hashed_one_hot(d, "dst_type", "dst_type", 4)

    X = d[FEATURE_COLS].replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32)
    return d, X

FEATURED = {}
feature_token = stage_start()
for spec in DATASETS:
    name = spec["name"]
    fdf, X = build_causal_features(SAMPLED[name]["df"])
    FEATURED[name] = {"df": fdf, "X": X}
    print(f"{name}: causal feature matrix={X.shape}")
stage_end("causal_feature_engineering", feature_token)

# --------------------------------------------------------------------------------------------------
# 6. Metric helpers and bootstrap intervals
# --------------------------------------------------------------------------------------------------
def safe_metric(fn, y, score):
    try:
        y = np.asarray(y, dtype=int)
        score = np.asarray(score, dtype=float)
        if len(y) == 0 or len(np.unique(y)) < 2:
            return float("nan")
        return float(fn(y, score))
    except Exception:
        return float("nan")

def expected_calibration_error(y, prob, bins=15):
    y = np.asarray(y, dtype=int)
    prob = np.asarray(prob, dtype=float)
    if len(y) == 0:
        return float("nan")
    edges = np.linspace(0, 1, bins + 1)
    ece = 0.0
    for i in range(bins):
        mask = (prob >= edges[i]) & (prob < edges[i + 1] if i < bins - 1 else prob <= edges[i + 1])
        if mask.any():
            ece += mask.mean() * abs(float(y[mask].mean()) - float(prob[mask].mean()))
    return float(ece)

def binary_metrics(y, score, threshold):
    y = np.asarray(y, dtype=int)
    score = np.asarray(score, dtype=float)
    pred = (score >= float(threshold)).astype(int)
    return {
        "n": int(len(y)),
        "positives": int(y.sum()),
        "prevalence": float(y.mean()) if len(y) else float("nan"),
        "average_precision": safe_metric(average_precision_score, y, score),
        "roc_auc": safe_metric(roc_auc_score, y, score),
        "threshold": float(threshold),
        "precision": float(precision_score(y, pred, zero_division=0)) if len(y) else float("nan"),
        "recall": float(recall_score(y, pred, zero_division=0)) if len(y) else float("nan"),
        "f1": float(f1_score(y, pred, zero_division=0)) if len(y) else float("nan"),
        "balanced_accuracy": (
            float(balanced_accuracy_score(y, pred)) if len(np.unique(y)) == 2 else float("nan")
        ),
    }

def aggregate_window(df, scores, label_col):
    tmp = pd.DataFrame({
        "window_id": df["window_id"].astype(str).to_numpy(),
        "score": np.asarray(scores, dtype=float),
        "label": df[label_col].astype(int).to_numpy()
    })
    return tmp.groupby("window_id", as_index=False).agg(
        score=("score", "max"),
        label=("label", "max"),
        event_count=("label", "size")
    )

def aggregate_node(df, scores, gt_nodes):
    tmp = pd.DataFrame({
        "src_id": df["src_id"].astype(str).to_numpy(),
        "dst_id": df["dst_id"].astype(str).to_numpy(),
        "score": np.asarray(scores, dtype=float),
    })
    src = tmp[["src_id", "score"]].rename(columns={"src_id": "node_id"})
    dst = tmp[["dst_id", "score"]].rename(columns={"dst_id": "node_id"})
    nodes = pd.concat([src, dst], ignore_index=True)
    out = nodes.groupby("node_id", as_index=False)["score"].max()
    out["label"] = out["node_id"].isin(gt_nodes).astype(np.int8)
    return out

def bootstrap_window_ap(y, score, n_boot=BOOTSTRAP_REPS, seed=SEED):
    y = np.asarray(y, dtype=int)
    score = np.asarray(score, dtype=float)
    if len(y) < 5 or y.sum() < 2 or y.sum() == len(y):
        return float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    vals = []
    n = len(y)
    for _ in range(n_boot):
        idx = rng.integers(0, n, n)
        if len(np.unique(y[idx])) < 2:
            continue
        vals.append(average_precision_score(y[idx], score[idx]))
    if not vals:
        return float("nan"), float("nan")
    return float(np.quantile(vals, 0.025)), float(np.quantile(vals, 0.975))

# --------------------------------------------------------------------------------------------------
# 7. RQ1 — repeated Isolation Forest baseline at three granularities
# --------------------------------------------------------------------------------------------------
RQ1_ROWS = []
REPEATED_ROWS = []
MODEL_STATE = {}
rq1_token = stage_start()

for spec in DATASETS:
    name = spec["name"]
    df = FEATURED[name]["df"]
    X = FEATURED[name]["X"]
    train_idx = np.where(df["split"].to_numpy() == "train")[0]
    val_idx = np.where(df["split"].to_numpy() == "validation")[0]
    test_idx = np.where(df["split"].to_numpy() == "test")[0]

    if min(len(train_idx), len(val_idx), len(test_idx)) == 0:
        raise RuntimeError(f"{name}: empty train/validation/test feature partition.")

    y_test_event = df.iloc[test_idx]["y_event_threatrace_endpoint_proxy"].to_numpy(dtype=int)
    y_test_attack_event = df.iloc[test_idx]["y_event_attack_window_proxy"].to_numpy(dtype=int)
    y_val_event = df.iloc[val_idx]["y_event_threatrace_endpoint_proxy"].to_numpy(dtype=int)

    models, val_scores_all, test_scores_all, thresholds = [], [], [], []
    for seed_i in range(N_SEEDS):
        model = IsolationForest(
            n_estimators=N_ESTIMATORS,
            max_samples=min(IF_MAX_SAMPLES, len(train_idx)),
            contamination="auto",
            random_state=SEED + seed_i,
            n_jobs=2,
        )
        model.fit(X.iloc[train_idx])
        val_score = -model.score_samples(X.iloc[val_idx])
        test_score = -model.score_samples(X.iloc[test_idx])
        threshold = float(np.quantile(val_score, VALIDATION_TAIL_QUANTILE))

        models.append(model)
        val_scores_all.append(val_score)
        test_scores_all.append(test_score)
        thresholds.append(threshold)

        ev_m = binary_metrics(y_test_event, test_score, threshold)
        ev_m.update({
            "dataset": name, "platform": spec["platform"], "seed": seed_i,
            "granularity": "event_endpoint_proxy",
        })
        REPEATED_ROWS.append(ev_m)

    val_mean = np.mean(np.vstack(val_scores_all), axis=0)
    test_matrix = np.vstack(test_scores_all)
    test_mean = test_matrix.mean(axis=0)
    threshold_mean = float(np.mean(thresholds))

    event_metrics = binary_metrics(y_test_event, test_mean, threshold_mean)
    event_metrics.update({
        "dataset": name, "platform": spec["platform"],
        "granularity": "event_endpoint_proxy",
        "label_definition": "event source OR destination touches a mapped ThreaTrace node",
    })
    RQ1_ROWS.append(event_metrics)

    # Calibrate window- and node-level thresholds at their own aggregation granularity.
    # This avoids applying an event-score threshold to max-aggregated node/window scores.
    val_df = df.iloc[val_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)
    val_win = aggregate_window(val_df, val_mean, "y_event_attack_window_proxy")
    win_threshold = float(np.quantile(val_win["score"], VALIDATION_TAIL_QUANTILE))    win = aggregate_window(test_df, test_mean, "y_event_attack_window_proxy")
    win_metrics = binary_metrics(win["label"], win["score"], win_threshold)
    ci_low, ci_high = bootstrap_window_ap(win["label"], win["score"], seed=SEED)
    win_metrics.update({
        "dataset": name, "platform": spec["platform"],
        "granularity": "15m_attack_window_proxy",
        "label_definition": "at least one sampled event touches a ThreaTrace node inside a configured attack interval",
        "window_ap_bootstrap_95_low": ci_low,
        "window_ap_bootstrap_95_high": ci_high,
    })
    RQ1_ROWS.append(win_metrics)

    val_node = aggregate_node(val_df, val_mean, GROUND_TRUTH[name]["node_ids"])
    node_threshold = float(np.quantile(val_node["score"], VALIDATION_TAIL_QUANTILE))
    node = aggregate_node(test_df, test_mean, GROUND_TRUTH[name]["node_ids"])
    node_metrics = binary_metrics(node["label"], node["score"], node_threshold)
    node_metrics.update({
        "dataset": name, "platform": spec["platform"],
        "granularity": "observed_test_node",
        "label_definition": "node UUID appears in ThreaTrace; only nodes observed in sampled test events",
    })
    RQ1_ROWS.append(node_metrics)

    MODEL_STATE[name] = {
        "models": models,
        "thresholds": thresholds,
        "window_threshold": win_threshold,
        "node_threshold": node_threshold,
        "test_scores": test_matrix,
        "test_score_mean": test_mean,
        "val_scores": np.vstack(val_scores_all),
        "train_idx": train_idx,
        "val_idx": val_idx,
        "test_idx": test_idx,
        "node_test": node,
        "window_test": win,
    }
    joblib.dump(
        {"models": models, "thresholds": thresholds, "feature_cols": FEATURE_COLS},
        MODEL_DIR / f"{name.lower()}_isolation_forest_ensemble.joblib"
    )
    print(
        f"RQ1 {name}: event AP={event_metrics['average_precision']:.4f}, "
        f"AUC={event_metrics['roc_auc']:.4f}, n={event_metrics['n']:,}, "
        f"positives={event_metrics['positives']:,}; "
        f"window AP={win_metrics['average_precision']:.4f}, "
        f"window positives={win_metrics['positives']:,}; "
        f"node AP={node_metrics['average_precision']:.4f}, "
        f"node positives={node_metrics['positives']:,}"
    )

pd.DataFrame(RQ1_ROWS).to_csv(OUTPUT_DIR / "RQ1_three_granularity_detection.csv", index=False)
pd.DataFrame(REPEATED_ROWS).to_csv(OUTPUT_DIR / "RQ1_repeated_model_metrics.csv", index=False)
stage_end("RQ1_detection", rq1_token)

# --------------------------------------------------------------------------------------------------
# 8. RQ2 — missing-event robustness (recompute causal features after event deletion)
# --------------------------------------------------------------------------------------------------
FAULT_ROBUSTNESS_ROWS = []
fault_token = stage_start()

for spec in DATASETS:
    name = spec["name"]
    full_df = FEATURED[name]["df"]
    model = MODEL_STATE[name]["models"][0]
    threshold = MODEL_STATE[name]["thresholds"][0]
    trainval_df = full_df[full_df["split"].isin(["train", "validation"])].copy()
    test_df = full_df[full_df["split"] == "test"].copy()

    for drop_rate in FAULT_DROP_RATES:
        if drop_rate == 0:
            retained = test_df.copy()
        else:
            retained = test_df.sample(
                frac=(1.0 - drop_rate),
                random_state=SEED + int(drop_rate * 1000),
            )
        degraded = pd.concat([trainval_df, retained], ignore_index=True)
        degraded_feature_df, degraded_X = build_causal_features(degraded)
        degraded_test_mask = degraded_feature_df["split"].to_numpy() == "test"
        X_test_degraded = degraded_X.loc[degraded_test_mask]
        scored_df = degraded_feature_df.loc[degraded_test_mask].reset_index(drop=True)

        if len(scored_df) == 0:
            continue
        score = -model.score_samples(X_test_degraded)
        y_event = scored_df["y_event_threatrace_endpoint_proxy"].to_numpy(dtype=int)
        y_attack = scored_df["y_event_attack_window_proxy"].to_numpy(dtype=int)

        m = binary_metrics(y_event, score, threshold)
        m.update({
            "dataset": name, "platform": spec["platform"],
            "event_drop_rate": float(drop_rate),
            "retained_test_events": int(len(scored_df)),
            "observed_event_fraction": float(len(scored_df) / max(1, len(test_df))),
            "attack_window_proxy_positives_retained": int(y_attack.sum()),
            "evaluation_label": "ThreaTrace endpoint proxy; not exact event truth",
        })
        FAULT_ROBUSTNESS_ROWS.append(m)

pd.DataFrame(FAULT_ROBUSTNESS_ROWS).to_csv(
    OUTPUT_DIR / "RQ2_missing_event_robustness.csv", index=False
)
stage_end("RQ2_missing_event_recomputation", fault_token)

# --------------------------------------------------------------------------------------------------
# 9. RQ2 — simulated observability-fault diagnosis (explicitly simulation-only)
# --------------------------------------------------------------------------------------------------
def generate_observability_episodes(n_per_mode, seed):
    rng = np.random.default_rng(seed)
    modes = ["healthy", "random_loss", "burst_loss", "ingest_delay", "clock_skew", "queue_pressure", "mixed_fault"]
    rows = []
    for mode in modes:
        for _ in range(n_per_mode):
            if mode == "healthy":
                drop = rng.beta(1.2, 90) * 0.06
                gap = rng.poisson(0.3)
                coverage = np.clip(1 - drop + rng.normal(0, 0.01), 0, 1)
                lag = rng.lognormal(np.log(35), 0.35)
                queue = rng.poisson(2)
                skew = rng.normal(0, 7)
                jitter = rng.lognormal(np.log(8), 0.3)
                interval_cv = abs(rng.normal(0.08, 0.03))
            elif mode == "random_loss":
                drop = rng.uniform(0.10, 0.65)
                gap = rng.poisson(5 + drop * 20)
                coverage = np.clip(1 - drop + rng.normal(0, 0.04), 0, 1)
                lag = rng.lognormal(np.log(55 + drop * 250), 0.45)
                queue = rng.poisson(3 + drop * 10)
                skew = rng.normal(0, 20)
                jitter = rng.lognormal(np.log(15 + drop * 40), 0.5)
                interval_cv = abs(rng.normal(0.15 + drop * 0.3, 0.08))
            elif mode == "burst_loss":
                drop = rng.uniform(0.08, 0.60)
                gap = rng.poisson(10 + drop * 35)
                coverage = np.clip(1 - drop + rng.normal(0, 0.08), 0, 1)
                lag = rng.lognormal(np.log(80 + drop * 350), 0.55)
                queue = rng.poisson(5 + drop * 12)
                skew = rng.normal(0, 25)
                jitter = rng.lognormal(np.log(25 + drop * 65), 0.65)
                interval_cv = abs(rng.normal(0.35 + drop * 0.5, 0.12))
            elif mode == "ingest_delay":
                drop = rng.beta(1.2, 30) * 0.25
                gap = rng.poisson(1.2)
                coverage = np.clip(1 - drop + rng.normal(0, 0.02), 0, 1)
                lag = rng.lognormal(np.log(500), 0.65)
                queue = rng.poisson(12)
                skew = rng.normal(0, 30)
                jitter = rng.lognormal(np.log(110), 0.65)
                interval_cv = abs(rng.normal(0.2, 0.08))
            elif mode == "clock_skew":
                drop = rng.beta(1.2, 80) * 0.08
                gap = rng.poisson(0.7)
                coverage = np.clip(1 - drop + rng.normal(0, 0.02), 0, 1)
                lag = rng.lognormal(np.log(45), 0.4)
                queue = rng.poisson(3)
                skew = rng.normal(0, 1600)
                jitter = rng.lognormal(np.log(12), 0.4)
                interval_cv = abs(rng.normal(0.12, 0.04))
            elif mode == "queue_pressure":
                drop = rng.uniform(0.0, 0.20)
                gap = rng.poisson(2 + drop * 10)
                coverage = np.clip(1 - drop + rng.normal(0, 0.03), 0, 1)
                lag = rng.lognormal(np.log(450), 0.6)
                queue = rng.poisson(35)
                skew = rng.normal(0, 50)
                jitter = rng.lognormal(np.log(150), 0.6)
                interval_cv = abs(rng.normal(0.3, 0.1))
            else:
                drop = rng.uniform(0.08, 0.65)
                gap = rng.poisson(8 + drop * 20)
                coverage = np.clip(1 - drop + rng.normal(0, 0.08), 0, 1)
                lag = rng.lognormal(np.log(350), 0.8)
                queue = rng.poisson(18)
                skew = rng.normal(0, 900)
                jitter = rng.lognormal(np.log(100), 0.8)
                interval_cv = abs(rng.normal(0.4, 0.16))

            rows.append({
                "heartbeat_miss_rate": float(np.clip(drop + rng.normal(0, 0.015), 0, 1)),
                "sequence_gap_probe": float(max(0, gap)),
                "coverage_probe": float(np.clip(coverage, 0, 1)),
                "log_ingest_lag_p95_ms": float(max(0, lag)),
                "log_queue_depth_probe": float(max(0, queue)),
                "log_clock_skew_probe_ms": float(skew),
                "log_arrival_jitter_ms": float(max(0, jitter)),
                "heartbeat_interval_cv": float(max(0, interval_cv)),
                "fault_mode_for_audit_only": mode,
                "is_fault": int(mode != "healthy"),
            })
    return pd.DataFrame(rows)

telemetry_token = stage_start()
telemetry_train = generate_observability_episodes(900, SEED + 101)
telemetry_test = generate_observability_episodes(300, SEED + 202)
TELEMETRY_FEATURES = [
    "heartbeat_miss_rate", "sequence_gap_probe", "coverage_probe",
    "log_ingest_lag_p95_ms", "log_queue_depth_probe",
    "log_clock_skew_probe_ms", "log_arrival_jitter_ms", "heartbeat_interval_cv"
]
Xtr_tel = telemetry_train[TELEMETRY_FEATURES].astype(float)
ytr_tel = telemetry_train["is_fault"].astype(int)
Xte_tel = telemetry_test[TELEMETRY_FEATURES].astype(float)
yte_tel = telemetry_test["is_fault"].astype(int)

base_tel = RandomForestClassifier(
    n_estimators=160, min_samples_leaf=3, class_weight="balanced",
    random_state=SEED, n_jobs=2
)
try:
    tel_model = CalibratedClassifierCV(estimator=base_tel, method="sigmoid", cv=3)
except TypeError:
    tel_model = CalibratedClassifierCV(base_estimator=base_tel, method="sigmoid", cv=3)
tel_model.fit(Xtr_tel, ytr_tel)
p_fault = tel_model.predict_proba(Xte_tel)[:, 1]
tel_metrics = binary_metrics(yte_tel, p_fault, 0.5)
tel_metrics.update({
    "dataset_scope": "synthetic observability telemetry",
    "training_episodes": int(len(telemetry_train)),
    "test_episodes": int(len(telemetry_test)),
    "brier_score": float(brier_score_loss(yte_tel, p_fault)),
    "ece_15_bins": expected_calibration_error(yte_tel, p_fault, 15),
    "experimental_status": "simulation-only; same generator family, independent random episodes",
})
pd.DataFrame([tel_metrics]).to_csv(OUTPUT_DIR / "RQ2_simulated_observability_fault_diagnosis.csv", index=False)
telemetry_test.assign(predicted_fault_probability=p_fault).to_csv(
    AUDIT_DIR / "RQ2_simulated_observability_test_predictions.csv", index=False
)
joblib.dump(tel_model, MODEL_DIR / "simulated_observability_fault_classifier.joblib")
print(
    "RQ2 simulated telemetry classifier: "
    f"AP={tel_metrics['average_precision']:.4f}, AUC={tel_metrics['roc_auc']:.4f}, "
    f"Brier={tel_metrics['brier_score']:.4f} (simulation-only)"
)
stage_end("RQ2_simulated_fault_diagnosis", telemetry_token)

# --------------------------------------------------------------------------------------------------
# 10. RQ3 — ensemble uncertainty and risk/coverage
# --------------------------------------------------------------------------------------------------
risk_coverage_rows = []  # FIX: MUST BE A LIST because the loop below uses .append()
RQ3_SUMMARY = []
risk_token = stage_start()

for spec in DATASETS:
    name = spec["name"]
    df = FEATURED[name]["df"]
    test_idx = MODEL_STATE[name]["test_idx"]
    y = df.iloc[test_idx]["y_event_threatrace_endpoint_proxy"].to_numpy(dtype=int)
    scores = MODEL_STATE[name]["test_scores"]
    thresholds = np.asarray(MODEL_STATE[name]["thresholds"], dtype=float)
    mean_score = scores.mean(axis=0)
    mean_threshold = float(thresholds.mean())
    uncertainty = scores.std(axis=0)
    confidence = np.abs(mean_score - mean_threshold) / (uncertainty + 1e-6)
    base_prediction = (mean_score >= mean_threshold).astype(int)

    for coverage in [1.00, 0.90, 0.80, 0.70, 0.60, 0.50, 0.40]:
        keep_n = max(1, int(np.ceil(len(y) * coverage)))
        idx = np.argsort(-confidence)[:keep_n]
        yy = y[idx]
        pred = base_prediction[idx]
        risk = float(np.mean(pred != yy))
        risk_coverage_rows.append({
            "dataset": name,
            "platform": spec["platform"],
            "requested_coverage": float(coverage),
            "realized_coverage": float(keep_n / max(1, len(y))),
            "retained_events": int(keep_n),
            "risk_error_rate": risk,
            "selective_precision": float(precision_score(yy, pred, zero_division=0)),
            "selective_recall": float(recall_score(yy, pred, zero_division=0)),
            "selective_f1": float(f1_score(yy, pred, zero_division=0)),
            "mean_ensemble_uncertainty": float(uncertainty[idx].mean()),
            "positives_retained": int(yy.sum()),
        })

    RQ3_SUMMARY.append({
        "dataset": name,
        "platform": spec["platform"],
        "test_events": len(y),
        "positives": int(y.sum()),
        "mean_ensemble_score": float(mean_score.mean()),
        "mean_ensemble_uncertainty": float(uncertainty.mean()),
        "ensemble_threshold": mean_threshold,
        "abstention_definition": "retain highest normalized distance from validation threshold divided by ensemble score standard deviation",
    })

pd.DataFrame(risk_coverage_rows).to_csv(OUTPUT_DIR / "RQ3_risk_coverage.csv", index=False)
pd.DataFrame(RQ3_SUMMARY).to_csv(OUTPUT_DIR / "RQ3_ensemble_uncertainty_summary.csv", index=False)
stage_end("RQ3_risk_coverage", risk_token)

# --------------------------------------------------------------------------------------------------
# 11. RQ4 — EIG-guided evidence acquisition
# --------------------------------------------------------------------------------------------------
def node_operation_rows(df, event_scores=None, event_indices=None):
    if event_indices is None:
        event_indices = np.arange(len(df))
    sub = df.iloc[event_indices].copy().reset_index(drop=True)
    if event_scores is not None:
        sub["event_anomaly_score"] = np.asarray(event_scores, dtype=float)
    else:
        sub["event_anomaly_score"] = 0.0
    src = pd.DataFrame({
        "node_id": sub["src_id"].astype(str),
        "operation": sub["operation"].astype(str),
        "event_uuid": sub["event_uuid"].astype(str),
        "event_anomaly_score": sub["event_anomaly_score"].astype(float),
        "window_id": sub["window_id"].astype(str),
    })
    dst = pd.DataFrame({
        "node_id": sub["dst_id"].astype(str),
        "operation": sub["operation"].astype(str),
        "event_uuid": sub["event_uuid"].astype(str),
        "event_anomaly_score": sub["event_anomaly_score"].astype(float),
        "window_id": sub["window_id"].astype(str),
    })
    return pd.concat([src, dst], ignore_index=True)

def binary_entropy(p):
    p = float(np.clip(p, 1e-8, 1 - 1e-8))
    return float(-(p * np.log2(p) + (1 - p) * np.log2(1 - p)))

def sigmoid_scalar(x):
    return float(1.0 / (1.0 + np.exp(-np.clip(x, -30, 30))))

def update_posterior(prior, op_counts, p_op_atypical, p_op_typical):
    logit = math.log(np.clip(prior, 1e-8, 1-1e-8) / np.clip(1-prior, 1e-8, 1))
    for op, count in op_counts.items():
        if op in p_op_atypical and op in p_op_typical:
            logit += float(count) * math.log(
                max(1e-8, p_op_atypical[op]) / max(1e-8, p_op_typical[op])
            )
    return sigmoid_scalar(logit)

def expected_information_gain(prior, p_op_atypical, p_op_typical):
    h_before = binary_entropy(prior)
    expected_after = 0.0
    for op in p_op_atypical:
        p_o = prior * p_op_atypical[op] + (1 - prior) * p_op_typical[op]
        if p_o <= 0:
            continue
        posterior = prior * p_op_atypical[op] / p_o
        expected_after += p_o * binary_entropy(posterior)
    return max(0.0, float(h_before - expected_after))

def stable_hidden_mask(event_uuid, node_id):
    raw = (str(event_uuid) + "|" + str(node_id)).encode("utf-8", errors="ignore")
    value = int(hashlib.md5(raw).hexdigest()[:8], 16)
    return (value % 5) == 0  # 20% hidden evidence per node-event observation

RQ4_EIG_ROWS = []
RQ4_RANDOM_ROWS = []
eig_token = stage_start()

for spec in DATASETS:
    name = spec["name"]
    full_df = FEATURED[name]["df"]
    state = MODEL_STATE[name]
    train_idx = state["train_idx"]
    test_idx = state["test_idx"]
    train_scores = -state["models"][0].score_samples(FEATURED[name]["X"].iloc[train_idx])
    test_scores = state["test_score_mean"]

    train_events = full_df.iloc[train_idx].copy()
    train_events["training_score"] = train_scores
    train_node_rows = node_operation_rows(train_events, event_scores=train_scores)
    node_train_score = train_node_rows.groupby("node_id")["event_anomaly_score"].max()
    if len(node_train_score) < 10:
        continue
    atypical_cut = float(node_train_score.quantile(0.90))
    atypical_nodes = set(node_train_score[node_train_score >= atypical_cut].index.astype(str))
    train_node_rows["pseudo_class"] = train_node_rows["node_id"].isin(atypical_nodes).astype(int)

    # Class-conditional operation probabilities with Laplace smoothing.
    operations = sorted(set(train_node_rows["operation"].astype(str).tolist()))
    if not operations:
        continue
    count_a = defaultdict(float)
    count_t = defaultdict(float)
    total_a = 0.0
    total_t = 0.0
    for row in train_node_rows.itertuples(index=False):
        op = str(row.operation)
        if int(row.pseudo_class) == 1:
            count_a[op] += 1.0
            total_a += 1.0
        else:
            count_t[op] += 1.0
            total_t += 1.0
    vocab = sorted(set(operations) | {"__UNKNOWN__"})
    alpha = 1.0
    denom_a = total_a + alpha * len(vocab)
    denom_t = total_t + alpha * len(vocab)
    pA = {op: (count_a[op] + alpha) / denom_a for op in vocab}
    pT = {op: (count_t[op] + alpha) / denom_t for op in vocab}

    train_score_center = float(node_train_score.median())
    train_score_scale = float(node_train_score.std() + 1e-6)

    test_df = full_df.iloc[test_idx].copy().reset_index(drop=True)
    test_pairs = node_operation_rows(test_df, event_scores=test_scores)
    test_node_score = test_pairs.groupby("node_id")["event_anomaly_score"].max()
    gt_nodes = GROUND_TRUTH[name]["node_ids"]

    # Split available test observations into visible context and a hidden buffer.
    test_pairs["is_hidden"] = [
        stable_hidden_mask(e, n)
        for e, n in zip(test_pairs["event_uuid"], test_pairs["node_id"])
    ]
    visible = test_pairs[~test_pairs["is_hidden"]]
    hidden = test_pairs[test_pairs["is_hidden"]]

    candidate_rows = []
    for node_id, group in test_pairs.groupby("node_id", sort=False):
        hidden_group = group[group["is_hidden"]]
        if hidden_group.empty:
            continue
        visible_group = group[~group["is_hidden"]]
        visible_counts = visible_group["operation"].astype(str).value_counts().to_dict()
        score = float(test_node_score.get(node_id, train_score_center))
        base_prior = np.clip(
            0.10 + 0.80 * sigmoid_scalar((score - atypical_cut) / train_score_scale),
            0.01, 0.99
        )
        posterior = update_posterior(base_prior, visible_counts, pA, pT)
        eig = expected_information_gain(posterior, pA, pT)
        first_hidden_op = str(hidden_group.iloc[0]["operation"])
        posterior_after = update_posterior(posterior, {first_hidden_op: 1}, pA, pT)
        realized_entropy_reduction = binary_entropy(posterior) - binary_entropy(posterior_after)
        candidate_rows.append({
            "node_id": str(node_id),
            "node_anomaly_score": score,
            "posterior_pseudo_atypicality": posterior,
            "eig_bits": eig,
            "visible_observations": int(len(visible_group)),
            "hidden_observations": int(len(hidden_group)),
            "one_hidden_operation": first_hidden_op,
            "realized_pseudo_entropy_reduction_bits": float(realized_entropy_reduction),
            "threatrace_node_label_for_posthoc_audit": int(str(node_id) in gt_nodes),
        })

    candidates = pd.DataFrame(candidate_rows)
    if candidates.empty:
        continue
    candidates.to_csv(AUDIT_DIR / f"RQ4_{name.lower()}_candidate_eig_scores.csv", index=False)

    rng = np.random.default_rng(SEED)
    candidate_ids = candidates["node_id"].tolist()
    candidate_labels = candidates["threatrace_node_label_for_posthoc_audit"].to_numpy(dtype=int)

    for k in EIG_BUDGETS:
        k_eff = min(k, len(candidates))
        for policy, ranking in [
            ("EIG", candidates.sort_values("eig_bits", ascending=False)),
            ("anomaly_only", candidates.sort_values("node_anomaly_score", ascending=False)),
        ]:
            selected = ranking.head(k_eff)
            hit = int(selected["threatrace_node_label_for_posthoc_audit"].sum())
            RQ4_EIG_ROWS.append({
                "dataset": name, "platform": spec["platform"], "policy": policy,
                "query_budget": int(k_eff), "candidate_nodes": int(len(candidates)),
                "known_threatrace_nodes_queried": hit,
                "precision_at_k_proxy": float(hit / max(1, k_eff)),
                "candidate_recall_proxy": float(hit / max(1, int(candidates["threatrace_node_label_for_posthoc_audit"].sum()))),
                "mean_eig_bits_selected": float(selected["eig_bits"].mean()),
                "mean_realized_entropy_reduction_bits": float(selected["realized_pseudo_entropy_reduction_bits"].mean()),
                "target_semantics": "ThreaTrace node hit rate is post-hoc proxy audit; pseudo-class is behavioural atypicality",
            })

        for rep in range(RANDOM_QUERY_REPS):
            perm = rng.permutation(len(candidates))[:k_eff]
            selected = candidates.iloc[perm]
            hit = int(selected["threatrace_node_label_for_posthoc_audit"].sum())
            RQ4_RANDOM_ROWS.append({
                "dataset": name, "platform": spec["platform"],
                "query_budget": int(k_eff), "repeat": rep,
                "known_threatrace_nodes_queried": hit,
                "precision_at_k_proxy": float(hit / max(1, k_eff)),
                "candidate_recall_proxy": float(hit / max(1, int(candidates["threatrace_node_label_for_posthoc_audit"].sum()))),
                "mean_eig_bits_selected": float(selected["eig_bits"].mean()),
                "target_semantics": "random baseline; ThreaTrace post-hoc proxy audit",
            })

pd.DataFrame(RQ4_EIG_ROWS).to_csv(OUTPUT_DIR / "RQ4_EIG_anomaly_comparison.csv", index=False)
pd.DataFrame(RQ4_RANDOM_ROWS).to_csv(OUTPUT_DIR / "RQ4_random_query_repetitions.csv", index=False)
stage_end("RQ4_EIG_evidence_acquisition", eig_token)

# --------------------------------------------------------------------------------------------------
# 12. RQ5 — leave-one-dataset-out cross-domain transfer
# --------------------------------------------------------------------------------------------------
RQ5_ROWS = []
cross_token = stage_start()
for target_spec in DATASETS:
    target_name = target_spec["name"]
    source_specs = [s for s in DATASETS if s["name"] != target_name]

    X_source_train = []
    X_source_val = []
    for src_spec in source_specs:
        src_name = src_spec["name"]
        src_df = FEATURED[src_name]["df"]
        src_X = FEATURED[src_name]["X"]
        tr_idx = MODEL_STATE[src_name]["train_idx"]
        va_idx = MODEL_STATE[src_name]["val_idx"]

        # Cap each source split for predictable CPU/RAM use, preserving a fixed random sample.
        if len(tr_idx) > 50000:
            rng = np.random.default_rng(SEED + len(src_name))
            tr_idx = np.sort(rng.choice(tr_idx, 50000, replace=False))
        if len(va_idx) > 20000:
            rng = np.random.default_rng(SEED + len(src_name) + 1)
            va_idx = np.sort(rng.choice(va_idx, 20000, replace=False))
        X_source_train.append(src_X.iloc[tr_idx])
        X_source_val.append(src_X.iloc[va_idx])

    Xtr = pd.concat(X_source_train, ignore_index=True)
    Xval = pd.concat(X_source_val, ignore_index=True)
    target_df = FEATURED[target_name]["df"]
    target_X = FEATURED[target_name]["X"]
    target_test_idx = MODEL_STATE[target_name]["test_idx"]

    cross_model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        max_samples=min(IF_MAX_SAMPLES, len(Xtr)),
        contamination="auto",
        random_state=SEED + 999,
        n_jobs=2,
    )
    cross_model.fit(Xtr)
    source_val_scores = -cross_model.score_samples(Xval)
    cross_threshold = float(np.quantile(source_val_scores, VALIDATION_TAIL_QUANTILE))
    target_test_scores = -cross_model.score_samples(target_X.iloc[target_test_idx])
    target_y = target_df.iloc[target_test_idx]["y_event_threatrace_endpoint_proxy"].to_numpy(dtype=int)
    m = binary_metrics(target_y, target_test_scores, cross_threshold)
    m.update({
        "target_dataset": target_name,
        "target_platform": target_spec["platform"],
        "source_datasets": ";".join(s["name"] for s in source_specs),
        "source_train_events": int(len(Xtr)),
        "source_validation_events": int(len(Xval)),
        "target_test_events": int(len(target_y)),
        "threshold_source": "99th percentile of pooled source validation anomaly scores",
        "label_definition": "target ThreaTrace endpoint proxy; cross-domain label completeness is not guaranteed",
    })
    RQ5_ROWS.append(m)
    joblib.dump(cross_model, MODEL_DIR / f"leave_one_out_target_{target_name.lower()}.joblib")
    print(f"RQ5 held out {target_name}: AP={m['average_precision']:.4f}, AUC={m['roc_auc']:.4f}")

pd.DataFrame(RQ5_ROWS).to_csv(OUTPUT_DIR / "RQ5_leave_one_dataset_out.csv", index=False)
stage_end("RQ5_cross_domain_transfer", cross_token)

# --------------------------------------------------------------------------------------------------
# 13. RQ6 — end-to-end resource profile and experiment metadata
# --------------------------------------------------------------------------------------------------
total_elapsed = time.perf_counter() - PIPELINE_START
resource_row = {
    "pipeline": "NEXUS_V2",
    "total_wall_seconds": round(total_elapsed, 3),
    "total_wall_minutes": round(total_elapsed / 60, 3),
    "rss_gb_at_end": round(rss_gb(), 4),
    "cpu_count_logical": os.cpu_count(),
    "platform": platform.platform(),
    "python": sys.version.split()[0],
    "numpy": np.__version__,
    "pandas": pd.__version__,
    "duckdb": duckdb.__version__,
    "sample_cap_per_15m_window": MAX_EVENTS_PER_15M,
    "isolation_forest_estimators": N_ESTIMATORS,
    "repeat_seeds": N_SEEDS,
    "output_dir": str(OUTPUT_DIR),
}
RESOURCE_ROWS.append(resource_row)
pd.DataFrame(RESOURCE_ROWS).to_csv(OUTPUT_DIR / "RQ6_end_to_end_resource_profile.csv", index=False)
pd.DataFrame(STAGE_TIMES).to_csv(OUTPUT_DIR / "RQ6_stage_timing.csv", index=False)

# --------------------------------------------------------------------------------------------------
# 14. Figures — each is saved and shown inline
# --------------------------------------------------------------------------------------------------
def save_plot(path):
    plt.tight_layout()
    plt.savefig(path, dpi=180, bbox_inches="tight")
    plt.show()
    plt.close()

rq1_df = pd.DataFrame(RQ1_ROWS)
event_plot = rq1_df[rq1_df["granularity"] == "event_endpoint_proxy"].copy()
if not event_plot.empty:
    plt.figure(figsize=(9, 5))
    plt.bar(event_plot["dataset"], event_plot["average_precision"])
    plt.ylabel("Average precision")
    plt.title("NEXUS RQ1 — event endpoint-proxy ranking")
    plt.xticks(rotation=15)
    save_plot(FIG_DIR / "RQ1_event_average_precision.png")

win_plot = rq1_df[rq1_df["granularity"] == "15m_attack_window_proxy"].copy()
if not win_plot.empty:
    plt.figure(figsize=(9, 5))
    plt.bar(win_plot["dataset"], win_plot["average_precision"])
    plt.ylabel("Average precision")
    plt.title("NEXUS RQ1 — 15-minute attack-window proxy ranking")
    plt.xticks(rotation=15)
    save_plot(FIG_DIR / "RQ1_window_average_precision.png")

rob_df = pd.DataFrame(FAULT_ROBUSTNESS_ROWS)
if not rob_df.empty:
    plt.figure(figsize=(9, 5))
    for name, group in rob_df.groupby("dataset"):
        group = group.sort_values("event_drop_rate")
        plt.plot(group["event_drop_rate"] * 100, group["average_precision"], marker="o", label=name)
    plt.xlabel("Injected event loss (%)")
    plt.ylabel("Average precision")
    plt.title("NEXUS RQ2 — event-loss robustness")
    plt.legend()
    save_plot(FIG_DIR / "RQ2_missing_event_robustness.png")

rc_df = pd.DataFrame(risk_coverage_rows)
if not rc_df.empty:
    plt.figure(figsize=(9, 5))
    for name, group in rc_df.groupby("dataset"):
        group = group.sort_values("realized_coverage")
        plt.plot(group["realized_coverage"] * 100, group["risk_error_rate"], marker="o", label=name)
    plt.xlabel("Coverage (%)")
    plt.ylabel("Selective error rate")
    plt.title("NEXUS RQ3 — risk/coverage")
    plt.legend()
    save_plot(FIG_DIR / "RQ3_risk_coverage.png")

eig_df = pd.DataFrame(RQ4_EIG_ROWS)
if not eig_df.empty:
    subset = eig_df[eig_df["query_budget"] == eig_df["query_budget"].min()]
    plt.figure(figsize=(10, 5))
    for policy, group in subset.groupby("policy"):
        plt.plot(group["dataset"], group["precision_at_k_proxy"], marker="o", label=policy)
    plt.ylabel("Precision@K proxy")
    plt.title("NEXUS RQ4 — evidence query policy comparison")
    plt.legend()
    plt.xticks(rotation=15)
    save_plot(FIG_DIR / "RQ4_query_policy_precision_proxy.png")

# --------------------------------------------------------------------------------------------------
# 15. Audits, summary and reproducibility manifest
# --------------------------------------------------------------------------------------------------
for name in DATASET_INFO:
    # Record the exact selected date lists, timezone, attack windows and label provenance.
    audit = {
        "dataset": name,
        "platform": DATASET_INFO[name]["platform"],
        "split": SPLITS[name],
        "timezone": SAMPLED[name]["timezone"],
        "attack_intervals_local": SAMPLED[name]["attack_intervals"],
        "threatrace_source": GROUND_TRUTH[name]["source"],
        "threatrace_uuid_count": len(GROUND_TRUTH[name]["uuids"]),
        "mapped_node_count": len(GROUND_TRUTH[name]["node_ids"]),
        "mapped_node_counts_by_table": GROUND_TRUTH[name]["by_table"],
        "sampled_events": int(len(SAMPLED[name]["df"])),
        "sample_cap_per_15m": MAX_EVENTS_PER_15M,
        "features": FEATURE_COLS,
    }
    (AUDIT_DIR / f"{name.lower()}_dataset_audit.json").write_text(
        json.dumps(audit, indent=2, default=str), encoding="utf-8"
    )

# Refresh the wall-clock value after model evaluation and plotting have completed.
total_elapsed = time.perf_counter() - PIPELINE_START
RESOURCE_ROWS[0].update({
    "total_wall_seconds": round(total_elapsed, 3),
    "total_wall_minutes": round(total_elapsed / 60, 3),
    "rss_gb_at_end": round(rss_gb(), 4),
})
pd.DataFrame(RESOURCE_ROWS).to_csv(OUTPUT_DIR / "RQ6_end_to_end_resource_profile.csv", index=False)
pd.DataFrame(STAGE_TIMES).to_csv(OUTPUT_DIR / "RQ6_stage_timing.csv", index=False)

summary = [
    "# NEXUS V2 — Three-platform provenance research run",
    "",
    f"- Run timestamp: `{RUN_STAMP}`",
    f"- Python: `{sys.version.split()[0]}`",
    f"- pandas: `{pd.__version__}` | NumPy: `{np.__version__}` | DuckDB: `{duckdb.__version__}`",
    f"- Total wall time: **{total_elapsed/60:.2f} minutes**",
    f"- Final RSS: **{rss_gb():.2f} GB**",
    "",
    "## Datasets and splits",
]
for spec in DATASETS:
    name = spec["name"]
    sp = SPLITS[name]
    ndf = FEATURED[name]["df"]
    summary.append(
        f"- **{name} ({spec['platform']})**: train `{sp['train_dates']}`, "
        f"validation `{sp['validation_date']}`, test `{sp['test_dates']}`; "
        f"{len(ndf):,} sampled events; {len(GROUND_TRUTH[name]['node_ids']):,} mapped ThreaTrace nodes."
    )

summary += [
    "",
    "## Research integrity and interpretation",
    "",
    "1. **ThreaTrace ground truth is node-level.** Event labels are derived by checking whether either endpoint maps to a ThreaTrace node. These are endpoint-proxy labels, not official event-level labels.",
    "2. **Attack-window labels are derived proxies.** A sampled event is positive only when an endpoint touches a mapped ThreaTrace node and the event timestamp lies inside a configured attack interval. Window labels aggregate these event proxies.",
    "3. **Unlabelled nodes are not proven benign.** ThreaTrace is incomplete node ground truth; apparent false positives may be unlabelled attack activity.",
    "4. **Causal features are computed over sampled events only.** They use preceding sampled observations; the 15-minute sampling cap means event counts are not full-telemetry counts.",
    "5. **RQ2 observability-fault diagnosis is synthetic.** Independent random episodes are generated from the same family of simulated fault distributions. It is not validation against real collector failures.",
    "6. **RQ4 EIG is behavioural information gain.** The latent class is a pseudo-label for historical atypicality learned from the training-period anomaly-score tail. It is not attack probability. ThreaTrace hit rates are reported only as post-ranking audit proxies.",
    "7. **RQ5 cross-domain transfer confounds platform and dataset.** Different collection systems, hosts, workloads, and campaigns vary alongside operating-system family; this does not isolate a causal OS effect.",
    "8. **This is not an official PIDSMaker baseline reproduction.** It is a custom lightweight sampling, feature, and Isolation Forest pipeline using PIDSMaker datasets/configuration/labels.",
    "9. **Sparse positive windows make window-level metrics unstable.** Always inspect denominators, positive counts, and bootstrap intervals before drawing conclusions.",
    "",
    "## Output files",
    "",
    "- `RQ1_three_granularity_detection.csv`",
    "- `RQ1_repeated_model_metrics.csv`",
    "- `RQ2_missing_event_robustness.csv`",
    "- `RQ2_simulated_observability_fault_diagnosis.csv`",
    "- `RQ3_risk_coverage.csv`",
    "- `RQ3_ensemble_uncertainty_summary.csv`",
    "- `RQ4_EIG_anomaly_comparison.csv`",
    "- `RQ4_random_query_repetitions.csv`",
    "- `RQ5_leave_one_dataset_out.csv`",
    "- `RQ6_end_to_end_resource_profile.csv`",
    "- `RQ6_stage_timing.csv`",
    "- `audits/`, `models/`, and `figures/`",
]
(OUTPUT_DIR / "research_run_summary.md").write_text("\n".join(summary), encoding="utf-8")

run_config = {
    "pipeline": "NEXUS_V2",
    "seed": SEED,
    "datasets": DATASETS,
    "data_root": str(DATA_ROOT),
    "output_dir": str(OUTPUT_DIR),
    "max_events_per_15m": MAX_EVENTS_PER_15M,
    "n_seeds": N_SEEDS,
    "n_estimators": N_ESTIMATORS,
    "if_max_samples": IF_MAX_SAMPLES,
    "validation_tail_quantile": VALIDATION_TAIL_QUANTILE,
    "fault_drop_rates": FAULT_DROP_RATES,
    "eig_budgets": EIG_BUDGETS,
    "random_query_reps": RANDOM_QUERY_REPS,
    "feature_columns": FEATURE_COLS,
    "versions": {
        "python": sys.version,
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "duckdb": duckdb.__version__,
        "sklearn": __import__("sklearn").__version__,
    },
    "scientific_boundaries": [
        "ThreaTrace is node-level ground truth; event/window labels are proxies.",
        "Fault-diagnosis evaluation is synthetic.",
        "EIG pseudo-class means behavioural atypicality, not attack probability.",
        "Cross-domain differences confound platform and dataset.",
        "Not an official PIDSMaker benchmark reproduction.",
    ],
}
(OUTPUT_DIR / "run_configuration.json").write_text(
    json.dumps(run_config, indent=2, default=str), encoding="utf-8"
)

# --------------------------------------------------------------------------------------------------
# 16. Final package
# --------------------------------------------------------------------------------------------------
zip_path = Path("/content/NEXUS_V2_THREE_OS_RESULTS.zip")
if zip_path.exists():
    zip_path.unlink()
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for f in OUTPUT_DIR.rglob("*"):
        if f.is_file():
            zf.write(f, arcname=str(Path(OUTPUT_DIR.name) / f.relative_to(OUTPUT_DIR)))

print("\n" + "=" * 110)
print("NEXUS V2 COMPLETE")
print("=" * 110)
print("Output directory:", OUTPUT_DIR)
print("ZIP archive:", zip_path)
print("Total sampled events:", sum(len(v["df"]) for v in SAMPLED.values()))
print("Total mapped ThreaTrace nodes:", sum(len(v["node_ids"]) for v in GROUND_TRUTH.values()))
print("Total runtime (minutes):", round((time.perf_counter() - PIPELINE_START) / 60, 2))
print("Final RAM RSS (GB):", round(rss_gb(), 2))

display(Markdown(f"**Results directory:** `{OUTPUT_DIR}`"))
display(Markdown(f"**ZIP archive:** `{zip_path}`"))
display(pd.DataFrame(RQ1_ROWS))
display(pd.DataFrame(FAULT_ROBUSTNESS_ROWS).head(15))
display(pd.DataFrame(risk_coverage_rows).head(15))
display(pd.DataFrame(RQ4_EIG_ROWS).head(20))
display(pd.DataFrame(RQ5_ROWS))
display(pd.DataFrame(STAGE_TIMES))
print("Research summary:")
print((OUTPUT_DIR / "research_run_summary.md").read_text(encoding="utf-8"))