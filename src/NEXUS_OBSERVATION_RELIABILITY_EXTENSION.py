# ==================================================================================================
# NEXUS — OBSERVATION-RELIABILITY EXTENSION STUDY
# Separate Colab notebook; preserves the completed NEXUS V2 baseline unchanged.
# One-cell, CPU-first, free/open-source experiment.
#
# CENTRAL QUESTION
# Can explicitly modelling provenance observation reliability improve attack detection
# and investigation when telemetry is incomplete, relative to activity-only anomaly detection?
#
# PRIORITIES
# 1) Fair same-sample baselines: label-conditioned event lookup, category-frequency lookup,
#    exact edge allowlist, and three-seed Isolation Forest ensemble.
# 2) Realistic observation corruptions: random, burst, source-specific, event-type-dependent loss,
#    delayed arrival, clock drift, incomplete attributes. Labels stay fixed to original events.
#    Reliability features are deliberately separated from attack/activity semantics; source/window
#    rate deviations remain weak observability proxies that may also reflect workload change.
# 3) Dual-channel modelling: activity anomaly score + independently estimated observation-fault
#    probability; trust-adjusted attack ranking and separate investigation priority.
# 4) Security-aware evidence acquisition: random, activity-only and reliability-aware node queries.
#
# DATA / LABELS
# FIVEDIRECTIONS_E3 (Windows), THEIA_E3 (Linux), CADETS_E3 (FreeBSD)
# ThreaTrace is node-level. Event labels are endpoint-touch proxies, not official event truth.
#
# COMPARABILITY METRICS
# AP/PR-AUC, ROC-AUC, precision/recall/F1, balanced accuracy, MCC, FPR/FNR,
# Precision@K, Recall@K, AP@K, attack-event retention, full-population recall,
# Brier/ECE for the simulated observation-fault probability, query recovery@budget,
# runtime/RSS. TW-EDP/TTPDP require attack-stage/TTP annotations; ADP is not reimplemented here.
#
# PIDSMaker REFERENCE
# Optional official Velox run, using ThreaTrace labels and the same calendar split. It uses
# full PIDSMaker graph construction (not the V2 140-events/15-min sample), so it is explicitly
# an external protocol-aligned reference, NOT a paired same-population comparison. It is
# enabled conditionally and guarded at 32 GB RAM, consistent with PIDSMaker's general recommendation.
#
# Setup behaviour:
# - Installs missing scientific packages and PIDSMaker 6.0.0 before importing them.
# - Downloads/resumes the three official E3 Parquet datasets if missing or incomplete.
# - Clones PIDSMaker ground-truth annotations if the source tree is missing.
# - Uses DuckDB to read source Parquet; exports sampled audit data as gzip CSV so the
#   research run does not depend on a potentially ABI-incompatible PyArrow writer.
# ==================================================================================================

import os, sys, re, json, time, math, random, shutil, subprocess, warnings, platform, textwrap
from pathlib import Path
from datetime import datetime
from collections import defaultdict, Counter
from importlib import metadata
import importlib.util

warnings.filterwarnings("ignore")

# ----------------------------------- SELF-CONTAINED COLAB SETUP ------------------------------------
# This notebook is designed to run in a FRESH Google Colab runtime. It does not assume that
# PIDSMaker or the V2 runtime packages were installed in another notebook. Install only what is
# missing; do not pin/downgrade pandas, NumPy, SciPy, scikit-learn, DuckDB or PyArrow.
# PIDSMaker 6.0.0 officially supports Python 3.11-3.13 and pins PyTorch 2.14.1. For a CPU
# runtime, install its CPU wheel first when needed so pip does not pull a CUDA build.

def _pip_install(args, label):
    print(f"\n[SETUP] Installing {label} ...", flush=True)
    cmd = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"] + list(args)
    subprocess.check_call(cmd)
    print(f"[SETUP] {label}: installed", flush=True)

if not ((3, 11) <= sys.version_info[:2] < (3, 14)):
    raise RuntimeError(
        f"PIDSMaker 6.0.0 supports Python 3.11-3.13; current Python is {sys.version.split()[0]}. "
        "Select a compatible Google Colab runtime."
    )

# Core libraries used directly by this study. Existing compatible installations are retained.
_CORE_IMPORTS = {
    "numpy": "numpy",
    "pandas": "pandas",
    "scipy": "scipy",
    "sklearn": "scikit-learn",
    "duckdb": "duckdb",
    "psutil": "psutil",
    "joblib": "joblib",
    "matplotlib": "matplotlib",
    "huggingface_hub": "huggingface-hub",
    "yaml": "PyYAML",
}
_missing_core = [dist for mod, dist in _CORE_IMPORTS.items() if importlib.util.find_spec(mod) is None]
if _missing_core:
    _pip_install(_missing_core, "missing scientific/data packages: " + ", ".join(_missing_core))
else:
    print("[SETUP] Scientific/data packages already available; keeping installed versions.", flush=True)

# The framework's published installation pins torch 2.14.1. Keep an existing matching build.
try:
    _torch_ver = metadata.version("torch").split("+")[0]
except metadata.PackageNotFoundError:
    _torch_ver = None
if _torch_ver != "2.14.1":
    _pip_install(
        ["torch==2.14.1", "--index-url", "https://download.pytorch.org/whl/cpu"],
        "CPU-only PyTorch 2.14.1 required by PIDSMaker 6.0.0"
    )
else:
    print(f"[SETUP] PyTorch {_torch_ver} already installed; keeping it.", flush=True)

try:
    _pids_ver = metadata.version("pidsmaker")
except metadata.PackageNotFoundError:
    _pids_ver = None
if _pids_ver != "6.0.0":
    _pip_install(["pidsmaker==6.0.0"], "PIDSMaker 6.0.0")
else:
    print("[SETUP] PIDSMaker 6.0.0 already installed; keeping it.", flush=True)

# Functional pandas compatibility check BEFORE dataset sampling.
# Some Colab package upgrades can leave mixed pandas source files: metadata reports 2.2.3,
# while a newer pandas/core/reshape/reshape.py remains on disk and imports Pandas4Warning,
# which does not exist in pandas.errors from 2.2.3. A basic import/version check misses this.
# The paired-effect code below uses pivot_table(), so we exercise that exact operation here.
def _pandas_pivot_smoke_test():
    import pandas as _pd_check
    _probe = _pd_check.DataFrame({
        "dataset": ["D", "D", "D", "D"],
        "repeat": [0, 0, 1, 1],
        "model": ["activity_only", "activity_plus_reliability"] * 2,
        "average_precision": [0.10, 0.12, 0.11, 0.14],
        "full_population_recall": [0.20, 0.22, 0.21, 0.25],
    })
    _wide = _probe.pivot_table(
        index=["dataset", "repeat"], columns="model",
        values=["average_precision", "full_population_recall"], aggfunc="first"
    )
    if _wide.empty or ("average_precision", "activity_only") not in _wide.columns:
        raise RuntimeError("pandas pivot_table functional smoke test returned unexpected output")
    return str(_pd_check.__version__)

def _clean_reinstall_pandas(_version):
    _spec = importlib.util.find_spec("pandas")
    if _spec is None or not _spec.origin:
        raise RuntimeError("Cannot locate installed pandas package for repair.")
    _pkg_dir = Path(_spec.origin).resolve().parent
    _site_dir = _pkg_dir.parent
    print(
        f"[SETUP] Detected an internally inconsistent pandas installation. "
        f"Reinstalling pandas {_version} cleanly (without changing other packages).",
        flush=True
    )
    # Remove loaded pandas modules and stale files before reinstalling the SAME reported version.
    for _key in list(sys.modules):
        if _key == "pandas" or _key.startswith("pandas."):
            del sys.modules[_key]
    shutil.rmtree(_pkg_dir, ignore_errors=True)
    for _stale in list(_site_dir.glob("pandas-*.dist-info")) + list(_site_dir.glob("pandas-*.egg-info")):
        shutil.rmtree(_stale, ignore_errors=True)
    _pip_install(["--no-deps", "--no-cache-dir", f"pandas=={_version}"], f"clean pandas {_version} repair")
    importlib.invalidate_caches()

try:
    _pandas_version_before_check = metadata.version("pandas")
    _pandas_pivot_version = _pandas_pivot_smoke_test()
    print(f"[SETUP] Pandas {_pandas_pivot_version}: pivot/reshape functional smoke test passed.", flush=True)
except Exception as _pandas_error:
    _pandas_version_before_check = metadata.version("pandas")
    print(f"[SETUP] Pandas functional smoke test failed: {type(_pandas_error).__name__}: {_pandas_error}", flush=True)
    _clean_reinstall_pandas(_pandas_version_before_check)
    try:
        _pandas_pivot_version = _pandas_pivot_smoke_test()
        print(f"[SETUP] Pandas {_pandas_pivot_version}: clean reinstall and pivot/reshape test passed.", flush=True)
    except Exception as _pandas_retry_error:
        raise RuntimeError(
            "Pandas still fails its pivot_table smoke test after a clean reinstall. "
            "Stop before downloading data; the runtime's Python package environment needs repair. "
            f"Original error: {_pandas_error}; repair error: {_pandas_retry_error}"
        ) from _pandas_retry_error

# Verify imports now, before any dataset download or long computation.
for _mod in ["numpy", "pandas", "scipy", "sklearn", "duckdb", "psutil", "joblib", "matplotlib", "huggingface_hub", "pidsmaker"]:
    try:
        _m = __import__(_mod)
        print(f"[SETUP] {_mod:16s}: {getattr(_m, '__version__', 'installed')}", flush=True)
    except Exception as _e:
        raise RuntimeError(
            f"Dependency setup finished but importing {_mod!r} failed: {_e}. "
            "Please restart the Colab runtime once and rerun this same notebook cell."
        ) from _e

# ----------------------------------- CONFIGURATION -------------------------------------------------
SEED = 42
MAX_EVENTS_PER_15M = 140                  # EXACTLY the V2 sampling cap
N_ESTIMATORS = 120                       # V2 Isolation Forest setting
IF_MAX_SAMPLES = 4096                    # V2 setting
MODEL_SEEDS = [17, 42, 73]               # repeated detector fits for seed sensitivity
THRESHOLD_QUANTILE = 0.99                # validation-only threshold policy
BOOTSTRAP_REPS = 100                     # group bootstrap by 15-minute window
FAULT_REPEATS = 3                        # increase to 3-5 for final research runs
RANDOM_QUERY_REPEATS = 20
DROP_SEVERITIES = [0.15, 0.30, 0.50]
OTHER_FAULT_SEVERITY = 0.30
QUERY_BUDGETS = [10, 25, 50, 100]
MAX_FAULT_TRAIN_ROWS_PER_EPISODE = 5000
MAX_FAULT_MODEL_TRAIN_ROWS = 50000
RUN_OFFICIAL_PIDSMaker = True           # guarded; current ~12.7-GB runtime will safely skip
PIDSMaker_MEMORY_GUARD_GB = 32.0        # conservative; PIDSMaker recommends 32 GB ideal for most datasets
PIDSMaker_REFERENCE_SYSTEM = "velox"     # official PIDSMaker system
PIDSMaker_REFERENCE_DATASET = "THEIA_E3"  # one representative dataset to limit cost

DATA_ROOT = Path("/content/NEXUS_DATASETS")
PIDSMaker_SOURCE = Path("/content/PIDSMaker_source")
RESULTS_ROOT = Path("/content/NEXUS_OBSERVATION_STUDY_RESULTS")
RUN_STAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
OUT = RESULTS_ROOT / f"OBSERVATION_RELIABILITY_{RUN_STAMP}"
for p in [OUT, OUT/"figures", OUT/"models", OUT/"audits", OUT/"pidmaker_reference"]:
    p.mkdir(parents=True, exist_ok=True)

DATASETS = [
    {"name":"FIVEDIRECTIONS_E3", "slug":"fivedirections_e3", "gt_dir":"E3-FIVEDIRECTIONS", "platform":"Windows"},
    {"name":"THEIA_E3", "slug":"theia_e3", "gt_dir":"E3-THEIA", "platform":"Linux"},
    {"name":"CADETS_E3", "slug":"cadets_e3", "gt_dir":"E3-CADETS", "platform":"FreeBSD"},
]

random.seed(SEED)
import numpy as np
import pandas as pd
import duckdb

# Check timestamp conversion compatibility before any multi-GB dataset download.
# All four inputs represent 2018-04-08 00:00:00 UTC.
_ts_check = duckdb.connect()
try:
    _ts_values = _ts_check.execute("""
        SELECT
            make_timestamp_ns(CAST(1523145600000000000 AS BIGINT)),
            make_timestamp_ns(CAST(1523145600000000 AS BIGINT) * 1000),
            make_timestamp_ns(CAST(1523145600000 AS BIGINT) * 1000000),
            make_timestamp_ns(CAST(1523145600 AS BIGINT) * 1000000000)
    """).fetchone()
    if len(set(_ts_values)) != 1:
        raise RuntimeError(f"DuckDB timestamp-unit self-test failed: {_ts_values}")
finally:
    _ts_check.close()
print(f"[SETUP] DuckDB {duckdb.__version__}: nanosecond timestamp constructor and epoch-unit conversions verified.", flush=True)

import psutil
import joblib
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    average_precision_score, roc_auc_score, precision_score, recall_score, f1_score,
    balanced_accuracy_score, matthews_corrcoef, brier_score_loss, confusion_matrix
)
from IPython.display import display, Markdown

np.random.seed(SEED)
PROC = psutil.Process(os.getpid())
START = time.perf_counter()
TOTAL_RAM_GB = psutil.virtual_memory().total / (1024**3)

# Stage timing accumulator must exist before the first stage() call.  The stage()
# helper also initializes it defensively so executing notebook sections out of order
# cannot reproduce the reported NameError.
STAGES = []

print("="*108)
print("NEXUS | OBSERVATION-RELIABILITY EXTENSION STUDY")
print("="*108)
print("Python:", sys.version.split()[0], "| RAM:", round(TOTAL_RAM_GB,2), "GB | CPU:", os.cpu_count())
print("Dependency and import verification: passed.")
print("[CHECK] Defensive stage logger and non-empty burst-loss guard are active.", flush=True)

# ----------------------------------- SMALL UTILITIES ------------------------------------------------
def rss_gb():
    return float(PROC.memory_info().rss/(1024**3))

def stage(name, t0, m0):
    # Defensive initialization is intentional: if a Colab user executes this cell
    # in sections, or a previous interactive cell deleted/reset STAGES, stage()
    # still works instead of raising NameError.
    stages = globals().get("STAGES")
    if not isinstance(stages, list):
        stages = []
        globals()["STAGES"] = stages
    row = {
        "stage": str(name),
        "seconds": round(time.perf_counter() - float(t0), 3),
        "rss_gb_start": round(float(m0), 3),
        "rss_gb_end": round(rss_gb(), 3),
    }
    stages.append(row)
    print(f"[{name}] {row['seconds']:.1f}s | RSS {row['rss_gb_start']:.2f}->{row['rss_gb_end']:.2f} GB")

def qtile(a, q=THRESHOLD_QUANTILE):
    a = np.asarray(a, dtype=float)
    a = a[np.isfinite(a)]
    return float(np.quantile(a, q)) if len(a) else float("inf")

def safe_ap(y, s):
    y, s = np.asarray(y, int), np.asarray(s, float)
    return float(average_precision_score(y,s)) if len(y) and y.sum()>0 and y.sum()<len(y) else (float(average_precision_score(y,s)) if len(y) and y.sum()>0 else float("nan"))

def safe_auc(y, s):
    y, s = np.asarray(y,int), np.asarray(s,float)
    return float(roc_auc_score(y,s)) if len(np.unique(y))==2 else float("nan")

def ece_binary(y, p, bins=15):
    y, p = np.asarray(y,int), np.clip(np.asarray(p,float),0,1)
    if not len(y): return float("nan")
    edges=np.linspace(0,1,bins+1); ans=0.0
    for i in range(bins):
        m=(p>=edges[i]) & ((p<edges[i+1]) if i<bins-1 else (p<=edges[i+1]))
        if m.any(): ans += m.mean()*abs(float(y[m].mean()-p[m].mean()))
    return float(ans)

def topk_metrics(y, s, ks=(10,50,100)):
    y, s=np.asarray(y,int), np.asarray(s,float)
    order=np.argsort(-s,kind="mergesort")
    out={}
    positives=max(1,int(y.sum()))
    for k in ks:
        kk=min(int(k),len(y))
        idx=order[:kk]
        out[f"precision_at_{k}"]=float(y[idx].mean()) if kk else float("nan")
        out[f"recall_at_{k}"]=float(y[idx].sum()/positives) if kk else float("nan")
        # Standard truncated AP@K: divide by min(total positives, K).
        if kk:
            yy=y[order[:kk]]
            prec=np.cumsum(yy)/(np.arange(kk)+1)
            out[f"ap_at_{k}"]=float((prec*yy).sum()/min(int(y.sum()),kk)) if y.sum()>0 else 0.0
        else:
            out[f"ap_at_{k}"]=float("nan")
    return out

def calc_metrics(y, scores, threshold, prefix=""):
    y=np.asarray(y,int); s=np.asarray(scores,float)
    pred=(s>float(threshold)).astype(int)
    tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel() if len(y) else (0,0,0,0)
    out={
        prefix+"n":int(len(y)), prefix+"positives":int(y.sum()),
        prefix+"prevalence":float(y.mean()) if len(y) else float("nan"),
        prefix+"average_precision":safe_ap(y,s), prefix+"roc_auc":safe_auc(y,s),
        prefix+"threshold":float(threshold), prefix+"precision":float(precision_score(y,pred,zero_division=0)) if len(y) else float("nan"),
        prefix+"recall":float(recall_score(y,pred,zero_division=0)) if len(y) else float("nan"),
        prefix+"f1":float(f1_score(y,pred,zero_division=0)) if len(y) else float("nan"),
        prefix+"balanced_accuracy":float(balanced_accuracy_score(y,pred)) if len(np.unique(y))==2 else float("nan"),
        prefix+"mcc":float(matthews_corrcoef(y,pred)) if len(np.unique(y))==2 else float("nan"),
        prefix+"fpr":float(fp/max(1,fp+tn)), prefix+"fnr":float(fn/max(1,fn+tp)),
        prefix+"false_positives":int(fp), prefix+"true_positives":int(tp),
        prefix+"false_alarms_per_1000":float(fp/max(1,len(y))*1000),
    }
    out.update({prefix+k:v for k,v in topk_metrics(y,s).items()})
    return out

def percentile_rank(reference, values):
    ref=np.sort(np.asarray(reference,float)); vals=np.asarray(values,float)
    if not len(ref): return np.zeros(len(vals),dtype=float)
    return np.searchsorted(ref,vals,side="right")/len(ref)

def group_bootstrap_ap(y, scores, groups, reps=BOOTSTRAP_REPS, seed=SEED):
    y=np.asarray(y,int); scores=np.asarray(scores,float); groups=np.asarray(groups).astype(str)
    uniq=np.unique(groups)
    if len(uniq)<2 or y.sum()==0: return (float("nan"),float("nan"))
    rng=np.random.default_rng(seed); vals=[]
    # Resample whole 15-minute windows to reduce event-level pseudo-replication.
    group_idx={g:np.where(groups==g)[0] for g in uniq}
    for _ in range(reps):
        chosen=rng.choice(uniq,size=len(uniq),replace=True)
        ix=np.concatenate([group_idx[g] for g in chosen])
        if y[ix].sum()>0 and y[ix].sum()<len(ix): vals.append(average_precision_score(y[ix],scores[ix]))
    return tuple(np.quantile(vals,[0.025,0.975]).tolist()) if len(vals)>=10 else (float("nan"),float("nan"))

def group_bootstrap_topk(y, scores, groups, k=100, reps=BOOTSTRAP_REPS, seed=SEED):
    y=np.asarray(y,int); scores=np.asarray(scores,float); groups=np.asarray(groups).astype(str)
    uniq=np.unique(groups)
    if len(uniq)<2 or y.sum()==0: return {"precision_at_k_ci95_low":np.nan,"precision_at_k_ci95_high":np.nan,"recall_at_k_ci95_low":np.nan,"recall_at_k_ci95_high":np.nan}
    rng=np.random.default_rng(seed); pvals=[]; rvals=[]; group_idx={g:np.where(groups==g)[0] for g in uniq}
    for _ in range(reps):
        chosen=rng.choice(uniq,size=len(uniq),replace=True); ix=np.concatenate([group_idx[g] for g in chosen])
        if not len(ix) or y[ix].sum()==0: continue
        m=topk_metrics(y[ix],scores[ix],ks=(k,))
        pvals.append(m[f"precision_at_{k}"]); rvals.append(m[f"recall_at_{k}"])
    if len(pvals)<10: return {"precision_at_k_ci95_low":np.nan,"precision_at_k_ci95_high":np.nan,"recall_at_k_ci95_low":np.nan,"recall_at_k_ci95_high":np.nan}
    plo,phi=np.quantile(pvals,[.025,.975]); rlo,rhi=np.quantile(rvals,[.025,.975])
    return {"precision_at_k_ci95_low":float(plo),"precision_at_k_ci95_high":float(phi),"recall_at_k_ci95_low":float(rlo),"recall_at_k_ci95_high":float(rhi)}

def mean_ci(values, confidence=0.95):
    from scipy.stats import t as student_t
    x=np.asarray(list(values),dtype=float); x=x[np.isfinite(x)]
    if len(x)==0: return (np.nan,np.nan,np.nan,np.nan)
    mean=float(x.mean()); sd=float(x.std(ddof=1)) if len(x)>1 else np.nan
    if len(x)>1:
        half=float(student_t.ppf((1+confidence)/2,df=len(x)-1)*sd/math.sqrt(len(x)))
        return mean,sd,mean-half,mean+half
    return mean,sd,np.nan,np.nan

# ----------------------------------- PIDSMaker CONFIG / MANIFEST -----------------------------------
from pidsmaker.config.config import DATASET_DEFAULT_CONFIG

def ds_config(name):
    for k,v in DATASET_DEFAULT_CONFIG.items():
        if str(k).upper()==name.upper(): return v
    raise KeyError(f"PIDSMaker config missing {name}")

def entry_path(x):
    if isinstance(x,str): return x
    if isinstance(x,dict):
        for k in ("path","file","filename","relative_path"):
            if x.get(k): return str(x[k])
    return None

def manifest_paths(ddir, manifest, table):
    out=[]
    for ent in manifest.get("tables",{}).get(table,{}).get("files",[]):
        raw=entry_path(ent)
        if not raw: continue
        p=Path(raw)
        candidates=[p] if p.is_absolute() else [ddir/p, ddir/table/p.name]
        got=next((q.resolve() for q in candidates if q.exists()),None)
        if got: out.append(str(got))
    return sorted(set(out))

def ensure_data():
    # Validate every file listed in each official manifest, not just one file per table.
    # PIDSMaker's downloader resumes incomplete Hugging Face downloads.
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
    from pidsmaker.datasets import download as pids_download, missing_files, resolve_database
    bad=[]
    for s in DATASETS:
        database=resolve_database(s["name"])
        missing=missing_files(database, datasets_dir=str(DATA_ROOT))
        if missing:
            bad.append((s["name"], missing))
        else:
            print(f"{s['name']}: complete dataset already present; no download needed.", flush=True)
    if bad:
        free_gb=shutil.disk_usage(DATA_ROOT.parent).free/(1024**3)
        print("Datasets needing repair/download:", [x[0] for x in bad])
        print(f"Available disk space: {free_gb:.2f} GB. The three E3 datasets require approximately 4.31 GB before working space.")
        if free_gb < 8.0:
            raise RuntimeError(
                f"Only {free_gb:.2f} GB disk space is available; allow at least 8 GB before downloading/repairing all three datasets."
            )
        for nm, missing in bad:
            print(f"Downloading/resuming official PIDSMaker dataset: {nm} ({len(missing)} files missing)", flush=True)
            pids_download(nm, datasets_dir=str(DATA_ROOT), force=False)
            left=missing_files(resolve_database(nm), datasets_dir=str(DATA_ROOT))
            if left:
                raise RuntimeError(f"{nm} remains incomplete after official download; {len(left)} files missing, e.g. {left[0]}")

ensure_data()
INFO={}
for s in DATASETS:
    d=DATA_ROOT/s["slug"]
    man=json.loads((d/"manifest.json").read_text())
    tab={t:manifest_paths(d,man,t) for t in ["event_table","file_node_table","netflow_node_table","subject_node_table"]}
    if any(not v for v in tab.values()): raise RuntimeError(f"Manifest validation failed: {s['name']}")
    d2p=defaultdict(list)
    for p in tab["event_table"]:
        m=re.search(r"part-(\d{4}-\d{2}-\d{2})\.parquet$",Path(p).name)
        if m: d2p[m.group(1)].append(p)
    if not d2p: raise RuntimeError(f"No date partitions in manifest for {s['name']}")
    INFO[s["name"]]={**s,"dir":d,"manifest":man,"tables":tab,"date_to_paths":dict(d2p),"config":ds_config(s["name"])}
    print(f"{s['name']}: {len(d2p)} event partitions; manifest valid")

# ----------------------------------- THREATRACE UUID MAPPING ----------------------------------------
if not (PIDSMaker_SOURCE/"ground_truth").exists():
    if PIDSMaker_SOURCE.exists(): shutil.rmtree(PIDSMaker_SOURCE)
    subprocess.check_call(["git","clone","--depth","1","https://github.com/ubc-provenance/PIDSMaker.git",str(PIDSMaker_SOURCE)])
UUID_RE=re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
GT={}; GT_AUDIT=[]
for s in DATASETS:
    name=s["name"]
    gtfile=PIDSMaker_SOURCE/"ground_truth"/"threatrace"/s["gt_dir"]/"ground_truth.txt"
    uuids={u.lower() for u in UUID_RE.findall(gtfile.read_text(errors="ignore"))}
    if not uuids: raise RuntimeError(f"No UUID labels at {gtfile}")
    con=duckdb.connect()
    frame=pd.DataFrame({"u":sorted(uuids)}); con.register("gt",frame)
    mapped=set(); counts={}
    try:
        for table in ["subject_node_table","file_node_table","netflow_node_table"]:
            paths=INFO[name]["tables"][table]
            src="["+",".join("'"+p.replace("'","''")+"'" for p in paths)+"]"
            cols={str(x[0]).lower() for x in con.execute(f"DESCRIBE SELECT * FROM read_parquet({src},union_by_name=true)").fetchall()}
            if not {"index_id","node_uuid"}.issubset(cols): raise RuntimeError(f"Missing node_uuid/index_id in {name}/{table}")
            got=con.execute(f"SELECT DISTINCT CAST(n.index_id AS VARCHAR) FROM read_parquet({src},union_by_name=true) n INNER JOIN gt g ON lower(CAST(n.node_uuid AS VARCHAR))=g.u").fetchall()
            ids={str(x[0]) for x in got if x[0] is not None}; counts[table]=len(ids); mapped |= ids
    finally: con.close()
    GT[name]={"uuids":uuids,"nodes":mapped,"file":str(gtfile)}
    GT_AUDIT.append({"dataset":name,"uuid_count":len(uuids),"mapped_node_count":len(mapped),"mapping_fraction":len(mapped)/max(1,len(uuids)),**counts})
    print(f"{name}: ThreaTrace UUIDs={len(uuids):,}; mapped nodes={len(mapped):,}; tables={counts}")
pd.DataFrame(GT_AUDIT).to_csv(OUT/"audits"/"ground_truth_mapping.csv",index=False)

# ----------------------------------- STRICT-FORWARD SPLITS: SAME V2 RULES ----------------------------
def clean_dates(xs):
    out=[]
    for x in xs or []:
        try: out.append(pd.Timestamp(str(x)).strftime("%Y-%m-%d"))
        except Exception: pass
    return sorted(set(out))

def strict_split(cfg, available_dates):
    avail=clean_dates(available_dates); aset=set(avail)
    ct,cv,cx=clean_dates(cfg.get("train_dates",[])),clean_dates(cfg.get("val_dates",[])),clean_dates(cfg.get("test_dates",[]))
    ta=sorted(set(ct)&aset); va=sorted(set(cv)&aset); xa=sorted(set(cx)&aset)
    if not xa: raise RuntimeError(f"No configured test dates. available={avail}")
    candidates=[v for v in va if any(t<v for t in ta) and any(z>v for z in xa)]
    if candidates:
        v=max(candidates); tr=[t for t in ta if t<v]; te=[z for z in xa if z>v]; source="official_validation_date"
    else:
        first=min(xa); pre=[t for t in ta if t<first]
        if len(pre)>=2:
            v=max(pre); tr=[t for t in pre if t<v]; te=[z for z in xa if z>v]; source="last_configured_training_day_validation_fallback"
        else:
            fallback=None; set_test=set(cx)
            for anchor in xa:
                pool=[d for d in avail if d<anchor and d not in set_test]
                if len(pool)>=2: fallback=(anchor,pool); break
            if fallback is None: raise RuntimeError(f"Cannot build strict split: train={ct},val={cv},test={cx},available={avail}")
            anchor,pool=fallback; v=max(pool); tr=[d for d in pool if d<v]; te=[z for z in xa if z>v]; source="manifest_dates_fallback_due_to_incomplete_config"
    if not tr or not te or not (max(tr)<v<min(te)): raise RuntimeError(f"Invalid strict split: {tr},{v},{te}")
    selected=set(tr+[v]+te)
    return {"train_dates":tr,"validation_date":v,"test_dates":te,"excluded_available_dates":sorted(aset-selected),"split_source":source,"available_dates":avail}

SPLITS={}; SPLIT_ROWS=[]
for s in DATASETS:
    n=s["name"]; sp=strict_split(INFO[n]["config"],INFO[n]["date_to_paths"].keys()); SPLITS[n]=sp
    SPLIT_ROWS.append({"dataset":n,**{k:json.dumps(v) if isinstance(v,list) else v for k,v in sp.items()}})
    print(f"{n}: train={sp['train_dates']} val={sp['validation_date']} test={sp['test_dates']} ({sp['split_source']})")
pd.DataFrame(SPLIT_ROWS).to_csv(OUT/"audits"/"strict_forward_split_audit.csv",index=False)

# ----------------------------------- V2 IDENTICAL MANIFEST-DRIVEN SAMPLING ---------------------------
def qi(x): return '"'+str(x).replace('"','""')+'"'
def psrc(paths): return "["+",".join("'"+p.replace("'","''")+"'" for p in paths)+"]"
def schema_of(paths):
    c=duckdb.connect()
    try: return {str(r[0]):str(r[1]) for r in c.execute(f"DESCRIBE SELECT * FROM read_parquet({psrc(paths)},union_by_name=true)").fetchall()}
    finally: c.close()
def col_match(cols, candidates, required=True):
    lower={str(x).lower():str(x) for x in cols}
    for x in candidates:
        if x.lower() in lower: return lower[x.lower()]
    if required: raise KeyError(f"Cannot match any of {candidates} in {cols}")
    return None
def ts_expr(cname, source_type=None):
    """Build a DuckDB 1.3.x-compatible timestamp expression from a Parquet column.

    Numeric epoch values are normalised to nanoseconds and converted only with
    make_timestamp_ns(), which is available in DuckDB 1.3.2. Native TIMESTAMP/
    DATE columns are cast directly. Text columns accept ISO-like timestamp text
    and numeric epoch strings. The SQL is deliberately schema-aware so DuckDB
    never attempts an invalid TIMESTAMP-to-DOUBLE cast.
    """
    raw = qi(cname)
    typ = str(source_type or "").upper().strip()

    if typ.startswith("TIMESTAMP") or typ == "DATE":
        return f"CAST({raw} AS TIMESTAMP)"

    num = f"TRY_CAST({raw} AS DOUBLE)"
    big = f"TRY_CAST({raw} AS BIGINT)"
    ns_value = (
        f"CASE "
        f"WHEN ABS({num}) >= 1e17 THEN {big} "                         # epoch nanoseconds
        f"WHEN ABS({num}) >= 1e14 THEN ({big} * 1000) "               # epoch microseconds
        f"WHEN ABS({num}) >= 1e11 THEN ({big} * 1000000) "            # epoch milliseconds
        f"ELSE CAST(ROUND({num} * 1000000000.0) AS BIGINT) "           # epoch seconds
        f"END"
    )
    numeric_timestamp = f"make_timestamp_ns({ns_value})"

    if any(token in typ for token in ("INT", "UINT", "HUGEINT", "FLOAT", "DOUBLE", "DECIMAL", "REAL")):
        return f"CASE WHEN {num} IS NULL THEN NULL ELSE {numeric_timestamp} END"

    # VARCHAR/other text-like encodings: first try a numeric epoch; otherwise
    # parse an ISO timestamp. The connection's timezone is set to UTC below.
    text_timestamp = f"COALESCE(TRY_CAST({raw} AS TIMESTAMPTZ)::TIMESTAMP, TRY_CAST({raw} AS TIMESTAMP))"
    return f"CASE WHEN {num} IS NOT NULL THEN {numeric_timestamp} ELSE {text_timestamp} END"

# Exercise the exact timestamp expression used by the sampler before reading
# any Parquet partitions. These four integer values represent the same UTC instant.
_ts_expr_test = ts_expr("raw_ts", "BIGINT")
_ts_con = duckdb.connect()
try:
    _ts_con.execute("SET TimeZone='UTC'")
    _ts_test = _ts_con.execute(
        f"SELECT {_ts_expr_test} AS ts FROM (VALUES "
        "(1523145600::BIGINT), "
        "(1523145600000::BIGINT), "
        "(1523145600000000::BIGINT), "
        "(1523145600000000000::BIGINT)"
        ") AS v(raw_ts)"
    ).fetchdf()["ts"]
    _ts_expected = pd.Timestamp("2018-04-08 00:00:00")
    if not all(pd.Timestamp(x) == _ts_expected for x in _ts_test):
        raise RuntimeError(f"Timestamp unit self-test failed: {_ts_test.tolist()}")
finally:
    _ts_con.close()
print("[SETUP] Timestamp parser self-test passed for seconds, milliseconds, microseconds and nanoseconds.", flush=True)

def sample_day(name,day,paths):
    sc=schema_of(paths); cols=list(sc)
    src=col_match(cols,["src_index_id","src_id","source_id"]); dst=col_match(cols,["dst_index_id","dst_id","destination_id"])
    tc=col_match(cols,["timestamp_rec","timestamp","ts","time"]); oc=col_match(cols,["operation","event_type","type","edge_type"],False)
    uc=col_match(cols,["event_uuid","uuid","event_id"],False); st=col_match(cols,["src_node","src_type","source_type"],False); dt=col_match(cols,["dst_node","dst_type","destination_type"],False)
    oe=f"CAST({qi(oc)} AS VARCHAR)" if oc else "'UNKNOWN'"; ue=f"CAST({qi(uc)} AS VARCHAR)" if uc else f"concat_ws('|',CAST({qi(src)} AS VARCHAR),CAST({qi(dst)} AS VARCHAR),CAST({qi(tc)} AS VARCHAR),{oe})"
    ste=f"CAST({qi(st)} AS VARCHAR)" if st else "'UNKNOWN'"; dte=f"CAST({qi(dt)} AS VARCHAR)" if dt else "'UNKNOWN'"
    source=psrc(paths); te=ts_expr(tc, sc.get(tc))
    query=f"""WITH parsed AS (SELECT CAST({qi(src)} AS VARCHAR) src_id, CAST({qi(dst)} AS VARCHAR) dst_id, {te} ts_utc, {oe} operation, {ste} src_type, {dte} dst_type, {ue} event_uuid FROM read_parquet({source},union_by_name=true)), ranked AS (SELECT *, ROW_NUMBER() OVER(PARTITION BY CAST(FLOOR(epoch(ts_utc)/900.0) AS BIGINT) ORDER BY md5(COALESCE(event_uuid,'')),event_uuid) sampling_rank FROM parsed WHERE ts_utc IS NOT NULL) SELECT src_id,dst_id,ts_utc,operation,src_type,dst_type,event_uuid FROM ranked WHERE sampling_rank<={int(MAX_EVENTS_PER_15M)}"""
    con=duckdb.connect()
    try:
        con.execute("SET TimeZone='UTC'")
        out=con.execute(query).df()
    finally: con.close()
    if out.empty: raise RuntimeError(f"Zero sampled rows for {name} {day}; timestamp type={sc.get(tc)}")
    out["ts_utc"]=pd.to_datetime(out.ts_utc,utc=True,errors="coerce")
    out=out.dropna(subset=["ts_utc"])
    for c,default in [("src_id","__MISSING_SRC__"),("dst_id","__MISSING_DST__"),("operation","UNKNOWN"),("src_type","UNKNOWN"),("dst_type","UNKNOWN"),("event_uuid","")]: out[c]=out[c].fillna(default).astype(str)
    out["dataset"]=name; out["partition_date"]=day
    return out

RAW={}; SAMPLE_ROWS=[]; t0=time.perf_counter(); m0=rss_gb()
for s in DATASETS:
    name=s["name"]; sp=SPLITS[name]
    roles={d:"train" for d in sp["train_dates"]}; roles[sp["validation_date"]]="validation"; roles.update({d:"test" for d in sp["test_dates"]})
    parts=[]
    for day,role in sorted(roles.items()):
        paths=INFO[name]["date_to_paths"].get(day,[])
        if not paths: continue
        dd=sample_day(name,day,paths); dd["split"]=role; parts.append(dd)
    if not parts: raise RuntimeError(f"No sampled events for {name}")
    df=pd.concat(parts,ignore_index=True).sort_values(["ts_utc","event_uuid"],kind="mergesort").reset_index(drop=True)
    df["event_row_id"]=np.arange(len(df),dtype=np.int64)
    nodes=GT[name]["nodes"]
    df["y_event"]=((df.src_id.isin(nodes))|(df.dst_id.isin(nodes))).astype(np.int8)
    cfg=INFO[name]["config"]; tz=cfg.get("timezone","UTC"); local=df.ts_utc.dt.tz_convert(tz)
    atk=[]
    for it in cfg.get("attack_to_time_window",[]) or []:
        if isinstance(it,(list,tuple)) and len(it)>=3:
            a=pd.Timestamp(str(it[1])); b=pd.Timestamp(str(it[2]))
            a=a.tz_localize(tz) if a.tzinfo is None else a.tz_convert(tz); b=b.tz_localize(tz) if b.tzinfo is None else b.tz_convert(tz)
            atk.append((a,b))
    inw=np.zeros(len(df),bool)
    for a,b in atk: inw |= ((local>=a)&(local<=b)).to_numpy()
    df["y_attack_window_proxy"]=(df.y_event.astype(bool)&inw).astype(np.int8)
    df["window_id"]=(df.ts_utc.astype("int64")//(900*10**9)).astype(str)
    RAW[name]=df
    SAMPLE_ROWS.append({"dataset":name,"sampled_events":len(df),"train":int((df.split=="train").sum()),"validation":int((df.split=="validation").sum()),"test":int((df.split=="test").sum()),"test_positive_events":int(df.loc[df.split=="test","y_event"].sum()),"test_positive_windows":int(df.loc[df.split=="test"].groupby("window_id").y_attack_window_proxy.max().sum())})
    # Do not use pandas.DataFrame.to_parquet here. In some fresh Colab runtimes,
    # PyArrow imports successfully but its _parquet extension is ABI-incompatible
    # with the installed NumPy/Pandas build ("Array size changed"). The sampled
    # audit is not consumed by later stages, so persist it as robust gzip CSV.
    audit_path = OUT/"audits"/f"{name.lower()}_v2_identical_sample.csv.gz"
    df.to_csv(audit_path, index=False, compression="gzip")
    print(f"{name}: sampled-population audit saved to {audit_path.name} (gzip CSV; PyArrow-independent)")
    print(f"{name}: sampled {len(df):,}; test positives={int(df.loc[df.split=='test','y_event'].sum()):,}")
pd.DataFrame(SAMPLE_ROWS).to_csv(OUT/"audits"/"sampled_population.csv",index=False)
stage("V2-identical-sampling",t0,m0)

# ----------------------------------- V2 ACTIVITY FEATURES + OBSERVABILITY FEATURES ------------------
ACT_NUM=["prior_src_count_log","prior_dst_count_log","prior_pair_count_log","prior_minute_count_log","src_interarrival_log","hour_sin","hour_cos"]
ACT_CAT=[f"op_{i:02d}" for i in range(16)]+[f"src_type_{i:02d}" for i in range(4)]+[f"dst_type_{i:02d}" for i in range(4)]
ACT_COLS=ACT_NUM+ACT_CAT
OBS_COLS=["obs_src_gap_log","obs_src_gap_ratio_log","obs_arrival_delay_log","obs_arrival_delay_negative",
          "obs_missing_op","obs_missing_src_type","obs_missing_dst_type","obs_missing_attr_fraction",
          "obs_src_window_rate_ratio_log","obs_global_window_rate_ratio_log","obs_out_of_order"]

def init_observation_columns(df):
    d=df.copy()
    d["obs_ts"]=pd.to_datetime(d["ts_utc"],utc=True)
    d["arrival_ts"]=d["ts_utc"]+pd.to_timedelta(1.0,unit="s")
    for c in ["operation","src_type","dst_type"]: d[f"{c}_missing"]=d[c].isna() | d[c].astype(str).isin(["UNKNOWN","None","nan"])
    return d

def onehot_hashed(d,col,prefix,n):
    vals=d[col].fillna("UNKNOWN").astype(str)
    h=pd.util.hash_pandas_object(vals,index=False).to_numpy(dtype=np.uint64)
    b=(h%np.uint64(n)).astype(np.int16)
    for j in range(n): d[f"{prefix}_{j:02d}"]=(b==j).astype(np.float32)

def train_reference_stats(train_df):
    d=train_df.sort_values(["ts_utc","event_uuid"],kind="mergesort").copy()
    prev=d.groupby("src_id",sort=False).ts_utc.shift(1)
    gap=(d.ts_utc-prev).dt.total_seconds()
    med=gap[(gap>0)&np.isfinite(gap)].median()
    global_gap=float(med) if pd.notna(med) and med>0 else 60.0
    src_gap={}
    for k,v in pd.DataFrame({"src":d.src_id.astype(str),"gap":gap}).dropna().groupby("src").gap:
        vv=v[(v>0)&np.isfinite(v)]
        if len(vv)>=3: src_gap[str(k)]=float(vv.median())
    # Train-only expected sampled events per source and 15-minute window. This is an
    # observability proxy, not proof that a quiet source has suffered collector failure.
    win=(d.ts_utc.astype("int64")//(900*10**9)).astype(str)
    src_win=pd.DataFrame({"src":d.src_id.astype(str),"win":win}).groupby(["src","win"]).size()
    src_window_median=src_win.groupby(level=0).median().to_dict() if len(src_win) else {}
    global_win=pd.Series(win).value_counts()
    global_window_median=float(global_win.median()) if len(global_win) else 1.0
    op_counts=d.operation.fillna("UNKNOWN").astype(str).value_counts().to_dict()
    return {"global_gap":global_gap,"src_gap":src_gap,"src_window_median":src_window_median,
            "global_window_median":max(1.0,global_window_median),"n_train":max(1,len(d)),
            "arrival_baseline_seconds":1.0,"op_counts":op_counts}

def build_feature_bundle(frame, refstats):
    # Causal order uses collector arrival time; event-time remains fixed for labels.
    d=init_observation_columns(frame) if "obs_ts" not in frame else frame.copy()
    d["obs_ts"]=pd.to_datetime(d["obs_ts"],utc=True,errors="coerce")
    d["arrival_ts"]=pd.to_datetime(d["arrival_ts"],utc=True,errors="coerce")
    d=d.sort_values(["arrival_ts","event_uuid"],kind="mergesort").reset_index(drop=True)
    feature_time=d["obs_ts"].fillna(d["arrival_ts"])
    d["prior_src_count_log"]=np.log1p(d.groupby("src_id",sort=False).cumcount()).astype(np.float32)
    d["prior_dst_count_log"]=np.log1p(d.groupby("dst_id",sort=False).cumcount()).astype(np.float32)
    pair=d.src_id.astype(str)+"\x1f"+d.dst_id.astype(str)
    d["prior_pair_count_log"]=np.log1p(pair.groupby(pair,sort=False).cumcount()).astype(np.float32)
    minute=feature_time.dt.floor("min").astype(str)
    d["prior_minute_count_log"]=np.log1p(minute.groupby(minute,sort=False).cumcount()).astype(np.float32)
    prev_src=feature_time.groupby(d.src_id,sort=False).shift(1)
    inter=(feature_time-prev_src).dt.total_seconds()
    d["src_interarrival_log"]=np.log1p(inter.clip(lower=0).fillna(0)).astype(np.float32)
    hr=feature_time.dt.hour.astype(float)+feature_time.dt.minute.astype(float)/60+feature_time.dt.second.astype(float)/3600
    d["hour_sin"]=np.sin(2*np.pi*hr/24).astype(np.float32); d["hour_cos"]=np.cos(2*np.pi*hr/24).astype(np.float32)
    for col,prefix,n in [("operation","op",16),("src_type","src_type",4),("dst_type","dst_type",4)]:
        d[col]=d[col].fillna("UNKNOWN").astype(str); onehot_hashed(d,col,prefix,n)
    xa=d[ACT_COLS].replace([np.inf,-np.inf],np.nan).fillna(0).astype(np.float32)

    # Observation reliability features use only observed stream fields plus train-only references.
    gap_sec=inter.fillna(refstats["global_gap"]).clip(lower=0)
    expected=np.array([refstats["src_gap"].get(str(x),refstats["global_gap"]) for x in d.src_id],dtype=float)
    ratio=(gap_sec.to_numpy()+1.0)/(expected+1.0)
    # Arrival delay is relative to the clean-stream baseline (one second in this
    # experiment's synthetic collector convention), not raw wall-clock offset.
    delay=(d["arrival_ts"]-d["obs_ts"]).dt.total_seconds().fillna(refstats["arrival_baseline_seconds"]).to_numpy()
    delay=delay-float(refstats["arrival_baseline_seconds"])
    m_op=d.get("operation_missing",pd.Series(False,index=d.index)).fillna(False).astype(float).to_numpy()
    m_st=d.get("src_type_missing",pd.Series(False,index=d.index)).fillna(False).astype(float).to_numpy()
    m_dt=d.get("dst_type_missing",pd.Series(False,index=d.index)).fillna(False).astype(float).to_numpy()
    # Window/source event-rate deviations provide a weak observability signal for
    # dropped bursts or source feeds. They can also reflect workload change, so are
    # explicitly treated as proxies rather than collector-failure ground truth.
    obs_window=feature_time.dt.floor("15min").astype("int64").astype(str)
    # Strictly causal online counts: use only events seen up to and including the
    # current record in arrival order. Do NOT use full-window transform("size") or
    # value_counts(), which would expose later events in the same 15-minute window.
    src_window_count=(d.groupby([d.src_id.astype(str),obs_window],sort=False).cumcount()+1).to_numpy(float)
    global_window_count=(obs_window.groupby(obs_window,sort=False).cumcount()+1).to_numpy(float)
    expected_src=np.array([refstats["src_window_median"].get(str(x),refstats["global_window_median"]) for x in d.src_id],dtype=float)
    src_rate_ratio=(src_window_count+0.5)/(expected_src+0.5)
    global_rate_ratio=(global_window_count+0.5)/(refstats["global_window_median"]+0.5)
    # Out-of-order event-time indicator, based on arrival order and source-local history.
    outorder=(inter.fillna(0)<0).astype(float).to_numpy()
    xo=pd.DataFrame({
        "obs_src_gap_log":np.log1p(gap_sec.to_numpy()),
        "obs_src_gap_ratio_log":np.log1p(np.clip(ratio,0,1e6)),
        "obs_arrival_delay_log":np.sign(delay)*np.log1p(np.abs(delay)),
        "obs_arrival_delay_negative":(delay<0).astype(float),
        "obs_missing_op":m_op,"obs_missing_src_type":m_st,"obs_missing_dst_type":m_dt,
        "obs_missing_attr_fraction":(m_op+m_st+m_dt)/3.0,
        "obs_src_window_rate_ratio_log":np.log1p(np.clip(src_rate_ratio,0,1e6)),
        "obs_global_window_rate_ratio_log":np.log1p(np.clip(global_rate_ratio,0,1e6)),
        "obs_out_of_order":outorder,
    },index=d.index).replace([np.inf,-np.inf],np.nan).fillna(0).astype(np.float32)
    return d,xa,xo

# ----------------------------------- BASELINE MODELS ------------------------------------------------
def event_type_signature(df):
    return (df.operation.fillna("UNKNOWN").astype(str)+"|"+
            df.src_type.fillna("UNKNOWN").astype(str)+"|"+
            df.dst_type.fillna("UNKNOWN").astype(str))

def fit_lookup(train_df):
    # Label-conditioned, context-free event lookup. Trained on TRAIN proxy labels only;
    # this is an explicit shortcut/audit baseline, not a proposed detector.
    tr=train_df.copy(); tr["sig"]=event_type_signature(tr)
    stats=tr.groupby("sig").y_event.agg(["sum","count"])
    prior=float(tr.y_event.mean()) if len(tr) else 0.0
    return {"stats":stats,"prior":prior,"alpha":20.0}

def score_lookup(df,model):
    sig=event_type_signature(df)
    st=model["stats"]; a=model["alpha"]; pr=model["prior"]
    cnt=sig.map(st["count"]).fillna(0).to_numpy(float); pos=sig.map(st["sum"]).fillna(0).to_numpy(float)
    return (pos+a*pr)/(cnt+a)

def fit_event_frequency(train_df):
    # PIDSBench-inspired train-only lookup of coarse (source type, operation, destination type)
    # event-category frequency. This is an adaptation, not an exact PIDSBench reproduction.
    sig=event_type_signature(train_df); vc=sig.value_counts()
    return {"freq":vc.to_dict(),"total":max(1,int(vc.sum())),"vocab":max(1,len(vc))}

def score_event_frequency(df,model):
    sig=event_type_signature(df); c=sig.map(model["freq"]).fillna(0).to_numpy(float)
    return -np.log((c+0.5)/(model["total"]+0.5*(model["vocab"]+1)))

def fit_allowlist(train_df):
    # Exact directed entity-operation triples seen in TRAIN form an allowlist.
    sig=(train_df.src_id.astype(str)+"|"+train_df.operation.fillna("UNKNOWN").astype(str)+"|"+train_df.dst_id.astype(str))
    vc=sig.value_counts(); total=max(1,int(vc.sum())); vocab=max(1,len(vc))
    return {"freq":vc.to_dict(),"total":total,"vocab":vocab}

def score_allowlist(df,model):
    sig=df.src_id.astype(str)+"|"+df.operation.fillna("UNKNOWN").astype(str)+"|"+df.dst_id.astype(str)
    c=sig.map(model["freq"]).fillna(0).to_numpy(float)
    # Unseen triples receive the largest novelty score; rare known triples are ranked next.
    return -np.log((c+0.5)/(model["total"]+0.5*(model["vocab"]+1)))

def fit_iforest(X,seed=SEED):
    model=IsolationForest(n_estimators=N_ESTIMATORS,max_samples=min(IF_MAX_SAMPLES,len(X)),contamination="auto",random_state=seed,n_jobs=2)
    model.fit(X)
    return model

def score_iforest_ensemble(models,X):
    return np.mean(np.vstack([-m.score_samples(X) for m in models]),axis=0)

def aggregate_nodes(df,scores):
    z=pd.DataFrame({"src_id":df.src_id.astype(str).to_numpy(),"dst_id":df.dst_id.astype(str).to_numpy(),"score":np.asarray(scores,float)})
    a=pd.concat([z[["src_id","score"]].rename(columns={"src_id":"node_id"}),z[["dst_id","score"]].rename(columns={"dst_id":"node_id"})],ignore_index=True)
    return a.groupby("node_id",as_index=False).score.max()

def aggregate_windows(df,scores,label_col="y_attack_window_proxy"):
    z=pd.DataFrame({"window_id":df.window_id.astype(str).to_numpy(),"score":np.asarray(scores,float),"label":df[label_col].astype(int).to_numpy()})
    return z.groupby("window_id",as_index=False).agg(score=("score","max"),label=("label","max"),events=("label","size"))

# ----------------------------------- OBSERVATION FAULT SIMULATOR -----------------------------------
FAULT_MODES=["random_event_loss","burst_loss","source_specific_loss","event_type_dependent_loss","delayed_events","clock_drift","incomplete_attributes"]
DROP_MODES={"random_event_loss","burst_loss","source_specific_loss","event_type_dependent_loss"}

def simulate_fault(df,mode,severity,seed):
    rng=np.random.default_rng(seed); d=init_observation_columns(df)
    d["_fault_event"] = False
    hidden=d.iloc[0:0].copy(); target=int(round(len(d)*float(severity)))
    if mode in DROP_MODES and len(d):
        if mode=="random_event_loss":
            mask=rng.random(len(d))<severity
        elif mode=="burst_loss":
            # Remove a contiguous chronological slice inside one uninterrupted run
            # of adjacent 15-minute windows. This keeps the corruption temporally
            # bursty without accidentally deleting an entire short validation day.
            ts = pd.to_datetime(d.ts_utc, utc=True)
            bins = (ts.astype("int64") // (900 * 10**9)).to_numpy(dtype=np.int64)
            unique_bins = np.unique(bins)
            runs = []
            if len(unique_bins):
                run_start = 0
                for j in range(1, len(unique_bins)):
                    if unique_bins[j] != unique_bins[j - 1] + 1:
                        runs.append(unique_bins[run_start:j])
                        run_start = j
                runs.append(unique_bins[run_start:])
            row_groups = []
            for run in runs:
                ix = np.flatnonzero(np.isin(bins, run))
                if len(ix):
                    ix = ix[np.argsort(ts.iloc[ix].astype("int64").to_numpy(), kind="mergesort")]
                    row_groups.append(ix)
            if row_groups:
                eligible = [ix for ix in row_groups if len(ix) >= max(1, target)]
                pool = eligible if eligible else [max(row_groups, key=len)]
                chosen_group = pool[int(rng.integers(0, len(pool)))]
                n_drop = min(max(1, target), len(chosen_group), max(0, len(d) - 1))
                mask = np.zeros(len(d), dtype=bool)
                if n_drop > 0:
                    start_ix = int(rng.integers(0, len(chosen_group) - n_drop + 1))
                    mask[chosen_group[start_ix:start_ix + n_drop]] = True
            else:
                mask = np.zeros(len(d), dtype=bool)
        elif mode=="source_specific_loss":
            freq=d.src_id.astype(str).value_counts()
            source_order=freq.index.to_numpy().copy(); rng.shuffle(source_order)
            chosen=[]; removed=0
            for src in source_order:
                chosen.append(src); removed+=int(freq.loc[src])
                if removed>=target: break
            mask=d.src_id.astype(str).isin(chosen).to_numpy()
        else:
            # Higher loss probability for some event categories, but retain part of
            # every category. This avoids an unrealistic all-or-nothing operation filter.
            ops=d.operation.fillna("UNKNOWN").astype(str)
            counts=ops.value_counts()
            rank=counts.rank(method="average",pct=True)
            weights={op:float(0.5+1.5*(1-rank.loc[op])) for op in counts.index}
            w=np.array([weights.get(op,1.0) for op in ops],dtype=float)
            mean_w=float(w.mean()) if len(w) else 1.0
            probs=np.clip(float(severity)*w/max(mean_w,1e-9),0.0,0.95)
            mask=rng.random(len(d))<probs
        # Keep at least one event available for downstream model scoring. This is
        # important for short validation blocks and highly concentrated sources.
        if len(d) and np.asarray(mask, dtype=bool).all():
            mask = np.asarray(mask, dtype=bool).copy()
            mask[int(rng.integers(0, len(mask)))] = False
        d.loc[mask,"_fault_event"]=True
        hidden=d.loc[mask].copy(); d=d.loc[~mask].copy()
    elif mode=="delayed_events":
        affected=rng.random(len(d))<severity
        delays=rng.uniform(30,600,size=len(d))
        d.loc[affected,"arrival_ts"] = d.loc[affected,"arrival_ts"] + pd.to_timedelta(delays[affected],unit="s")
        d.loc[affected,"_fault_event"]=True
    elif mode=="clock_drift":
        # Per-source clock offset plus slow drift. Only observed timestamp is changed;
        # original event timestamp and label are preserved for evaluation.
        srcs=d.src_id.astype(str).unique(); affected=set(rng.choice(srcs,size=max(1,int(len(srcs)*min(0.5,severity))),replace=False).tolist()) if len(srcs) else set()
        t0=d.ts_utc.min() if len(d) else pd.Timestamp.now(tz="UTC")
        span=max(1.0,(d.ts_utc.max()-t0).total_seconds()) if len(d) else 1.0
        for src in affected:
            ix=d.index[d.src_id.astype(str)==src]
            off=float(rng.uniform(-1,1)*max(30.0,600.0*severity))
            progress=(d.loc[ix,"ts_utc"]-t0).dt.total_seconds().to_numpy()/span
            drift=off + progress*off*0.5
            d.loc[ix,"obs_ts"]=d.loc[ix,"obs_ts"]+pd.to_timedelta(drift,unit="s")
            d.loc[ix,"_fault_event"]=True
    elif mode=="incomplete_attributes":
        for col in ["operation","src_type","dst_type"]:
            mask=rng.random(len(d))<severity
            d.loc[mask,f"{col}_missing"]=True
            d.loc[mask,col]=None
            d.loc[mask,"_fault_event"]=True
    else:
        raise ValueError(f"Unknown fault mode {mode}")
    d["obs_ts"]=pd.to_datetime(d.obs_ts,utc=True,errors="coerce")
    d["arrival_ts"]=pd.to_datetime(d.arrival_ts,utc=True,errors="coerce")
    achieved=(len(hidden)/max(1,len(df))) if mode in DROP_MODES else float(d._fault_event.mean()) if len(d) else 0.0
    meta={"mode":mode,"requested_severity":float(severity),"actual_drop_fraction":float(len(hidden)/max(1,len(df))),"affected_observed_fraction":float(d._fault_event.mean()) if len(d) else 0.0,"input_events":int(len(df)),"observed_events":int(len(d)),"hidden_events":int(len(hidden)),"achieved_fault_fraction":float(achieved)}
    return d,hidden,meta

# ----------------------------------- RELIABILITY CLASSIFIER ----------------------------------------
def train_reliability_model(train_df,refstats,seed):
    rng=np.random.default_rng(seed); Xs=[]; ys=[]
    clean=init_observation_columns(train_df)
    _,_,xclean=build_feature_bundle(clean,refstats)
    n=min(MAX_FAULT_TRAIN_ROWS_PER_EPISODE,len(xclean))
    ix=rng.choice(len(xclean),size=n,replace=False) if len(xclean)>n else np.arange(len(xclean))
    Xs.append(xclean.iloc[ix].to_numpy(np.float32)); ys.append(np.zeros(len(ix),dtype=np.int8))
    # The classifier learns whether the observation stream looks degraded from synthetic episodes.
    # It never receives attack labels, node ground truth, fault mode or injected severity as features.
    for j,mode in enumerate(FAULT_MODES):
        corrupt,_,_=simulate_fault(train_df,mode,0.25,seed+100+j)
        if len(corrupt)<10: continue
        _,_,xo=build_feature_bundle(corrupt,refstats)
        n=min(MAX_FAULT_TRAIN_ROWS_PER_EPISODE,len(xo))
        ix=rng.choice(len(xo),size=n,replace=False) if len(xo)>n else np.arange(len(xo))
        Xs.append(xo.iloc[ix].to_numpy(np.float32)); ys.append(np.ones(len(ix),dtype=np.int8))
    X=np.vstack(Xs); y=np.concatenate(ys)
    if len(np.unique(y))<2: raise RuntimeError("Reliability training did not produce both clean and degraded samples")
    if len(y)>MAX_FAULT_MODEL_TRAIN_ROWS:
        keep0=np.where(y==0)[0]; keep1=np.where(y==1)[0]
        take0=rng.choice(keep0,size=min(len(keep0),MAX_FAULT_MODEL_TRAIN_ROWS//2),replace=False)
        take1=rng.choice(keep1,size=min(len(keep1),MAX_FAULT_MODEL_TRAIN_ROWS-len(take0)),replace=False)
        keep=np.concatenate([take0,take1]); X=X[keep]; y=y[keep]
    model=RandomForestClassifier(n_estimators=100,max_depth=14,min_samples_leaf=10,class_weight="balanced_subsample",n_jobs=2,random_state=seed)
    model.fit(X,y)
    return model

# ----------------------------------- SECURITY-AWARE QUERY SCORING ----------------------------------
def query_recovery(hidden,picked_nodes,gt_nodes):
    pick=set(map(str,picked_nodes))
    if hidden.empty or not pick:
        return {"hidden_events_available":int(len(hidden)),"hidden_events_recovered":0,"hidden_event_recovery_rate":0.0,"recovered_positive_events":0,"hidden_positive_events":int(hidden.y_event.sum()) if len(hidden) else 0,"hidden_attack_event_recall":0.0,"recovered_event_precision":0.0,"mapped_gt_nodes_recovered":0}
    mask=hidden.src_id.astype(str).isin(pick)|hidden.dst_id.astype(str).isin(pick)
    rec=hidden.loc[mask]
    positives=int(hidden.y_event.sum()); recpos=int(rec.y_event.sum())
    endpoints=set(rec.src_id.astype(str))|set(rec.dst_id.astype(str))
    return {"hidden_events_available":int(len(hidden)),"hidden_events_recovered":int(len(rec)),"hidden_event_recovery_rate":float(len(rec)/max(1,len(hidden))),
        "recovered_positive_events":recpos,"hidden_positive_events":positives,"hidden_attack_event_recall":float(recpos/max(1,positives)),
        "recovered_event_precision":float(rec.y_event.mean()) if len(rec) else 0.0,"mapped_gt_nodes_recovered":int(len(endpoints & set(gt_nodes)))}

# ----------------------------------- FAIR BASELINES + RELIABILITY TRAINING --------------------------
BASELINE_ROWS=[]; BASELINE_CI=[]; BASELINE_SEED_ROWS=[]; MODEL_BUNDLES={}; FAULT_ROWS=[]; QUERY_ROWS=[]; PIDSMaker_ROWS=[]
for si,s in enumerate(DATASETS):
    name=s["name"]; full=RAW[name]
    tr=full[full.split=="train"].copy(); va=full[full.split=="validation"].copy(); te=full[full.split=="test"].copy()
    if min(len(tr),len(va),len(te))==0: raise RuntimeError(f"Empty split in {name}")
    refs=train_reference_stats(tr)

    # Build the exact same clean V2 causal activity features (31 columns).
    tr_obs=init_observation_columns(tr); va_obs=init_observation_columns(va); te_obs=init_observation_columns(te)
    all_clean=init_observation_columns(full)
    feat_clean,Xall,Xobsall=build_feature_bundle(all_clean,refs)
    trf=feat_clean[feat_clean.split=="train"].copy(); vaf=feat_clean[feat_clean.split=="validation"].copy(); tef=feat_clean[feat_clean.split=="test"].copy()
    Xtr=Xall.loc[trf.index,ACT_COLS]; Xva=Xall.loc[vaf.index,ACT_COLS]; Xte=Xall.loc[tef.index,ACT_COLS]
    # Use indices after sort; labels are already carried in the sorted frame.
    ytr=trf.y_event.to_numpy(int); yva=vaf.y_event.to_numpy(int); yte=tef.y_event.to_numpy(int)
    if len(Xtr)!=len(trf) or len(Xva)!=len(vaf) or len(Xte)!=len(tef): raise RuntimeError("Feature/split alignment failure")

    # Baselines use identical sampled records, labels, dates and validation-only thresholds.
    # Isolation Forest is repeated over three seeds; the reported main score is their mean.
    tfit=time.perf_counter(); ifms=[fit_iforest(Xtr,seed+si*100) for seed in MODEL_SEEDS]
    lookup=fit_lookup(trf); event_freq=fit_event_frequency(trf); allow=fit_allowlist(trf)
    val_scores={
        "event_label_lookup":score_lookup(vaf,lookup),
        "event_signature_frequency":score_event_frequency(vaf,event_freq),
        "train_edge_allowlist":score_allowlist(vaf,allow),
        "isolation_forest":score_iforest_ensemble(ifms,Xva),
    }
    test_scores={
        "event_label_lookup":score_lookup(tef,lookup),
        "event_signature_frequency":score_event_frequency(tef,event_freq),
        "train_edge_allowlist":score_allowlist(tef,allow),
        "isolation_forest":score_iforest_ensemble(ifms,Xte),
    }
    thresholds={k:qtile(v) for k,v in val_scores.items()}
    # Preserve per-seed IF results so readers can inspect instability rather than only the mean.
    for model_seed,ifm_seed in zip(MODEL_SEEDS,ifms):
        seed_val=-ifm_seed.score_samples(Xva); seed_test=-ifm_seed.score_samples(Xte)
        seed_met=calc_metrics(yte,seed_test,qtile(seed_val))
        seed_met.update({"dataset":name,"model":"isolation_forest","seed":model_seed,"granularity":"event_endpoint_proxy"})
        BASELINE_SEED_ROWS.append(seed_met)
    # Train reliability classifier from clean + independent synthetic train-stream faults.
    rfault=train_reliability_model(tr,refs,SEED+500+si)
    xobs_val=Xobsall.loc[vaf.index,OBS_COLS].to_numpy(np.float32)
    xobs_test=Xobsall.loc[tef.index,OBS_COLS].to_numpy(np.float32)
    pval=rfault.predict_proba(xobs_val)[:,1]; ptest=rfault.predict_proba(xobs_test)[:,1]
    act_rank_val=percentile_rank(val_scores["isolation_forest"],val_scores["isolation_forest"])
    act_rank_test=percentile_rank(val_scores["isolation_forest"],test_scores["isolation_forest"])
    trust_val=act_rank_val*(1-pval)
    trust_test=act_rank_test*(1-ptest)
    invest_val=0.6*act_rank_val+0.4*pval
    invest_test=0.6*act_rank_test+0.4*ptest
    thresholds["trust_adjusted"] = qtile(trust_val)
    thresholds["investigation_priority"] = qtile(invest_val)

    scores_clean={**test_scores,"trust_adjusted":trust_test,"investigation_priority":invest_test}
    val_for_threshold={**val_scores,"trust_adjusted":trust_val,"investigation_priority":invest_val}
    for model_name,sc in scores_clean.items():
        met=calc_metrics(yte,sc,thresholds[model_name])
        met.update({"dataset":name,"platform":s["platform"],"model":model_name,"granularity":"event_endpoint_proxy","scenario":"clean","threshold_policy":"99th percentile of validation-only score; no validation labels used"})
        BASELINE_ROWS.append(met)
        lo,hi=group_bootstrap_ap(yte,sc,tef.window_id.to_numpy(),seed=SEED+si)
        top_ci=group_bootstrap_topk(yte,sc,tef.window_id.to_numpy(),k=100,seed=SEED+si)
        BASELINE_CI.append({"dataset":name,"model":model_name,"scenario":"clean","ap_ci95_low":lo,"ap_ci95_high":hi,**top_ci,"bootstrap_unit":"15-minute window"})

    # Node-level metrics (comparable to PIDS node-level evaluation, while retaining proxy-label caveat).
    for model_name,sc in scores_clean.items():
        vnode=aggregate_nodes(vaf, val_for_threshold[model_name]); tnode=aggregate_nodes(tef,sc)
        gt=GT[name]["nodes"]
        vnode["label"]=vnode.node_id.isin(gt).astype(int); tnode["label"]=tnode.node_id.isin(gt).astype(int)
        thn=qtile(vnode.score)
        nm=calc_metrics(tnode.label.to_numpy(),tnode.score.to_numpy(),thn)
        nm.update({"dataset":name,"platform":s["platform"],"model":model_name,"scenario":"clean","granularity":"observed_node"})
        BASELINE_ROWS.append(nm)
        vwin=aggregate_windows(vaf,val_for_threshold[model_name]); twin=aggregate_windows(tef,sc)
        wth=qtile(vwin.score)
        wm=calc_metrics(twin.label.to_numpy(),twin.score.to_numpy(),wth)
        wm.update({"dataset":name,"platform":s["platform"],"model":model_name,"scenario":"clean","granularity":"15m_attack_window_proxy",
                   "window_positive_count":int(twin.label.sum()),"window_count":int(len(twin)),
                   "label_definition":"window contains an event touching a ThreaTrace node inside configured attack time window; sparse proxy"})
        BASELINE_ROWS.append(wm)

    MODEL_BUNDLES[name]={"iforests":ifms,"lookup":lookup,"event_frequency":event_freq,"allowlist":allow,"reliability":rfault,"refs":refs,"thresholds":thresholds,"test_event_scores":scores_clean,"test_fault_probability":ptest,"test_investigation_score":invest_test,"test_frame":tef,"train_obs":tr_obs,"validation_obs":va_obs,"test_obs":te_obs,"test_hidden":None}
    joblib.dump({"iforests":ifms,"lookup":lookup,"event_frequency":event_freq,"allowlist":allow,"reliability_model":rfault,"activity_features":ACT_COLS,"observation_features":OBS_COLS,"thresholds":thresholds},OUT/"models"/f"{name.lower()}_models.joblib")
    print(f"{name}: AP label_lookup={safe_ap(yte,test_scores['event_label_lookup']):.4f}, signature_frequency={safe_ap(yte,test_scores['event_signature_frequency']):.4f}, edge_allowlist={safe_ap(yte,test_scores['train_edge_allowlist']):.4f}, IF_ensemble={safe_ap(yte,test_scores['isolation_forest']):.4f}, trust-adjusted={safe_ap(yte,trust_test):.4f}")

pd.DataFrame(BASELINE_ROWS).to_csv(OUT/"baseline_comparison_metrics.csv",index=False)
pd.DataFrame(BASELINE_CI).to_csv(OUT/"baseline_ap_bootstrap_ci.csv",index=False)
pd.DataFrame(BASELINE_SEED_ROWS).to_csv(OUT/"baseline_iforest_seed_sensitivity.csv",index=False)

# ----------------------------------- FAULT TESTS WITH FIXED ORIGINAL LABELS --------------------------
def score_scenario_stream(clean_history, corrupt_part, refs, model_bundle):
    combo=pd.concat([clean_history,corrupt_part],ignore_index=True)
    fd,xa,xo=build_feature_bundle(combo,refs)
    mask=fd.split.astype(str)=="test" if "test" in set(fd.split.astype(str)) else np.ones(len(fd),bool)
    # The caller sets faulted split to test/validation/train before calling.
    sub=fd.loc[mask].copy(); Xact=xa.loc[mask,ACT_COLS]; Xobs=xo.loc[mask,OBS_COLS]
    return sub,Xact,Xobs

for si,s in enumerate(DATASETS):
    name=s["name"]; full=RAW[name]; tr=full[full.split=="train"].copy(); va=full[full.split=="validation"].copy(); te=full[full.split=="test"].copy()
    bundle=MODEL_BUNDLES[name]; refs=bundle["refs"]; ifms=bundle["iforests"]; rfault=bundle["reliability"]
    tr_obs=bundle["train_obs"]; va_obs=bundle["validation_obs"]; te_obs=bundle["test_obs"]
    # Fit baseline model thresholds on clean validation as reference.
    # In each scenario also recompute a scenario-matched validation threshold using a separate seed.
    for mode in FAULT_MODES:
        severities=DROP_SEVERITIES if mode in DROP_MODES else [OTHER_FAULT_SEVERITY]
        for sev in severities:
            for rep in range(FAULT_REPEATS):
                seed=SEED+10000+si*1000+FAULT_MODES.index(mode)*100+int(sev*100)*10+rep
                # Corrupt validation independently and calibrate thresholds without looking at labels.
                cval,_,mval=simulate_fault(va,mode,sev,seed+1); cval["split"]="validation"
                val_combo=pd.concat([tr_obs,cval],ignore_index=True)
                vf, xv, ov=build_feature_bundle(val_combo,refs)
                vm=vf.split.astype(str)=="validation"
                vsub=vf.loc[vm].copy(); Xv=xv.loc[vm,ACT_COLS]; Ov=ov.loc[vm,OBS_COLS]
                v_activity=score_iforest_ensemble(ifms,Xv)
                v_fault=rfault.predict_proba(Ov.to_numpy(np.float32))[:,1]
                v_act_rank=percentile_rank(v_activity,v_activity)
                v_trust=v_act_rank*(1-v_fault)
                v_invest=0.6*v_act_rank+0.4*v_fault
                th_activity=qtile(v_activity); th_trust=qtile(v_trust); th_invest=qtile(v_invest)

                ctest,hidden,mtest=simulate_fault(te,mode,sev,seed+2); ctest["split"]="test"
                history=pd.concat([tr_obs,va_obs],ignore_index=True)
                combo=pd.concat([history,ctest],ignore_index=True)
                ff,xt,ot=build_feature_bundle(combo,refs)
                tm=ff.split.astype(str)=="test"
                tsub=ff.loc[tm].copy(); Xt=xt.loc[tm,ACT_COLS]; Ot=ot.loc[tm,OBS_COLS]
                y=tsub.y_event.to_numpy(int)
                act=score_iforest_ensemble(ifms,Xt); pf=rfault.predict_proba(Ot.to_numpy(np.float32))[:,1]
                ar=percentile_rank(v_activity,act)
                trust=ar*(1-pf); invest=0.6*ar+0.4*pf
                for model_name,score,threshold in [("activity_only",act,th_activity),("activity_plus_reliability",trust,th_trust),("dual_channel_investigation",invest,th_invest)]:
                    met=calc_metrics(y,score,threshold)
                    # Dropped records remain positive/negative in the fixed original test population.
                    n_all=len(te); p_all=int(te.y_event.sum()); p_ret=int(y.sum()); pred=(score>threshold).astype(int)
                    tp=int(((pred==1)&(y==1)).sum())
                    met.update({"dataset":name,"platform":s["platform"],"fault_mode":mode,"severity":sev,"repeat":rep,"model":model_name,
                        "observed_fraction":len(tsub)/max(1,n_all),"positive_retention_fraction":p_ret/max(1,p_all),
                        "full_population_recall":tp/max(1,p_all),"missed_positive_due_to_drop":max(0,p_all-p_ret),
                        "actual_drop_fraction":mtest["actual_drop_fraction"],"affected_observed_fraction":mtest["affected_observed_fraction"],
                        "validation_corruption_seed":seed+1,"test_corruption_seed":seed+2,
                        "label_policy":"fixed original ThreaTrace endpoint proxy; never recomputed after corruption"})
                    FAULT_ROWS.append(met)
                # Security-aware evidence acquisition is evaluated for event-drop scenarios only.
                if mode in DROP_MODES and len(hidden):
                    hidden=hidden.copy(); hidden["y_event"]=hidden.y_event.astype(int)
                    # Aggregate observed event suspicion/fault evidence to endpoint nodes.
                    nod_act=aggregate_nodes(tsub,ar); nod_fault=aggregate_nodes(tsub,pf)
                    nod_act=nod_act.rename(columns={"score":"activity_rank"}).merge(nod_fault.rename(columns={"score":"fault_probability"}),on="node_id",how="outer").fillna(0)
                    nod_act["security_aware_score"]=0.6*nod_act.activity_rank+0.4*nod_act.fault_probability
                    candidates=nod_act.node_id.astype(str).to_numpy()
                    score_map={r.node_id:r.activity_rank for r in nod_act.itertuples()}
                    sec_map={r.node_id:r.security_aware_score for r in nod_act.itertuples()}
                    rng=np.random.default_rng(seed+55)
                    for budget in QUERY_BUDGETS:
                        k=min(budget,len(candidates))
                        strategies={"activity_only":sorted(candidates,key=lambda n:score_map.get(n,0),reverse=True)[:k],"security_aware":sorted(candidates,key=lambda n:sec_map.get(n,0),reverse=True)[:k]}
                        random_metrics=[]
                        for rr in range(RANDOM_QUERY_REPEATS):
                            pick=rng.choice(candidates,size=k,replace=False).tolist() if k else []
                            random_metrics.append(query_recovery(hidden,pick,GT[name]["nodes"]))
                        for policy,pick in strategies.items():
                            qm=query_recovery(hidden,pick,GT[name]["nodes"]); qm.update({"dataset":name,"fault_mode":mode,"severity":sev,"repeat":rep,"policy":policy,"query_budget":budget})
                            QUERY_ROWS.append(qm)
                        if random_metrics:
                            rm=pd.DataFrame(random_metrics)
                            random_row={"dataset":name,"fault_mode":mode,"severity":sev,"repeat":rep,"policy":"random_mean","query_budget":budget}
                            for c in rm.columns:
                                mu,sd,lo,hi=mean_ci(rm[c].to_numpy())
                                random_row[c]=mu; random_row[c+"_std"]=sd; random_row[c+"_ci95_low"]=lo; random_row[c+"_ci95_high"]=hi
                            QUERY_ROWS.append(random_row)
                # Durable checkpoint after each completed dataset/mode/severity/repeat episode.
                pd.DataFrame(FAULT_ROWS).to_csv(OUT/"observation_fault_detection_metrics.csv",index=False)
                pd.DataFrame(QUERY_ROWS).to_csv(OUT/"security_aware_query_recovery.csv",index=False)
                print(f"[RQ2 progress] {name} | {mode} | severity={sev:.2f} | repeat={rep+1}/{FAULT_REPEATS} | episodes={len(FAULT_ROWS)//3} | elapsed={(time.perf_counter()-START)/60:.1f} min", flush=True)

pd.DataFrame(FAULT_ROWS).to_csv(OUT/"observation_fault_detection_metrics.csv",index=False)
pd.DataFrame(QUERY_ROWS).to_csv(OUT/"security_aware_query_recovery.csv",index=False)

# Mean, SD and 95% t-intervals over independent corruption repetitions.
fault_raw=pd.DataFrame(FAULT_ROWS); FAULT_CI_ROWS=[]; PAIRED_ROWS=[]
if not fault_raw.empty:
    group_cols=["dataset","fault_mode","severity","model"]
    for keys,g in fault_raw.groupby(group_cols):
        row=dict(zip(group_cols,keys))
        for metric in ["average_precision","roc_auc","full_population_recall","positive_retention_fraction","observed_fraction","mcc"]:
            mu,sd,lo,hi=mean_ci(g[metric].to_numpy())
            row[metric+"_mean"]=mu; row[metric+"_sd"]=sd; row[metric+"_ci95_low"]=lo; row[metric+"_ci95_high"]=hi
        row["n_repeats"]=int(g.repeat.nunique()); FAULT_CI_ROWS.append(row)
    pv=fault_raw.pivot_table(index=["dataset","fault_mode","severity","repeat"],columns="model",values=["average_precision","full_population_recall"],aggfunc="first")
    for ds,mode,sev in sorted(set((x[0],x[1],x[2]) for x in pv.index)):
        try: sub=pv.loc[(ds,mode,sev)]
        except Exception: continue
        for metric in ["average_precision","full_population_recall"]:
            if (metric,"activity_only") not in sub.columns or (metric,"activity_plus_reliability") not in sub.columns: continue
            delta=(sub[(metric,"activity_plus_reliability")]-sub[(metric,"activity_only")]).dropna()
            mu,sd,lo,hi=mean_ci(delta.to_numpy())
            PAIRED_ROWS.append({"dataset":ds,"fault_mode":mode,"severity":sev,"metric":metric,"paired_delta_reliability_minus_activity":mu,"delta_sd":sd,"delta_ci95_low":lo,"delta_ci95_high":hi,"n_paired_repeats":len(delta)})
pd.DataFrame(FAULT_CI_ROWS).to_csv(OUT/"observation_fault_repeated_ci.csv",index=False)
pd.DataFrame(PAIRED_ROWS).to_csv(OUT/"paired_activity_vs_reliability_effects.csv",index=False)

# Paired query-policy differences across repeated fault episodes; random baseline retains its
# per-episode 20-draw mean/SD/95% CI in security_aware_query_recovery.csv.
qraw=pd.DataFrame(QUERY_ROWS); QUERY_EFFECT_ROWS=[]
if not qraw.empty:
    nonrandom=qraw[qraw.policy.isin(["activity_only","security_aware"])]
    qp=nonrandom.pivot_table(index=["dataset","fault_mode","severity","repeat","query_budget"],columns="policy",values="hidden_attack_event_recall",aggfunc="first")
    for ds,mode,sev,budget in sorted(set((x[0],x[1],x[2],x[4]) for x in qp.index)):
        sub=qp.loc[(ds,mode,sev,slice(None),budget)]
        if "security_aware" not in sub or "activity_only" not in sub: continue
        delta=(sub["security_aware"]-sub["activity_only"]).dropna(); mu,sd,lo,hi=mean_ci(delta.to_numpy())
        QUERY_EFFECT_ROWS.append({"dataset":ds,"fault_mode":mode,"severity":sev,"query_budget":budget,"metric":"hidden_attack_event_recall","security_aware_minus_activity_only":mu,"delta_sd":sd,"delta_ci95_low":lo,"delta_ci95_high":hi,"n_paired_repeats":len(delta)})
pd.DataFrame(QUERY_EFFECT_ROWS).to_csv(OUT/"query_policy_paired_effects_ci.csv",index=False)


# ----------------------------------- STREAM-LEVEL RELIABILITY AUDIT ---------------------------------
# Computationally efficient replacement for the former nested block-rebuild experiment.
# The former implementation re-ran full-history causal feature engineering for every
# block x fault mode x severity x repeat (thousands of expensive sorts/groupbys). This
# duplicated RQ2 and was the principal avoidable runtime cost. RQ2 remains evaluated on
# the fixed event population above, with paired clean/faulted episodes and three repeats.
# Here we export an auditable stream-level summary from those already-computed episodes;
# we do NOT pretend this is an independent block-level calibration experiment.
STREAM_METRICS=[]; STREAM_BLOCK_ROWS=[]; STREAM_CI_ROWS=[]
_stream_source = pd.DataFrame(FAULT_ROWS)
if not _stream_source.empty:
    _stream_group = _stream_source.groupby(["dataset","fault_mode","severity","repeat"], as_index=False).agg(
        observed_fraction=("observed_fraction","mean"),
        positive_retention_fraction=("positive_retention_fraction","mean"),
        full_population_recall=("full_population_recall","mean"),
        actual_drop_fraction=("actual_drop_fraction","mean"),
        affected_observed_fraction=("affected_observed_fraction","mean"))
    for _r in _stream_group.to_dict("records"):
        _r["scope"] = "event-episode aggregation; derived from RQ2 paired corruption runs; not an independent block-level classifier test"
        STREAM_METRICS.append(_r)
    for _keys, _g in _stream_group.groupby(["dataset","fault_mode","severity"]):
        _row={"dataset":_keys[0],"fault_mode":_keys[1],"severity":_keys[2],"n_repeats":int(_g.repeat.nunique())}
        for _metric in ["observed_fraction","positive_retention_fraction","full_population_recall","actual_drop_fraction","affected_observed_fraction"]:
            _mu,_sd,_lo,_hi=mean_ci(_g[_metric].to_numpy())
            _row[_metric+"_mean"]=_mu; _row[_metric+"_sd"]=_sd; _row[_metric+"_ci95_low"]=_lo; _row[_metric+"_ci95_high"]=_hi
        STREAM_CI_ROWS.append(_row)
pd.DataFrame(STREAM_METRICS).to_csv(OUT/"observation_fault_stream_metrics_by_repeat.csv",index=False)
pd.DataFrame(STREAM_CI_ROWS).to_csv(OUT/"observation_fault_stream_metrics_summary.csv",index=False)
pd.DataFrame(STREAM_BLOCK_ROWS).to_csv(OUT/"audits"/"observation_fault_stream_block_predictions.csv",index=False)
print("[RQ2 stream audit] Derived stream-level retention/coverage summaries from completed paired episodes; skipped redundant full-history block rebuilds.", flush=True)

# ----------------------------------- COMPARABLE METRIC AVAILABILITY ---------------------------------
metric_availability=[
    {"metric":"Average Precision / PR-AUC","status":"AVAILABLE","why":"Computed from event- and node-level ThreaTrace endpoint-proxy labels."},
    {"metric":"ROC-AUC","status":"AVAILABLE","why":"Computed where both proxy classes occur."},
    {"metric":"Precision@10/50/100; Recall@10/50/100; AP@10/50/100","status":"AVAILABLE","why":"Fixed analyst-alert budget metrics; ranked over the same sampled test population."},
    {"metric":"F1 / balanced accuracy / MCC / FPR / FNR","status":"AVAILABLE","why":"Threshold uses the 99th percentile of validation scores; validation labels are not used."},
    {"metric":"Attack-event retention / full-population recall","status":"AVAILABLE","why":"Original test labels are held fixed; deleted positive events count as unrecoverable by that observation stream."},
    {"metric":"Brier / ECE","status":"AVAILABLE_WITH_CAVEAT","why":"Applied to the synthetic observation-fault classifier where computed; this is not calibration against real collector failures, anomaly scores or attack probabilities."},
    {"metric":"TW-EDP","status":"NOT_COMPUTABLE","why":"Requires attack-entity temporal/stage ordering; flat ThreaTrace UUID list does not provide per-entity attack stage."},
    {"metric":"TTPDP","status":"NOT_COMPUTABLE","why":"Requires entity-to-TTP annotations; no defensible entity/TTP mapping is supplied by this flat label file."},
    {"metric":"ADP","status":"NOT_COMPUTED","why":"This custom study does not implement PIDSMaker's official attack-centric ADP procedure; do not infer ADP from endpoint-proxy labels."},
    {"metric":"Time-to-detection / lead time","status":"NOT_COMPUTABLE","why":"Requires per-attack start/first-malicious-entity timestamps and stage ground truth."},
]
pd.DataFrame(metric_availability).to_csv(OUT/"metric_availability_and_limitations.csv",index=False)

# ----------------------------------- OFFICIAL PIDSMaker REFERENCE -----------------------------------
# PIDSMaker's official systems operate on the full graph population. We align calendar dates,
# ground-truth version and a label-free last-epoch policy, but do NOT merge scores into the V2 sample.
if RUN_OFFICIAL_PIDSMaker:
    official_spec=next(x for x in DATASETS if x["name"]==PIDSMaker_REFERENCE_DATASET)
    name=official_spec["name"]; split=SPLITS[name]
    if TOTAL_RAM_GB < PIDSMaker_MEMORY_GUARD_GB:
        note={"status":"SKIPPED_MEMORY_GUARD","system":PIDSMaker_REFERENCE_SYSTEM,"dataset":name,"total_ram_gb":TOTAL_RAM_GB,
              "required_ram_gb":PIDSMaker_MEMORY_GUARD_GB,"reason":"PIDSMaker recommends 32 GB RAM as ideal for most datasets; this full-graph reference is skipped on smaller runtimes to avoid an OOM crash."}
        PIDSMaker_ROWS.append(note)
        print("PIDSMaker official reference skipped by memory guard:",note)
    else:
        driver=OUT/"pidmaker_reference"/"run_official_pidmaker.py"
        official_metrics=OUT/"pidmaker_reference"/f"{PIDSMaker_REFERENCE_SYSTEM}_{name}_metrics.json"
        dates={"train_dates":split["train_dates"],"val_dates":[split["validation_date"]],"test_dates":split["test_dates"]}
        driver.write_text(textwrap.dedent(f'''\
            import os, sys, json\n            from pathlib import Path\n            from importlib import metadata\n            from pidsmaker.config.config import DATASET_DEFAULT_CONFIG\n            name={name!r}\n            DATASET_DEFAULT_CONFIG[name]["train_dates"]={split['train_dates']!r}\n            DATASET_DEFAULT_CONFIG[name]["val_dates"]={[split['validation_date']]!r}\n            DATASET_DEFAULT_CONFIG[name]["test_dates"]={split['test_dates']!r}\n            DATASET_DEFAULT_CONFIG[name]["unused_dates"]={split['excluded_available_dates']!r}\n            sys.argv=["pidsmaker",{PIDSMaker_REFERENCE_SYSTEM!r},name,
                "--evaluation.ground_truth_version=threatrace",
                "--evaluation.best_model_selection=last_epoch",
                "--evaluation.evaluate_selected_epoch_only=True",
                "--evaluation.save_figures=False",
                "--cpu"]\n            eps=metadata.entry_points()\n            ep=next((x for x in eps.select(group="console_scripts") if x.name=="pidsmaker"),None)\n            if ep is None: raise RuntimeError("pidsmaker console entry point not found")\n            ep.load()()\n        '''),encoding="utf-8")
        env=os.environ.copy(); env["PIDSMAKER_DATASETS_DIR"]=str(DATA_ROOT); env["PIDSMAKER_ARTIFACT_DIR"]=str(OUT/"pidmaker_reference"/"artifacts")
        env["OMP_NUM_THREADS"]="2"; env["MKL_NUM_THREADS"]="2"; env["CUDA_VISIBLE_DEVICES"]=""
        log=OUT/"pidmaker_reference"/f"{PIDSMaker_REFERENCE_SYSTEM}_{name}.log"
        cmd=[sys.executable,str(driver)]
        print("Running official PIDSMaker reference:",cmd)
        try:
            with open(log,"w",encoding="utf-8") as f:
                res=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,env=env,timeout=4*60*60,check=False)
            PIDSMaker_ROWS.append({"status":"COMPLETED" if res.returncode==0 else "FAILED","system":PIDSMaker_REFERENCE_SYSTEM,"dataset":name,
                "return_code":res.returncode,"log":str(log),"metrics_file":str(official_metrics) if official_metrics.exists() else None,"calendar_split":json.dumps(dates),
                "ground_truth":"threatrace","population":"full PIDSMaker graph population, not V2 140-events/15-min sampled population",
                "comparison_status":"external protocol-aligned reference; not a paired same-population score"})
        except subprocess.TimeoutExpired:
            PIDSMaker_ROWS.append({"status":"TIMEOUT","system":PIDSMaker_REFERENCE_SYSTEM,"dataset":name,"log":str(log),"comparison_status":"external reference only"})
else:
    PIDSMaker_ROWS.append({"status":"NOT_RUN_BY_CONFIGURATION","system":PIDSMaker_REFERENCE_SYSTEM,"dataset":PIDSMaker_REFERENCE_DATASET,
        "reason":"Set RUN_OFFICIAL_PIDSMaker=True in a >=32-GB RAM runtime. The official CLI and exact split override are implemented above."})
pd.DataFrame(PIDSMaker_ROWS).to_csv(OUT/"pidmaker_official_reference_status.csv",index=False)

# ----------------------------------- PLOTS ----------------------------------------------------------
def savefig(path):
    plt.tight_layout(); plt.savefig(path,dpi=170,bbox_inches="tight"); plt.show(); plt.close()

base=pd.DataFrame(BASELINE_ROWS)
if not base.empty and "granularity" in base.columns:
    ev=base[(base.granularity=="event_endpoint_proxy")]
    if not ev.empty:
        piv=ev.pivot_table(index="dataset",columns="model",values="average_precision",aggfunc="first")
        piv.plot(kind="bar",figsize=(12,5)); plt.ylabel("Average precision"); plt.title("Clean test: fair same-sample baselines")
        savefig(OUT/"figures"/"clean_baseline_ap.png")

fault=pd.DataFrame(FAULT_ROWS)
if not fault.empty:
    subset=fault.groupby(["dataset","fault_mode","severity","model"],as_index=False).agg(
        average_precision=("average_precision","mean"),full_population_recall=("full_population_recall","mean"),observed_fraction=("observed_fraction","mean"))
    subset.to_csv(OUT/"fault_mode_aggregates.csv",index=False)
    for ds,g in subset[subset.model.isin(["activity_only","activity_plus_reliability"])].groupby("dataset"):
        plt.figure(figsize=(12,5))
        for model,gg in g.groupby("model"):
            gg=gg.sort_values(["fault_mode","severity"])
            plt.plot(gg["fault_mode"]+" "+(gg["severity"]*100).round().astype(int).astype(str)+"%",gg.average_precision,marker="o",label=model)
        plt.xticks(rotation=45,ha="right"); plt.ylabel("AP on observed events"); plt.title(f"Observation fault robustness — {ds}"); plt.legend()
        savefig(OUT/"figures"/f"fault_robustness_{ds.lower()}.png")

qdf=pd.DataFrame(QUERY_ROWS)
if not qdf.empty:
    qagg=qdf.groupby(["dataset","fault_mode","severity","policy","query_budget"],as_index=False).agg(
        hidden_attack_event_recall=("hidden_attack_event_recall","mean"),hidden_event_recovery_rate=("hidden_event_recovery_rate","mean"),
        recovered_event_precision=("recovered_event_precision","mean"))
    qagg.to_csv(OUT/"security_aware_query_aggregates.csv",index=False)

# ----------------------------------- EXPERIMENT CONFIG / SUMMARY ------------------------------------
config={
    "study":"NEXUS observation reliability extension; preserve V2 as frozen baseline",
    "run_stamp":RUN_STAMP,"seed":SEED,"datasets":[x["name"] for x in DATASETS],
    "sample_cap_per_15m":MAX_EVENTS_PER_15M,"split_policy":"exact same strict-forward date selection as NEXUS V2",
    "threshold_policy":f"{THRESHOLD_QUANTILE:.3f} validation score quantile; no validation labels used",
    "fault_modes":FAULT_MODES,"drop_severities":DROP_SEVERITIES,"non_drop_fault_severity":OTHER_FAULT_SEVERITY,
    "fault_repeats":FAULT_REPEATS,"query_budgets":QUERY_BUDGETS,"random_query_repeats":RANDOM_QUERY_REPEATS,
    "activity_features":ACT_COLS,"observation_features":OBS_COLS,
    "baseline_models":["event_label_lookup (supervised proxy-label audit)","event_signature_frequency (PIDSBench-inspired train-only coarse event-category rarity; not exact reproduction)","train_edge_allowlist (exact train-seen src-operation-dst triple rarity)","IsolationForest ensemble (3 seeds)"],
    "labels":"ThreaTrace node list; events labelled by source/destination endpoint touch; event labels are proxies",
    "security_aware_definition":"activity anomaly percentile * (1 - synthetic observation-fault probability)",
    "investigation_priority_definition":"0.6 * activity anomaly percentile + 0.4 * synthetic observation-fault probability",
    "PIDSMaker_official_reference_enabled":RUN_OFFICIAL_PIDSMaker,"PIDSMaker_reference_system":PIDSMaker_REFERENCE_SYSTEM,
    "PIDSMaker_memory_guard_gb":PIDSMaker_MEMORY_GUARD_GB,
    "RAM_total_gb":TOTAL_RAM_GB,"RAM_final_rss_gb":rss_gb(),
    "limitations":[
        "No real collector fault ground truth; observation-fault model is trained/tested on synthetic episodes. Stream-level audit is aggregated from paired event episodes, not an independent temporal-block test.",
        "Source-specific loss uses event src_id as a source proxy, not a verified collector identifier.",
        "Source/window-rate observability features may confound collector loss with genuine workload changes.",
        "The coarse event-signature frequency baseline is inspired by recent lookup-table audits, not an exact implementation of PIDSBench.",
        "Event-type-dependent loss uses operation labels as an event category proxy.",
        "ThreaTrace node UUID list does not give exact event truth; event labels are endpoint proxies.",
        "TW-EDP and TTPDP not computed without entity stage/TTP annotations.",
        "Official PIDSMaker full-graph run is not paired to the V2 sampled event population and is skipped below the 32-GB RAM guard.",
        "Clock drift and event delay are simulated; no live collector clock telemetry is present.",
        "Source Parquet is read by DuckDB; sampled audit exports use gzip CSV to avoid PyArrow ABI dependency."
    ]
}
(OUT/"experiment_config.json").write_text(json.dumps(config,indent=2,default=str),encoding="utf-8")

summary=[]
summary.append("# NEXUS — Observation Reliability Extension Study")
summary.append(f"Run: `{RUN_STAMP}`")
summary.append(f"Total sampled events: {sum(len(x) for x in RAW.values()):,}")
summary.append(f"Total runtime: {(time.perf_counter()-START)/60:.2f} minutes")
summary.append(f"Final RSS: {rss_gb():.2f} GB")
summary.append("\n## Clean baseline comparisons\n")
if not base.empty:
    ev=base[base.get("granularity",pd.Series(index=base.index,dtype=str))=="event_endpoint_proxy"]
    if not ev.empty: summary.append(ev[["dataset","model","average_precision","roc_auc","precision_at_100","recall_at_100","mcc"]].to_string(index=False))
if BASELINE_SEED_ROWS:
    summary.append("\n### Isolation Forest seed sensitivity\n")
    summary.append(pd.DataFrame(BASELINE_SEED_ROWS).groupby("dataset").average_precision.agg(["mean","std","min","max"]).to_string())
summary.append("\n## Observation-fault results\n")
if not fault.empty:
    agg=fault.groupby(["dataset","fault_mode","severity","model"],as_index=False).agg(AP=("average_precision","mean"),full_pop_recall=("full_population_recall","mean"),observed_fraction=("observed_fraction","mean"))
    summary.append(agg.head(50).to_string(index=False))
summary.append("\n## Stream-level observability audit (derived from paired event episodes)\n")
if STREAM_CI_ROWS: summary.append(pd.DataFrame(STREAM_CI_ROWS).head(50).to_string(index=False))
summary.append("\n## Security-aware evidence acquisition\n")
if not qdf.empty: summary.append(qagg.head(40).to_string(index=False))
summary.append("\n## Interpretation limits\n")
summary.extend(["- This is a contribution-oriented study, not a claim that NEXUS solves provenance IDS.",
    "- A reliability gain is supported only if activity-plus-reliability improves paired results over activity-only across repeated fault episodes, with confidence intervals and without losing clean performance.",
    "- Synthetic fault diagnosis is not real-world collector validation.",
    "- The same event population/splits/labels are used for the event lookup, allowlist, IF and reliability-aware comparisons.",
    "- The official PIDSMaker run, if executed, is a full-graph reference and must not be presented as a paired same-sample score.",
    "- No per-entity attack stages/TTP labels are available; TW-EDP/TTPDP/time-to-detection are not computed."])
(OUT/"research_summary.md").write_text("\n".join(summary),encoding="utf-8")

# ----------------------------------- PACKAGE --------------------------------------------------------
import zipfile
zip_path=Path("/content/NEXUS_OBSERVATION_RELIABILITY_STUDY_RESULTS.zip")
if zip_path.exists(): zip_path.unlink()
with zipfile.ZipFile(zip_path,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=5) as zf:
    for f in OUT.rglob("*"):
        if f.is_file(): zf.write(f,arcname=str(Path(OUT.name)/f.relative_to(OUT)))

print("\n"+"="*108)
print("NEXUS OBSERVATION-RELIABILITY STUDY COMPLETE")
print("="*108)
print("Output directory:",OUT)
print("ZIP archive:",zip_path)
print("Total events:",sum(len(x) for x in RAW.values()))
print("Final RSS GB:",round(rss_gb(),2))
print("Runtime minutes:",round((time.perf_counter()-START)/60,2))
pd.DataFrame(globals().get("STAGES", [])).to_csv(OUT/"stage_timing.csv", index=False)
print("\nClean baseline metrics:")
if not base.empty: display(base.head(30))
print("\nObservation robustness metrics:")
if not fault.empty: display(fault.head(30))
print("\nStream-level reliability metrics:")
display(pd.DataFrame(STREAM_METRICS))
print("\nSecurity-aware evidence acquisition:")
if not qdf.empty: display(qdf.head(30))
print("\nPIDSMaker official reference status:")
display(pd.DataFrame(PIDSMaker_ROWS))
print("\nSummary:")
print((OUT/"research_summary.md").read_text(encoding="utf-8"))