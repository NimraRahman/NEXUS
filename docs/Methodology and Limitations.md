# Methodology, Label Semantics and Limitations

## Datasets and source
NEXUS uses DARPA Transparent Computing Engagement 3 (E3) Parquet datasets accessed through PIDSMaker-compatible data/configuration: FIVEDIRECTIONS_E3 (Windows), THEIA_E3 (Linux), CADETS_E3 (FreeBSD). ThreaTrace annotations identify node UUIDs. UUIDs are mapped to PIDSMaker index_id values before deriving event endpoints.

## Sample and temporal splits
The principal V2/RQ3 population contains 277,656 sampled events. FiveDirections: 80,640 (train 40,320; validation 13,440; test 26,880). THEIA: 63,316 (train 28,420; validation 5,356; test 29,540). CADETS: 133,700 (train 81,760; validation 13,440; test 38,500).

A deterministic maximum of 140 sampled events per 15-minute stratum was used. Splits are chronological/strict-forward with a documented validation fallback for FiveDirections. Models are fitted on training data; validation is used for calibration/threshold selection.

## Label semantics
ThreaTrace ground truth is node-level. NEXUS endpoint-event labels are derived positives if either event endpoint maps to a labelled ThreaTrace node. They are endpoint-touch event proxies, not official edge-level or independently verified event-level attack ground truth. Unlabelled nodes are not guaranteed benign. Window labels aggregate endpoint proxy labels.

## Fault injection
Synthetic cases include random event deletion, burst loss, event-type-dependent loss, source-specific loss, delayed events, clock drift and incomplete attributes. These are controlled manipulations. They do not measure actual collector-failure prevalence or validate a real-world fault process.

## Evidence recovery oracle
RQ3A/RQ3B use an independent retained-reference/backfill oracle. When a selected node is queried, the evaluator returns incident reference-population records, including records hidden by synthetic deletion. This assumes another source retains those records. It does not reconstruct records permanently deleted from the same lossy collector.

## Budget definitions
- RQ3A counts distinct observed endpoint nodes.
- RQ3B counts unique reference event records inspected, deduplicated by event_row_id; repeated returns are tracked separately.

These budgets are different. A selected high-degree node can return more records than a low-degree node. Policy ranking under node counts is not directly comparable with ranking under unique-record limits.

## Pagination robustness
Chronological, seeded-random and time-stratified-15m response orders are applied within a node's reference events. Chronological mode exactly reproduced the prior RQ3B results for 13,500 metric rows (maximum absolute difference zero). Alternative orders change which record prefix fits inside a fixed unique-record budget.

## Replication and inference
RQ3A and RQ3B use 25 corruption repetitions per dataset/fault/severity (675 episodes total). Twenty random node orderings are averaged within an episode; they are not independent corruption repetitions. Paired comparisons and stratified bootstrap intervals use episode-level paired conditions. Pagination reports 90 Holm-adjusted comparisons; see STATISTICAL_INTERPRETATION.md for two p-value/CI discrepancies.

## Scope limitations
- Post-window forensic triage simulation, not real-time event-by-event SOC response.
- No independent event-level attack truth and insufficient attack-stage/TTP labels to calculate TTP detection-delay metrics.
- No real collector fault telemetry; synthetic fault labels only.
- No production-grade independent evidence store; the oracle is an evaluation abstraction.
- Cross-domain comparisons confound OS, dataset, workload, semantic completeness, campaign and date.
- Do not compare to published systems unless dataset revision, split, label, counted unit and metric definition match.
