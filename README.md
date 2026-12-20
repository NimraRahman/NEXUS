# NEXUS

**Budget-Aware Security Evidence Acquisition under Incomplete Provenance Observations**

NEXUS is a completed empirical research prototype studying how missing, delayed, and unreliable host telemetry affects provenance-based intrusion detection and post-alert evidence acquisition. It evaluates DARPA Transparent Computing Engagement 3 (E3) data from **Windows (FIVEDIRECTIONS), Linux (THEIA), and FreeBSD (CADETS)**.

> **Research positioning:** NEXUS is not a state-of-the-art or production-ready provenance IDS. Its strongest contributions are empirical and methodological: observation-fault analysis, evaluation-budget semantics, platform-dependent acquisition results, and pagination-order sensitivity.

## Research programme and completion status

| Stage | Scope | Evidence status |
|---|---|---|
| Exploratory V1 | Early event/window ranking, synthetic fault diagnosis, trust gating, EIG targeting, cross-dataset transfer | Executed exploratory run; weak/unstable detection and acquisition results |
| HGNN prototype | Heterogeneous GraphSAGE model on a synthetic DARPA-inspired graph | Notebook retained as **unexecuted exploratory code**; not a completed result |
| V2 | Event/node/window anomaly ranking; event-loss robustness; selective prediction; EIG; leave-one-dataset-out transfer; resource profile | Executed and completed |
| Observation Reliability Extension | Clean baselines plus seven injected observation-fault families | Executed and completed; mixed platform-specific results |
| RQ3A | Activity, reliability, combined, degree, and random policies under fixed node-query budgets | 675/675 episodes completed |
| RQ3B | Same policies under equal unique-record inspection budgets | 675/675 episodes completed |
| Pagination robustness | Chronological, seeded-random, and 15-minute stratified within-node response order | 675/675 episodes; exact chronological replay |

The complete results and contributions are in [docs/PROJECT_RESULTS_AND_CONTRIBUTIONS.md](docs/PROJECT_RESULTS_AND_CONTRIBUTIONS.md). The comparison with **17 other 2026 studies** is in [docs/2026_LITERATURE_COMPARISON.md](docs/2026_LITERATURE_COMPARISON.md).

## Main quantitative findings

### V2 three-platform event ranking

The corrected V2 run sampled 277,656 events, including 94,920 test events. Positive events are ThreaTrace **endpoint-touch proxies**, not independently verified malicious-event labels.

| Dataset | Proxy prevalence | AP | ROC-AUC | Frozen-threshold F1 | Balanced accuracy |
|---|---:|---:|---:|---:|---:|
| FiveDirections (Windows) | 0.1128 | 0.1200 | 0.5643 | 0.0232 | 0.4955 |
| THEIA (Linux) | 0.0159 | 0.1316 | 0.9256 | 0.2466 | 0.7374 |
| CADETS (FreeBSD) | 0.1387 | 0.1309 | 0.5206 | 0.0117 | 0.4967 |

THEIA has the clearest ranking signal. FiveDirections is only marginally above its proxy-prevalence AP reference, while CADETS is slightly below. The project does not establish a strong three-platform detector.

### Leave-one-dataset-out transfer

| Held-out target | AP | ROC-AUC | F1 | Balanced accuracy |
|---|---:|---:|---:|---:|
| FiveDirections | 0.1593 | 0.6740 | 0.1988 | 0.5449 |
| THEIA | 0.0140 | 0.4902 | 0.0208 | 0.4404 |
| CADETS | 0.2033 | 0.5677 | 0.2814 | 0.5840 |

Transfer is uneven, particularly into THEIA. Dataset, operating system, workload, host, and attack campaign are confounded.

### Equal unique-record evidence budget (RQ3B)

Mean recall / precision / normalized recovery AUC:

| Dataset | Leading policy | Recall | Precision | nAUC |
|---|---|---:|---:|---:|
| CADETS | Random | 0.02992 | 0.02502 | 0.03392 |
| FiveDirections | Activity-only | 0.15256 | 0.06892 | 0.17455 |
| THEIA | Activity-only | 0.07118 | 0.00726 | 0.08176 |

The leading policy depends on the platform. Combined activity/reliability did not beat activity-only in mean recall on any dataset.

### Pagination robustness

The final 675-episode run reproduced all 13,500 chronological baseline metric rows exactly (maximum absolute difference 0.0). The leading recall policy remained unchanged by dataset, but **15 of 90 Holm-adjusted comparisons were significant**. Two of those rows have adjusted p-values below .05 while the supplied bootstrap intervals include zero; they are flagged for inferential review before publication.

## Selected result figures

![V2 event proxy AP against proxy prevalence](results/figures/nexus_event_proxy_ap.svg)

![Node-query versus unique-record budget comparison](results/figures/nexus_budget_semantics.svg)

![Unique-record policy recall by platform](results/figures/nexus_rq3b_policy_recall.svg)

![Pagination recall sensitivity](results/figures/nexus_pagination_sensitivity.svg)

## Contributions

1. **Cross-platform evaluation:** an auditable pipeline spanning Windows, Linux, and FreeBSD, with explicit temporal split and label definitions.
2. **Observation-fault analysis:** controlled simulation of random loss, burst loss, source-specific loss, event-type loss, delay, clock drift, and incomplete attributes.
3. **Budget semantics:** a direct comparison of distinct-node query counts and equal unique-record budgets, showing that query count is not equal to evidence-inspection cost.
4. **Negative evidence about reliability fusion:** the study does not assume reliability features help; final results show that reliability-only and combined strategies do not universally improve recovery.
5. **Pagination as an evaluation variable:** a controlled response-order experiment with exact chronological baseline reproduction.
6. **Transparent inference:** episode-level paired comparisons, bootstrap intervals, Holm correction, and explicit reporting of unresolved inferential discrepancies.

## Repository structure

- notebooks/ — Colab-oriented notebooks for V2, observation reliability, RQ3A, RQ3B, and pagination; the HGNN exploratory prototype is in notebooks/archive/.
- src/ — standalone Python implementations of the completed experiments.
- src/archive/ — exploratory source and status notes.
- results/ — compact result matrices, CSV tables, and figures.
- docs/ — full results, 2026 literature review, methodology, limitations, statistical interpretation, and reproduction guide.

Raw datasets and large model artifacts are not committed. Obtain the DARPA TC E3 data and ThreaTrace annotations from the upstream PIDSMaker distribution.

## Important limitations

- ThreaTrace labels are node-level. Event labels are endpoint-touch proxies, not official event-level or edge-level attack truth.
- Unlabelled nodes are not proven benign.
- A deterministic cap of 140 events per 15-minute stratum means features use sampled, not complete, telemetry.
- Faults are injected simulations; they do not establish real-world collector-failure distributions.
- RQ3A/RQ3B use an independent retained-reference/backfill oracle. They do not recover events permanently deleted from the same collector.
- RQ3 is post-window forensic triage, not live online incident response.
- Twenty random orderings are averaged within each episode; they are not 20 independent corruption repetitions.
- Published 2026 metrics use different datasets, labels, splits, counted units, and metric definitions. No cross-paper p-values or universal ranking are justified.

## Reproduction

See [docs/REPRODUCTION.md](docs/REPRODUCTION.md), [notebooks/README.md](notebooks/README.md), and [requirements.txt](requirements.txt). Keep each experiment's exact seeds, temporal split, sampling cap, fault conditions, and budget definition.

## Citation and claims

Describe NEXUS as a **completed empirical study of observation reliability and budget-aware forensic evidence acquisition under incomplete provenance observations**. Do not describe it as a validated production IDS or claim it outperforms the published detector systems.
