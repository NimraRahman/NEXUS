# NEXUS

### **N**etworked **E**vidence e**X**traction for **U**nreliable **S**ystems

**Budget-Aware Security Evidence Acquisition under Incomplete Provenance Observations**

NEXUS is a completed empirical research project studying how missing, delayed, and unreliable host telemetry affects provenance-based intrusion detection and post-alert forensic evidence acquisition. The experiments use DARPA Transparent Computing Engagement 3 (E3) data from **Windows (FIVEDIRECTIONS), Linux (THEIA), and FreeBSD (CADETS)**.

> **Research positioning:** NEXUS is an empirical and methodological study, not a state-of-the-art or production-ready provenance intrusion-detection system. Its main contributions concern observation-fault analysis, investigation-budget semantics, platform-dependent evidence-acquisition results, and pagination-order sensitivity.

## Research vision

NEXUS is part of a broader cybersecurity research vision focused on building trustworthy, resilient, human-centred and accountable digital systems. The long-term direction connects five complementary research pillars:

1. **End-to-End AI Trust and Verification:** Establishing assurance across the AI lifecycle through integrity, provenance, transparency, continuous verification and trustworthy operation.
2. **Adaptive Cybersecurity:** Developing intelligent, context-aware and resilient security mechanisms that respond to evolving threats, incomplete observations and changing system conditions.
3. **Human-Centred Systems:** Integrating explainability, meaningful human oversight, safety, accessibility and user agency into intelligent and security-critical systems.
4. **Sovereign AI Infrastructure:** Exploring secure, resilient and independently governed AI infrastructure, including trusted data, models, computing environments and digital supply chains.
5. **Governance and Accountability:** Advancing auditability, verifiable decision-making, responsible AI governance, clear accountability and evidence-based security assurance.

## Current empirical focus

The current NEXUS implementation focuses specifically on **provenance-based security investigation and budget-aware threat-evidence acquisition under incomplete and unreliable host telemetry**. Its experiments examine observation faults, event and node ranking, cross-dataset transfer, fixed node-query budgets, equal unique-record inspection budgets and pagination-order sensitivity across Windows, Linux and FreeBSD provenance datasets.

The five pillars describe the broader research direction; they should not be read as claims that every capability—particularly sovereign AI infrastructure or end-to-end AI governance—has already been implemented or experimentally validated in this repository. The empirical scope and limitations of the current project remain defined by the experiments reported below.

## Research programme

| Stage | Scope | Status |
|---|---|---|
| Exploratory V1 | Event/window ranking, synthetic fault diagnosis, trust gating, EIG targeting, and cross-dataset transfer | Completed exploratory run; detection and acquisition results were weak or unstable |
| V2 | Event-, node-, and window-level anomaly ranking; synthetic event-loss robustness; selective prediction; EIG; leave-one-dataset-out transfer; resource profile | Completed |
| Observation Reliability Extension | Clean baselines and seven simulated observation-fault families | Completed; mixed, platform-specific results |
| RQ3A | Activity, reliability, combined, degree-based, and random policies under fixed node-query budgets | 675/675 episodes completed |
| RQ3B | Same policies under equal unique-record inspection budgets | 675/675 episodes completed |
| Pagination robustness | Chronological, seeded-random, and 15-minute-stratified within-node response orders | 675/675 episodes; exact chronological replay |

## Main findings

### V2 three-platform event ranking

The corrected V2 run sampled 277,656 events, including 94,920 test events. Positive events are ThreaTrace **endpoint-touch proxies**, not independently verified malicious-event labels.

| Dataset | Proxy prevalence | AP | ROC-AUC | Frozen-threshold F1 | Balanced accuracy |
|---|---:|---:|---:|---:|---:|
| FiveDirections (Windows) | 0.1128 | 0.1200 | 0.5643 | 0.0232 | 0.4955 |
| THEIA (Linux) | 0.0159 | 0.1316 | 0.9256 | 0.2466 | 0.7374 |
| CADETS (FreeBSD) | 0.1387 | 0.1309 | 0.5206 | 0.0117 | 0.4967 |

THEIA has the clearest ranking signal. FiveDirections is only marginally above its proxy-prevalence AP reference, while CADETS is slightly below. The results do not establish a strong three-platform detector.

### Leave-one-dataset-out transfer

| Held-out target | AP | ROC-AUC | F1 | Balanced accuracy |
|---|---:|---:|---:|---:|
| FiveDirections | 0.1593 | 0.6740 | 0.1988 | 0.5449 |
| THEIA | 0.0140 | 0.4902 | 0.0208 | 0.4404 |
| CADETS | 0.2033 | 0.5677 | 0.2814 | 0.5840 |

Transfer is uneven, particularly into THEIA. Dataset, operating system, workload, host, and attack campaign are confounded.

### Equal unique-record evidence budget (RQ3B)

Mean recall, precision, and normalized recovery AUC:

| Dataset | Leading policy | Recall | Precision | nAUC |
|---|---|---:|---:|---:|
| CADETS | Random | 0.02992 | 0.02502 | 0.03392 |
| FiveDirections | Activity-only | 0.15256 | 0.06892 | 0.17455 |
| THEIA | Activity-only | 0.07118 | 0.00726 | 0.08176 |

The leading policy depends on the platform. Combined activity/reliability did not beat activity-only in mean recall on any dataset.

### Pagination robustness

The final 675-episode run reproduced all 13,500 chronological baseline metric rows exactly (maximum absolute difference 0.0). The leading recall policy remained unchanged by dataset, but **15 of 90 Holm-adjusted comparisons were significant**. Two comparisons have adjusted p-values below .05 while their supplied bootstrap intervals include zero; these require inferential review before publication.

## Selected result figures

![V2 event proxy AP against proxy prevalence](results/figures/nexus_event_proxy_ap.svg)

![Node-query versus unique-record budget comparison](results/figures/nexus_budget_semantics.svg)

![Unique-record policy recall by platform](results/figures/nexus_rq3b_policy_recall.svg)

![Pagination recall sensitivity](results/figures/nexus_pagination_sensitivity.svg)

## Research contributions

1. **Cross-platform evaluation:** an auditable pipeline spanning Windows, Linux, and FreeBSD, with explicit temporal split and label definitions.
2. **Observation-fault analysis:** controlled simulation of random loss, burst loss, source-specific loss, event-type loss, delay, clock drift, and incomplete attributes.
3. **Budget semantics:** a comparison of distinct-node query counts and equal unique-record budgets, showing that query count is not equivalent to evidence-inspection cost.
4. **Negative evidence about reliability fusion:** reliability-aware strategies are evaluated rather than assumed to help; results show that reliability-only and combined strategies do not universally improve recovery.
5. **Pagination as an evaluation variable:** a controlled response-order experiment with exact chronological baseline reproduction.
6. **Transparent inference:** episode-level paired comparisons, bootstrap intervals, Holm correction, and explicit reporting of unresolved inferential discrepancies.

## Repository structure

### Notebooks

Colab-oriented notebooks for the completed experiment stages:

| Notebook | Research scope |
|---|---|
| [NEXUS_V2_COMPLETE.ipynb](notebooks/NEXUS_V2_COMPLETE.ipynb) | Three-platform event/node/window ranking, event-loss robustness, selective prediction, EIG, LODO, and resources |
| [NEXUS OBSERVATION RELIABILITY EXTENSION.ipynb](notebooks/NEXUS%20OBSERVATION%20RELIABILITY%20EXTENSION.ipynb) | Seven simulated observation-fault families and reliability-aware baselines |
| [NEXUS_RQ3A_EVIDENCE_ACQUISITION.ipynb](notebooks/NEXUS_RQ3A_EVIDENCE_ACQUISITION.ipynb) | Fixed node-query budget and five evidence-acquisition policies |
| [NEXUS_RQ3B_EQUAL_RECORD_BUDGET.ipynb](notebooks/NEXUS_RQ3B_EQUAL_RECORD_BUDGET.ipynb) | Equal unique-record budget and five evidence-acquisition policies |
| [NEXUS_RQ3B_PAGINATION_ROBUSTNESS.ipynb](notebooks/NEXUS_RQ3B_PAGINATION_ROBUSTNESS.ipynb) | Pagination-order sensitivity and chronological replay validation |

See the [notebook index](notebooks/README.md) for the experiment status summary.

### Python implementations

Standalone Python implementations corresponding to the main experiment stages:

| Python file | Experiment |
|---|---|
| [NEXUS_V2_COMPLETE.py](src/NEXUS_V2_COMPLETE.py) | Corrected three-platform V2 baseline |
| [NEXUS_OBSERVATION_RELIABILITY_EXTENSION.py](src/NEXUS_OBSERVATION_RELIABILITY_EXTENSION.py) | Observation-reliability extension |
| [NEXUS_RQ3A_EVIDENCE_ACQUISITION.py](src/NEXUS_RQ3A_EVIDENCE_ACQUISITION.py) | Fixed node-query budget (RQ3A) |
| [NEXUS_RQ3B_EQUAL_RECORD_BUDGET.py](src/NEXUS_RQ3B_EQUAL_RECORD_BUDGET.py) | Equal unique-record budget (RQ3B) |
| [NEXUS_RQ3B_PAGINATION_ROBUSTNESS.py](src/NEXUS_RQ3B_PAGINATION_ROBUSTNESS.py) | Pagination robustness |

### Documentation

| Document | Contents |
|---|---|
| [Experiments Results and Contribution](docs/Experiments%20Results%20and%20Contribution%20.md) | Full experimental inventory, results, and research contributions |
| [Research Comparison](docs/Research%20Comparison.md) | Comparison with NEXUS and 17 related 2026 studies |
| [Methodology and Limitations](docs/Methodology%20and%20Limitations.md) | Datasets, label semantics, fault injection, oracle assumptions, budgets, and limitations |
| [Statistical Interpretation](docs/Statistical%20Interpretation.md) | Statistical results, paired comparisons, and inferential checks |
| [Reproduction Criteria](docs/Reproduction%20Criteria.md) | Reproduction procedure, artifact provenance, and environment notes |

### Results

The `results/` directory contains compact result tables, CSV summaries, and figures. Key files include:

- [Complete project results matrix](results/complete_project_results_matrix.csv)
- [2026 literature comparison data](results/literature_comparison_2026.csv)
- [Dataset population and temporal splits](results/nexus_dataset_population_and_splits.csv)
- [V2 event-detection results](results/nexus_v2_event_detection.csv)
- [Observation-reliability clean baselines](results/nexus_observation_reliability_clean_baselines.csv)
- [RQ3A node-budget policy recall](results/nexus_rq3a_node_budget_policy_recall.csv)
- [RQ3B equal-record-budget summary](results/nexus_rq3b_equal_record_budget_summary.csv)
- [Pagination policy summary](results/nexus_pagination_policy_summary.csv)
- [Pagination Holm-significant comparisons](results/nexus_pagination_holm_significant_15_of_90.csv)

See the [results index](results/README.md) for the full list.

## Reproduction

1. Prepare a compatible Python environment using [requirements.txt](requirements.txt).
2. Obtain the DARPA TC E3 datasets and ThreaTrace annotations through the upstream [PIDSMaker distribution](https://ubc-provenance.github.io/PIDSMaker/).
3. Review the selected script's configuration paths, dataset revision, temporal splits, and output directory.
4. Run the experiment scripts in the order described in [Reproduction Criteria](docs/Reproduction%20Criteria.md).

The notebooks and scripts retain experiment code; the committed notebooks do not carry bulky inline output payloads. Raw datasets, intermediate graph tables, and large model artifacts are not included in this repository.

## Important limitations

- ThreaTrace labels are node-level. Event labels are endpoint-touch proxies, not official event-level or edge-level attack truth.
- Unlabelled nodes are not proven benign.
- The deterministic cap of 140 events per 15-minute stratum means features use sampled, not complete, telemetry.
- Injected faults are simulations; they do not establish real-world collector-failure distributions.
- RQ3A/RQ3B use an independent retained-reference/backfill oracle. They do not recover events permanently deleted from the same collector.
- RQ3 is post-window forensic triage, not live online incident response.
- Twenty random orderings are averaged within each episode; they are not 20 independent corruption repetitions.

## Research claims

NEXUS project is an **empirical study of observation reliability and budget-aware forensic evidence acquisition under incomplete provenance observations**.

## Relationship to the Evidence-Assured AI Cyber Defence Research Programme

NEXUS is a core part of my research into **evidence reliability and budget-aware security investigation**. It examines how missing, delayed and unreliable host telemetry affects provenance-based analysis, and how evidence-acquisition policies behave under different inspection-budget definitions.

Within the broader programme, NEXUS provides the evidence-quality and acquisition perspective. Its results motivate further investigation of how observation faults influence downstream threat attribution and when an analysis should request more evidence or abstain.

**Current boundary:** NEXUS is an empirical and methodological study with platform-dependent findings and important label and transfer limitations. It does not establish a strong general-purpose three-platform detector or a complete evidence-assured defence system. Its results should not be combined with MIRAGE metrics without harmonising datasets, labels, splits and evaluation protocols.

Related work: [MIRAGE](https://github.com/NimraRahman/MIRAGE) investigates provenance-guided threat attribution and response-safety trade-offs. The overarching questions and planned NEXUS–MIRAGE study are documented in the [Evidence-Assured AI Cyber Defence research programme](https://github.com/NimraRahman/NimraRahman/tree/main/research-programme).

## Reproducibility audit

See the [NEXUS reproducibility audit](docs/Reproducibility%20Audit.md) for the current record of existing scripts, datasets, baselines, repeated corruption episodes, statistical checks, known limitations and the next validation steps.

For every new experiment, retain a completed copy of the [run-manifest template](run-manifest.template.yaml) with the run outputs.
