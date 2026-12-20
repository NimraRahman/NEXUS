# NEXUS

**Budget-Aware Security Evidence Acquisition under Incomplete Provenance Observations**

NEXUS is a research prototype studying how missing, delayed and unreliable host telemetry affects provenance-based intrusion detection and post-alert evidence acquisition. It uses DARPA Transparent Computing Engagement 3 (E3) data from **Windows (FIVEDIRECTIONS), Linux (THEIA) and FreeBSD (CADETS)**.

> **Research positioning:** NEXUS is not a state-of-the-art or production-ready provenance IDS. Its contribution is empirical and methodological: it evaluates how label semantics, synthetic observation faults, platform differences, investigation-budget definitions and evidence-pagination order affect the interpretation of provenance security results.

## Research programme

| Stage | Research scope | Status |
|---|---|---|
| Exploratory V1 | Early event/window ranking, synthetic fault diagnosis, trust gate and EIG evidence targeting | Completed exploratory baseline; weak/unstable results |
| V2 | Event/node/window ranking; event-loss robustness; selective prediction; EIG evidence targeting; leave-one-dataset-out transfer; resource profile | Completed |
| Observation Reliability Extension | Clean baselines and seven simulated observation-fault families | Completed; mixed platform-specific results |
| RQ3A | Activity, reliability, combined, degree and random policies under fixed node-query budgets | 675/675 episodes |
| RQ3B | Same policy families under equal unique-record budgets | 675/675 episodes |
| Pagination robustness | Chronological, seeded-random and 15-minute stratified within-node retrieval | 675/675 episodes; exact chronological replay |

The HGNN notebook supplied in the project archive has no execution outputs and is **not** counted as a completed empirical result.

## Main results

### V2 event-endpoint proxy ranking

The V2 pipeline sampled 277,656 events and evaluated 94,920 test events. Positive labels are ThreaTrace **endpoint-touch proxies**, not independently verified malicious-event labels.

| Dataset | Proxy prevalence | Average precision | ROC-AUC | Frozen-threshold F1 | Balanced accuracy |
|---|---:|---:|---:|---:|---:|
| FiveDirections | 0.1128 | 0.1200 | 0.5643 | 0.0232 | 0.4955 |
| THEIA | 0.0159 | 0.1316 | 0.9256 | 0.2466 | 0.7374 |
| CADETS | 0.1387 | 0.1309 | 0.5206 | 0.0117 | 0.4967 |

THEIA shows the clearest ranking signal. FiveDirections is only marginally above its positive-prevalence AP reference; CADETS is slightly below. NEXUS therefore does not establish a strong three-platform detector.

### Cross-dataset transfer

| Held-out target | AP | ROC-AUC | F1 | Balanced accuracy |
|---|---:|---:|---:|---:|
| FiveDirections | 0.1593 | 0.6740 | 0.1988 | 0.5449 |
| THEIA | 0.0140 | 0.4902 | 0.0208 | 0.4404 |
| CADETS | 0.2033 | 0.5677 | 0.2814 | 0.5840 |

Transfer is weak and uneven, particularly for THEIA.

### Equal unique-record evidence budget (RQ3B)

Mean recall / precision / normalized recovery AUC:

| Dataset | Policy | Recall | Precision | nAUC |
|---|---|---:|---:|---:|
| CADETS | Random | 0.02992 | 0.02502 | 0.03392 |
| FiveDirections | Activity-only | 0.15256 | 0.06892 | 0.17455 |
| THEIA | Activity-only | 0.07118 | 0.00726 | 0.08176 |

The leading policy depends on the platform. The combined activity-reliability policy did not beat activity-only in mean recall on any of the three datasets.

### Pagination sensitivity

The final study completed **675/675 episodes**. Chronological replay reproduced all 13,500 baseline metric rows exactly (maximum absolute difference 0.0). The leading recall policy remained random on CADETS and activity-only on FiveDirections and THEIA across the three return orders. However, 15 of 90 Holm-adjusted comparisons were significant, showing that pagination can affect some numerical metrics and secondary policy comparisons.

Two significant rows have adjusted p-values below .05 while the supplied bootstrap 95% intervals include zero. These must be reconciled before a paper submission; see the statistical note.

## Contributions

1. **Cross-platform evaluation:** an auditable three-OS pipeline with explicit label and split definitions.
2. **Observation-fault analysis:** controlled evaluation of synthetic loss, delay, clock drift and incomplete-attribute conditions.
3. **Budget semantics:** a direct comparison of node-query and unique-record budgets shows that query count is not equivalent to evidence-inspection cost.
4. **Negative evidence about reliability fusion:** the project does not assume reliability signals help; its final results show mixed or negative gains.
5. **Pagination as an evaluation variable:** a controlled retrieval-order experiment with an exact baseline-reproduction check.
6. **Transparent inference:** episode-level paired analyses, bootstrap intervals, Holm correction and explicit reporting of limitations.

## Critical limitations

- ThreaTrace labels are node-level. Event positives are endpoint-touch proxies, not official event-level/edge-level attack truth.
- Unlabelled nodes are not proven benign.
- A deterministic cap of 140 events per 15-minute stratum means the features use sampled rather than complete telemetry.
- Faults are injected simulations; they do not establish real-world collector-failure distributions.
- RQ3B recovery uses an independent retained-reference/backfill oracle. It does not recover records irretrievably deleted from the same collector.
- RQ3 is post-window forensic triage, not live online incident response.
- Twenty random orderings are averaged within each episode; they are not 20 independent corruption repetitions.
- Published 2026 metrics use different datasets, labels, splits and counted units. No cross-paper p-values or universal ranking are justified.

## Repository map

- [Complete results and contributions](docs/PROJECT_RESULTS_AND_CONTRIBUTIONS.md)
- [2026 literature comparison (16 related works)](docs/2026_LITERATURE_COMPARISON.md)
- [Methodology and limitations](docs/METHODOLOGY_AND_LIMITATIONS.md)
- [Statistical interpretation and checks](docs/STATISTICAL_INTERPRETATION.md)
- [Reproduction guide and artifact provenance](docs/REPRODUCTION.md)
- [Results CSV index](results/README.md)
- [Reproduction code](src/)

Raw datasets and large model artifacts are not committed. Obtain datasets from the upstream DARPA/PIDSMaker distribution and follow the run configurations in the source scripts.

## Reproduction

Run each experiment separately in Colab or a compatible Python environment. Review its dataset revision, split dates, output path and audit files before running. Do not merge outputs from distinct experimental protocols. Core dependencies are listed in [requirements.txt](requirements.txt).

## Citation and claims

Describe NEXUS as a **completed empirical study of observation reliability and budget-aware forensic evidence acquisition under incomplete provenance observations**. Do not describe it as a validated production IDS or claim it outperforms the published detector systems.
