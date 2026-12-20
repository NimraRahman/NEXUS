# NEXUS: Complete Experimental Results and Research Contributions

**Status:** completed empirical programme. This report keeps exploratory, detector, observation-reliability, evidence-acquisition and pagination experiments separate. Metrics from different protocols are not pooled into one score.

## 1. Experimental inventory

| Stage | Scope | Status |
|---|---|---|
| Exploratory V1 | Early event/window ranking, simulated fault diagnosis, trust gating and EIG targeting | Completed exploratory run; weak/unstable findings |
| V2 | Event/node/window ranking; synthetic event-loss robustness; selective prediction; EIG evidence targeting; leave-one-dataset-out transfer; resource profile | Completed |
| Observation Reliability Extension | Clean baselines and seven simulated fault families | Completed; mixed platform-specific results |
| RQ3A | Activity, reliability, combined, degree and random policies under fixed node-query budgets | 675/675 episodes |
| RQ3B | Same policies under equal unique-record inspection budgets | 675/675 episodes |
| Pagination robustness | Chronological, seeded-random and 15-minute stratified response orders | 675/675 episodes; exact chronological replay |

The supplied HGNN notebook contains architecture/training code but no execution outputs. It is not counted as a completed empirical result.

## 2. Datasets, labels and sample

The principal V2/RQ3 population contains 277,656 sampled events across three operating systems. Events are sampled with a deterministic cap of 140 per 15-minute stratum.

| Dataset | OS | Sampled | Train | Validation | Test | Test endpoint-touch positives | Mapped ThreaTrace nodes |
|---|---|---:|---:|---:|---:|---:|---:|
| FIVEDIRECTIONS_E3 | Windows | 80,640 | 40,320 | 13,440 | 26,880 | 3,031 | 424 |
| THEIA_E3 | Linux | 63,316 | 28,420 | 5,356 | 29,540 | 469 | 25,354 |
| CADETS_E3 | FreeBSD | 133,700 | 81,760 | 13,440 | 38,500 | 5,340 | 12,851 |
| **Total** | 3 platforms | **277,656** | **150,500** | **32,236** | **94,920** | **8,840** | **38,629** |

ThreaTrace annotations are node-level UUID labels. NEXUS event positives are endpoint-touch proxies: an event is positive if either endpoint maps to a labelled node. They are not independently verified event-level attack truth. Unlabelled nodes are not guaranteed benign.

## 3. Exploratory V1

V1 used earlier, smaller attack-window evaluation sets.

| Dataset | Test windows | Positives | AP | ROC-AUC | F1 at frozen threshold | Balanced accuracy |
|---|---:|---:|---:|---:|---:|---:|
| FiveDirections | 152 | 4 | 0.0618 | 0.7255 | 0.0000 | 0.4932 |
| THEIA | 211 | 4 | 0.0253 | 0.4523 | 0.0286 | 0.4680 |
| CADETS | 364 | 8 | 0.0472 | 0.7460 | 0.0571 | 0.5260 |

The simulated telemetry-fault classifier reported F1/AP/AUC of 1.0, but test sizes were only 38, 53 and 91 examples with labels generated from the synthetic fault construction. This is not evidence of 100% real collector-fault detection.

The early V1 EIG strategy recovered 0 proxy-positive events in FiveDirections and THEIA under a 10% event budget, and 2/24 in CADETS (precision 0.0025; recall 0.0833). Random selection recovered means of 3.85, 3.98 and 2.66 proxy-positive events. The early targeted strategy did not demonstrate a consistent advantage.


### Additional V1 experimental inventory

The first real-data three-platform run sampled 267,304 events: 120,565 from FiveDirections, 73,759 from THEIA, and 72,980 from CADETS. ThreaTrace mapping coverage differed substantially: 424/762 UUIDs (55.64%) on FiveDirections, 25,354/25,358 (99.98%) on THEIA, and 12,851/12,858 (99.95%) on CADETS. This uneven label coverage is one reason not to treat event/window proxy metrics as directly equivalent between platforms.

| Held-out target | Source domains | V1 LODO AP | V1 LODO ROC-AUC |
|---|---|---:|---:|
| FiveDirections | THEIA + CADETS | 0.0667 | 0.5127 |
| THEIA | FiveDirections + CADETS | 0.0471 | 0.7687 |
| CADETS | FiveDirections + THEIA | 0.1155 | 0.7632 |

The V1 run completed in 94.89 seconds with process RSS about 1.29 GB in the recorded Colab environment. Its initial trust/observation analysis had many zero activity-alert recalls. The perfect telemetry-fault classifier scores shown above came from small synthetic examples (38, 53, and 91 rows); they are evidence of separability under the generator's labels, not real fault-detection accuracy. The EIG acquisition experiment also failed to establish a consistent advantage over random selection: targeted selection recovered 0/39, 0/41, and 2/24 proxy-positive events on FiveDirections, THEIA, and CADETS, while random selection recovered means of 3.85, 3.98, and 2.66 respectively.

## 4. V2: event, window and node ranking

### Event-endpoint proxy ranking

| Dataset | Test events | Proxy prevalence | AP | ROC-AUC | Precision | Recall | F1 | Balanced accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| FiveDirections | 26,880 | 0.1128 | 0.1200 | 0.5643 | 0.0714 | 0.0139 | 0.0232 | 0.4955 |
| THEIA | 29,540 | 0.0159 | 0.1316 | 0.9256 | 0.1618 | 0.5181 | 0.2466 | 0.7374 |
| CADETS | 38,500 | 0.1387 | 0.1309 | 0.5206 | 0.0728 | 0.0064 | 0.0117 | 0.4967 |

AP divided by proxy prevalence is 1.06x for FiveDirections, 8.29x for THEIA, and 0.94x for CADETS. The event ranking signal is therefore strongly platform-dependent; V2 does not support a strong three-platform detector claim.

### Window- and node-level proxy ranking

| Dataset | Unit | Test items | Proxy positives | AP | ROC-AUC | F1 | Balanced accuracy |
|---|---|---:|---:|---:|---:|---:|---:|
| FiveDirections | 15-minute window | 192 | 7 | 0.0874 | 0.7429 | 0.0000 | 0.4892 |
| THEIA | 15-minute window | 211 | 4 | 0.0167 | 0.2874 | 0.0000 | 0.4300 |
| CADETS | 15-minute window | 275 | 5 | 0.0458 | 0.6741 | 0.0000 | 0.4981 |
| FiveDirections | Observed test node | 9,089 | 67 | 0.0129 | 0.6110 | 0.0201 | 0.5077 |
| THEIA | Observed test node | 13,109 | 300 | 0.1099 | 0.8757 | 0.0749 | 0.5230 |
| CADETS | Observed test node | 22,190 | 41 | 0.0041 | 0.4985 | 0.0228 | 0.5316 |

Window-level positive counts of 4–7 make these estimates unstable. Node AP is low in FiveDirections and CADETS; THEIA ranks better, but the selected-threshold F1 remains modest.

## 5. V2 robustness, trust, EIG, transfer and resources

### Synthetic event-loss robustness

Event AP at 0/15/30/50/70% simulated event deletion:

| Dataset | 0% | 15% | 30% | 50% | 70% |
|---|---:|---:|---:|---:|---:|
| FiveDirections | 0.1190 | 0.1203 | 0.1165 | 0.1147 | 0.1226 |
| THEIA | 0.0884 | 0.0856 | 0.0775 | 0.0818 | 0.0643 |
| CADETS | 0.1299 | 0.1315 | 0.1292 | 0.1303 | 0.1317 |

These are controlled event-deletion simulations, not empirical collector-failure distributions. Results are not uniformly monotonic; THEIA AP declines by about 0.024 from 0% to 70% loss.

### Selective prediction / trust threshold

Increasing the trust threshold reduced accepted coverage across datasets but did not provide useful proxy-positive recall in FiveDirections or THEIA. CADETS reached recall 0.125 only at thresholds 0.4–0.6 and lost recall at higher thresholds. This demonstrates an abstention/coverage trade-off, not a successful selective detector.

### EIG evidence targeting

The EIG target was historical behavioural atypicality, not calibrated attack probability. Under a 10% event budget, it recovered 0/39 proxy positives in FiveDirections, 0/41 in THEIA, and 2/24 in CADETS (precision 0.0025, recall 0.0833). Random selection had higher mean recovered-positive counts on each dataset. The early EIG policy was not successful.

### Leave-one-dataset-out transfer

| Held-out target | AP | ROC-AUC | Precision | Recall | F1 | Balanced accuracy |
|---|---:|---:|---:|---:|---:|---:|
| FiveDirections | 0.1593 | 0.6740 | 0.1669 | 0.2458 | 0.1988 | 0.5449 |
| THEIA | 0.0140 | 0.4902 | 0.0108 | 0.2516 | 0.0208 | 0.4404 |
| CADETS | 0.2033 | 0.5677 | 0.2117 | 0.4193 | 0.2814 | 0.5840 |

Transfer is weak and uneven, especially into THEIA. OS effects are confounded with dataset, host, workload, semantic completeness and campaign/date differences.

### Resource profile

The V2 run completed in about 4.89 minutes and recorded final process RSS of about 1.12 GB in its Colab environment. These are environment-specific measurements, not a hardware-normalized comparison with published work.

## 6. Observation Reliability Extension

The extension evaluated seven synthetic fault families: random event loss, burst loss, source-specific loss, event-type-dependent loss, delayed events, clock drift and incomplete attributes. Clean endpoint-proxy baseline metrics:

| Dataset | Model | AP | ROC-AUC | Precision@100 | Recall@100 | MCC |
|---|---|---:|---:|---:|---:|---:|
| FiveDirections | Isolation Forest | 0.1175 | 0.5555 | 0.08 | 0.00264 | -0.0223 |
| FiveDirections | Trust-adjusted | 0.1235 | 0.5668 | 0.03 | 0.00099 | -0.0228 |
| FiveDirections | Investigation-priority | 0.1204 | 0.5574 | 0.09 | 0.00297 | -0.0140 |
| THEIA | Isolation Forest | 0.1025 | 0.9093 | 0.06 | 0.01279 | 0.2223 |
| THEIA | Trust-adjusted | 0.0453 | 0.7532 | 0.11 | 0.02345 | 0.0646 |
| THEIA | Investigation-priority | 0.0689 | 0.8666 | 0.13 | 0.02772 | 0.0684 |
| CADETS | Isolation Forest | 0.1367 | 0.5471 | 0.04 | 0.00075 | -0.0329 |
| CADETS | Trust-adjusted | 0.1430 | 0.5549 | 0.02 | 0.00038 | -0.0241 |
| CADETS | Investigation-priority | 0.1377 | 0.5520 | 0.00 | 0.00000 | -0.0440 |

The extension does not support a universal benefit from trust adjustment. The simulated fault classifier is trained and tested on synthetic fault constructions; it does not establish real-world collector diagnosis. The study also lacked per-entity attack stages/TTP annotations, so time-to-detection and TTP-delay metrics were not computed.

## 7. RQ3A: fixed node-query budget

Design: 3 datasets × 3 fault modes × 3 severities × 25 corruption repetitions = 675 episodes; 5 policies; budgets 10, 25, 50 and 100 nodes. Twenty random orderings were averaged within an episode.

| Dataset | Activity-only | Reliability-only | Combined | Degree-based | Random |
|---|---:|---:|---:|---:|---:|
| CADETS | 0.0030 | 0.1707 | 0.0039 | 0.9070 | 0.0036 |
| FiveDirections | 0.2949 | 0.5992 | 0.4354 | 0.8201 | 0.0130 |
| THEIA | 0.2955 | 0.3033 | 0.4001 | 0.6040 | 0.0053 |

Values are mean recall across four node budgets and nine fault/severity conditions. Degree-based selection appears dominant because node queries return different numbers of records. Node count is not a constant evidence-inspection budget.

## 8. RQ3B: equal unique-record budget

RQ3B uses unique reference-record budgets equal to 1%, 2%, 5% and 10% of each dataset's test population. Records are deduplicated by event_row_id; duplicate returns are tracked separately.

Mean recall / mean precision / normalized recovery AUC:

| Dataset | Policy | Recall | Precision | nAUC |
|---|---|---:|---:|---:|
| CADETS | Activity-only | 0.002720 | 0.001469 | 0.003410 |
| CADETS | Reliability-only | 0.000008 | 0.000021 | 0.000007 |
| CADETS | Combined | 0.001411 | 0.000620 | 0.001519 |
| CADETS | Degree-based | 0.000000 | 0.000000 | 0.000000 |
| CADETS | Random | 0.029917 | 0.025020 | 0.033923 |
| FiveDirections | Activity-only | 0.152559 | 0.068920 | 0.174545 |
| FiveDirections | Reliability-only | 0.022640 | 0.010556 | 0.023452 |
| FiveDirections | Combined | 0.057790 | 0.021027 | 0.058378 |
| FiveDirections | Degree-based | 0.056346 | 0.037835 | 0.063439 |
| FiveDirections | Random | 0.043110 | 0.031150 | 0.048682 |
| THEIA | Activity-only | 0.071180 | 0.007262 | 0.081763 |
| THEIA | Reliability-only | 0.000177 | 0.000063 | 0.000197 |
| THEIA | Combined | 0.033809 | 0.003479 | 0.038501 |
| THEIA | Degree-based | 0.000000 | 0.000000 | 0.000000 |
| THEIA | Random | 0.039275 | 0.005114 | 0.043917 |

Mean paired combined-minus-activity recall deltas:
- CADETS: -0.001309; 95% paired bootstrap CI [-0.002122, +0.000020].
- FiveDirections: -0.094769; CI [-0.100132, -0.089541].
- THEIA: -0.037372; CI [-0.048765, -0.026069].

Combined did not beat activity-only on any dataset by mean recall. Random leads CADETS; activity-only leads FiveDirections and THEIA. The results are platform-dependent.

**Oracle qualification:** querying an observed node is assumed to return incident records from an independent retained reference source, including records hidden by simulated loss. This is not recovery of records permanently deleted from the same collector.

## 9. Final pagination robustness

The run completed 675/675 episodes. All 277,656 restored timestamps parsed successfully and no rows were dropped; saved fitted models were reused without retraining.

Chronological mode reproduced all 13,500 baseline metric rows exactly (maximum absolute difference 0.0). The leading recall policy remained unchanged across retrieval orders:

| Dataset | Leading policy | Chronological | Seeded-random | 15-minute stratified |
|---|---|---:|---:|---:|
| CADETS | Random | 0.029917 | 0.029993 | 0.029956 |
| FiveDirections | Activity-only | 0.152559 | 0.159505 | 0.159270 |
| THEIA | Activity-only | 0.071180 | 0.068592 | 0.070981 |

The supplied analysis reports 15 significant comparisons out of 90 after Holm correction. Several effects are dataset- and policy-specific. Two rows need an inferential consistency check: adjusted p < .05 while their supplied paired 95% bootstrap CIs include zero:
- THEIA activity-only recall, seeded-random minus chronological: delta -0.002588; CI [-0.004859, +0.000020]; adjusted p 0.001220746.
- THEIA activity-only normalized recovery AUC, time-stratified minus chronological: delta -0.001273; CI [-0.003747, +0.001613]; adjusted p 0.041989830.

These discrepancies do not undo completion or exact baseline reproduction, but they must be explained or corrected before publication.

## 10. Research contributions

1. **Budget semantics:** a fixed node-query budget and fixed unique-record budget yield different conclusions; query count is not inspection cost.
2. **Pagination sensitivity:** exact chronological replay plus response-order variations quantify how evidence-return ordering affects retrieval metrics.
3. **Observation reliability evaluated rather than assumed:** reliability-only and combined policies do not consistently improve recovery; this negative result is informative.
4. **Platform-dependent findings:** different strategies lead in Windows, Linux and FreeBSD; cross-domain transfer is also weak.
5. **Transparent labels and oracle assumptions:** the event proxy and independent backfill source are explicit.

NEXUS has not demonstrated a production-ready IDS, real collector-fault diagnosis, recovery from the same lossy stream, live automated response or cross-paper superiority.
