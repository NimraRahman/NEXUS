# Statistical Interpretation and Checks

## V2 detector results relative to endpoint-proxy prevalence

| Dataset | Positive prevalence | AP | AP / prevalence | AP − prevalence | ROC-AUC | Frozen-threshold F1 |
|---|---:|---:|---:|---:|---:|---:|
| FiveDirections | 0.112760 | 0.120028 | 1.064× | +0.007268 | 0.564273 | 0.023211 |
| THEIA | 0.015877 | 0.131587 | 8.288× | +0.115710 | 0.925624 | 0.246575 |
| CADETS | 0.138701 | 0.130857 | 0.943× | −0.007844 | 0.520555 | 0.011710 |

THEIA has the clearest ranking signal. FiveDirections and CADETS are close to their proxy-prevalence reference. These are event-endpoint proxy metrics, not official event-level ground truth.

## Leave-one-dataset-out transfer

| Held-out target | AP | ROC-AUC | F1 | Balanced accuracy |
|---|---:|---:|---:|---:|
| FiveDirections | 0.159263 | 0.673976 | 0.198826 | 0.544948 |
| THEIA | 0.014022 | 0.490183 | 0.020758 | 0.440357 |
| CADETS | 0.203334 | 0.567669 | 0.281387 | 0.583966 |

Descriptive macro-mean across targets: AP 0.1255, ROC-AUC 0.5773, F1 0.1670, balanced accuracy 0.5231. This mean hides near-failure on held-out THEIA. OS, host, workload, semantic completeness, campaign, and date are confounded.

## Observation reliability extension

Clean endpoint-proxy baselines:

| Dataset | Model | AP | ROC-AUC | Precision@100 | Recall@100 | MCC |
|---|---|---:|---:|---:|---:|---:|
| FiveDirections | Isolation Forest | 0.117479 | 0.555524 | 0.08 | 0.002639 | −0.022291 |
| FiveDirections | Trust-adjusted | 0.123463 | 0.566793 | 0.03 | 0.000990 | −0.022764 |
| FiveDirections | Investigation-priority | 0.120416 | 0.557442 | 0.09 | 0.002969 | −0.013996 |
| THEIA | Isolation Forest | 0.102523 | 0.909295 | 0.06 | 0.012793 | 0.222327 |
| THEIA | Trust-adjusted | 0.045277 | 0.753220 | 0.11 | 0.023454 | 0.064624 |
| THEIA | Investigation-priority | 0.068886 | 0.866632 | 0.13 | 0.027719 | 0.068410 |
| CADETS | Isolation Forest | 0.136694 | 0.547090 | 0.04 | 0.000749 | −0.032917 |
| CADETS | Trust-adjusted | 0.142996 | 0.554864 | 0.02 | 0.000375 | −0.024071 |
| CADETS | Investigation-priority | 0.137673 | 0.552034 | 0.00 | 0.000000 | −0.044029 |

The clean-data results do not show a universal trust-adjustment gain. In the extension, rows named event_label_lookup and other exact-label/signature lookups are diagnostic or oracle-like references; they are not fair deployable detector baselines and are excluded from the clean-baseline comparison above. Fault labels are synthetic, so near-perfect fault-classifier metrics do not establish real collector diagnosis.

## RQ3A versus RQ3B: why budget definition matters

RQ3A mean recall across the four node-query budgets:

| Dataset | Activity-only | Reliability-only | Combined | Degree-based | Random |
|---|---:|---:|---:|---:|---:|
| CADETS | 0.0030 | 0.1707 | 0.0039 | 0.9070 | 0.0036 |
| FiveDirections | 0.2949 | 0.5992 | 0.4354 | 0.8201 | 0.0130 |
| THEIA | 0.2955 | 0.3033 | 0.4001 | 0.6040 | 0.0053 |

Degree-based selection returns substantially more records per node query on some platforms. A node query is therefore not a fixed evidence-inspection cost.

RQ3B mean recall / precision / normalized recovery AUC under equal unique-record budgets:

| Dataset | Policy | Recall | Precision | nAUC |
|---|---|---:|---:|---:|
| CADETS | Random | 0.029917 | 0.025020 | 0.033923 |
| FiveDirections | Activity-only | 0.152559 | 0.068920 | 0.174545 |
| THEIA | Activity-only | 0.071180 | 0.007262 | 0.081763 |

Combined-minus-activity mean recall:

- CADETS: −0.001309; 95% paired bootstrap CI [−0.002122, +0.000020].
- FiveDirections: −0.094769; CI [−0.100132, −0.089541].
- THEIA: −0.037372; CI [−0.048765, −0.026069].

Combined activity/reliability did not beat activity-only on any platform by mean recall. Random leads CADETS; activity-only leads FiveDirections and THEIA.

## Pagination sensitivity

The final run completed 675/675 episodes. Chronological replay matched all 13,500 RQ3B baseline metric rows exactly (maximum absolute difference 0.0). Leading recall policy remained random on CADETS and activity-only on FiveDirections and THEIA across the three tested return orders.

The supplied procedure reports 15 Holm-significant comparisons out of 90. Twelve are seeded-random versus chronological; three are time-stratified versus chronological. Do not interpret 15/90 as a single measure of practical effect size; inspect each absolute delta.

Two rows require an inferential consistency audit because adjusted p < .05 while the supplied paired stratified bootstrap 95% interval includes zero:

| Dataset | Policy / metric | Comparison | Delta | 95% CI | Holm-adjusted p |
|---|---|---|---:|---:|---:|
| THEIA | Activity-only recall | Seeded-random − chronological | −0.002588 | [−0.004859, +0.000020] | 0.001220746 |
| THEIA | Activity-only nAUC | Time-stratified − chronological | −0.001273 | [−0.003747, +0.001613] | 0.041989830 |

The p-values and confidence intervals may use different inferential procedures, or one may be implemented incorrectly. Check the saved code, align the inferential procedure, and document the method before publication. Until then, retain the supplied values, flag the discrepancy, and do not state that these two intervals exclude zero.

## Cross-paper statistical comparison

The 2026 literature reports node-level F1, event-level AP, attack-trail counts, path coverage, returned original-event counts, graph compression ratios, and cross-OS ranking. These statistics measure different phenomena. No cross-paper p-value, pooled effect size, mean F1, or universal ranking is justified without identical datasets, labels, splits, counted units, calibration, operating points, and metric definitions. See docs/2026_LITERATURE_COMPARISON.md.
