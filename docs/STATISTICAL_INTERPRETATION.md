# Statistical Interpretation and Checks

## V2 detector results relative to proxy prevalence

| Dataset | Positive prevalence | AP | AP / prevalence | AP − prevalence | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| FiveDirections | 0.112760 | 0.120028 | 1.064x | +0.007268 | 0.564273 |
| THEIA | 0.015877 | 0.131587 | 8.288x | +0.115710 | 0.925624 |
| CADETS | 0.138701 | 0.130857 | 0.943x | −0.007844 | 0.520555 |

THEIA has the clearest ranking signal. FiveDirections and CADETS are close to their prevalence reference. The fixed-threshold F1 values are weak for FiveDirections and CADETS.

## Leave-one-dataset-out transfer

Descriptive macro-mean across held-out targets: AP 0.1255; ROC-AUC 0.5773; F1 0.1670; balanced accuracy 0.5231. This mean hides near-failure on held-out THEIA (AP 0.0140, AUC 0.4902); use the per-target table in the project results report.

## RQ3A versus RQ3B

RQ3A's high degree-based recall under a fixed node-query budget is not a fair indication of record-inspection efficiency. Under RQ3B's fixed unique-record budget, degree-based recall falls to zero on CADETS and THEIA and 0.0563 on FiveDirections. The leading policy depends on platform: random on CADETS, activity-only on FiveDirections and THEIA.

Combined-minus-activity mean recall:
- CADETS: −0.001309; 95% paired bootstrap CI [−0.002122, +0.000020].
- FiveDirections: −0.094769; CI [−0.100132, −0.089541].
- THEIA: −0.037372; CI [−0.048765, −0.026069].

## Pagination statistical results

The supplied analysis reports 15 Holm-significant comparisons out of 90. Effects are policy- and dataset-specific. The leading recall policy remains unchanged within each dataset.

Two comparisons need a reporting check because adjusted p < .05 but the paired stratified bootstrap 95% interval includes zero:

| Dataset | Policy / metric | Comparison | Delta | 95% CI | Holm-adjusted p |
|---|---|---|---:|---:|---:|
| THEIA | Activity-only recall | Seeded-random − chronological | −0.002588 | [−0.004859, +0.000020] | 0.001220746 |
| THEIA | Activity-only normalized recovery AUC | Time-stratified − chronological | −0.001273 | [−0.003747, +0.001613] | 0.041989830 |

Possible causes include different inferential procedures for p-values and bootstrap intervals, stratification/aggregation differences, or an implementation issue. Check the code generating both columns. Recompute both using the same paired episode-level procedure, or explicitly explain why their procedures differ. Do not claim these two intervals exclude zero.

No new model experiment is needed; this is a statistical reporting audit of saved results.

## Cross-paper comparisons

The 2026 literature contains node-level F1, event-proxy AP, window ranking, multi-stage reconstruction Macro-F1, attack-trail burden, Top-3 original-event/path coverage, graph compression/runtime, cross-OS ranking, and budgeted training-time masking. The datasets, labels, splits, preprocessing and hardware differ. No cross-paper meta-analysis or p-value is justified. Preserve each paper's metric in its own unit and classify the relationship as direct methodological comparator, adjacent task or contextual detector baseline.
