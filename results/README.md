# Results directory

This directory stores compact, versioned summaries extracted from completed NEXUS runs.

## Project-wide tables

- complete_project_results_matrix.csv — key results across exploratory V1, corrected V2, the observation-reliability extension, RQ3A, RQ3B, and pagination robustness.
- literature_comparison_2026.csv — NEXUS plus 12 independently verified 2026 related studies, with publication status, reported metrics, source URL, and comparability notes.
- nexus_dataset_population_and_splits.csv — principal sample sizes, temporal splits, and ThreaTrace mapping counts.

## V2 and observation reliability

- nexus_v2_event_detection.csv — endpoint-touch event-proxy AP, ROC-AUC, and thresholded scores.
- nexus_v2_event_loss_robustness.csv — event AP at 0/15/30/50/70% simulated event loss.
- nexus_v2_leave_one_dataset_out.csv — leave-one-dataset-out transfer results.
- nexus_observation_reliability_clean_baselines.csv — clean Isolation Forest, trust-adjusted, and investigation-priority baseline metrics.

## Evidence acquisition and pagination

- nexus_rq3a_node_budget_policy_recall.csv — policy recall under fixed node-query budgets.
- nexus_rq3b_equal_record_budget_summary.csv — recall, precision, and normalized recovery AUC under equal unique-record budgets.
- nexus_pagination_policy_summary.csv — policy metrics by dataset and pagination order.
- nexus_pagination_holm_significant_15_of_90.csv — all 15 reported Holm-significant comparisons, including the confidence-interval-crosses-zero flag.

## Figures

- figures/nexus_event_proxy_ap.svg
- figures/nexus_budget_semantics.svg
- figures/nexus_rq3b_policy_recall.svg
- figures/nexus_pagination_sensitivity.svg

These results are not pooled into one detector score. See the documentation for label, oracle, budget, and statistical caveats. Raw datasets and large model files are deliberately excluded.
