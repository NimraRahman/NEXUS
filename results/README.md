# Results directory

This directory stores compact summaries extracted from completed NEXUS runs.

- complete_project_results_matrix.csv: key results across V1, V2, observation reliability, RQ3A, RQ3B and pagination robustness.
- literature_comparison_2026.csv: NEXUS plus 16 related 2026 works, with reported metrics and comparability notes.
- nexus_dataset_population_and_splits.csv: principal sample sizes, splits and ThreaTrace mapping counts.
- nexus_v2_event_detection.csv: V2 endpoint-touch event-proxy AP/AUC and thresholded scores.
- nexus_v2_event_loss_robustness.csv: V2 synthetic event-loss AP at 0/15/30/50/70%.
- nexus_v2_leave_one_dataset_out.csv: V2 cross-dataset transfer results.
- nexus_observation_reliability_clean_baselines.csv: clean extension baseline metrics.
- nexus_rq3a_node_budget_policy_recall.csv: node-query budget policy recall.
- nexus_rq3b_equal_record_budget_summary.csv: unique-record budget policy metrics.
- nexus_pagination_policy_summary.csv: all policy metrics by dataset and response order.
- nexus_pagination_holm_significant_15_of_90.csv: 15 significant comparison rows, including a confidence-interval-crosses-zero flag.
- historical/: original result CSVs preserved from the earlier three-OS run.

These results are not pooled into one detector score. See the docs for label, oracle, budget and statistical caveats.
