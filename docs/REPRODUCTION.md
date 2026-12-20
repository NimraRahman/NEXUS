# Reproduction and Artifact Provenance

## Included artifacts

- src/ contains standalone Python sources for the corrected V2 pipeline, observation-reliability extension, RQ3A node-budget study, RQ3B equal-record-budget study, and timestamp-safe pagination robustness experiment.
- notebooks/ contains Colab-oriented notebooks for the completed V2, observation-reliability, RQ3A, RQ3B, and pagination experiments.
- results/ contains compact CSV summaries and visualisations.
- docs/PROJECT_RESULTS_AND_CONTRIBUTIONS.md records the experiment inventory, population, metrics, and limitations.

## Reproduction order

1. Prepare a compatible Python environment using requirements.txt.
2. Download the DARPA TC E3 data and ThreaTrace annotations from the official PIDSMaker distribution.
3. Inspect the configuration paths, data revision, temporal split dates, and output directory in the selected script.
4. Run NEXUS_V2_COMPLETE.py to reproduce the corrected three-platform baseline.
5. Run NEXUS_OBSERVATION_RELIABILITY_EXTENSION.py for the separate synthetic observation-fault extension.
6. Run NEXUS_RQ3A_EVIDENCE_ACQUISITION.py for the 675-episode node-query budget study.
7. Run NEXUS_RQ3B_EQUAL_RECORD_BUDGET.py for equal unique-record budgets.
8. Run NEXUS_RQ3B_PAGINATION_ROBUSTNESS.py for the final response-order sensitivity study.

Each script writes to its own run directory. Do not merge outputs from different experimental configurations or overwrite the original completed run directories.

## Data and environment

Raw parquet datasets, intermediate graph tables, and large model artifacts are not committed. They must be obtained/generated through the upstream data distribution and the run scripts. The reported V2 run used CPU-based scikit-learn/duckdb components; a GPU is not a scientific requirement for the completed V2/RQ3 workflows.

## Reproduction caveats

- Preserve the exact run seeds, split dates, 15-minute sampling cap, fault severities, repetition count, and budget semantics.
- ThreaTrace labels are node-level; event labels are endpoint-touch proxies.
- RQ3A/RQ3B use an independent retained-reference/backfill oracle, not recovery from the same lossy stream.
- The final pagination script handles mixed ISO-8601 timestamp precision; the completed run parsed all 277,656 timestamps without dropping rows.
- The completed chronological pagination replay exactly reproduced 13,500 baseline metric rows.
- Two pagination comparisons have adjusted p-values below .05 while their supplied paired bootstrap intervals include zero. Review the statistical implementation before publication.
