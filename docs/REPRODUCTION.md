# Reproduction and Artifact Provenance

## What is committed
The repository contains full Python sources for the completed V2 pipeline, observation-reliability extension, RQ3A node-budget study, RQ3B equal-record-budget study, and timestamp-corrected pagination robustness experiment. CSV summaries and key audits are under results/.

## Original notebooks
The original interactive notebooks and their saved cell outputs from the project archive are preserved in the accompanying NEXUS GitHub-ready package. The completed experiment logic is also exported as Python scripts under src/ so it can be reviewed and rerun without relying on stale notebook execution state. The HGNN notebook is explicitly marked as unexecuted; it is not a reported model result.

## Reproduction order
1. Prepare a compatible Python environment using requirements.txt.
2. Download the DARPA TC E3 data and ThreaTrace annotations via the official PIDSMaker data distribution.
3. Review the configuration paths and dataset split dates in the selected script.
4. Run NEXUS_V2_COMPLETE.py to reproduce the three-platform baseline and V1/V2-style evaluation outputs.
5. Run NEXUS_OBSERVATION_RELIABILITY_EXTENSION.py for the separate synthetic observation-fault extension.
6. Run NEXUS_RQ3A_EVIDENCE_ACQUISITION.py for the 675-episode node-query budget study.
7. Run NEXUS_RQ3B_EQUAL_RECORD_BUDGET.py for equal unique-record budgets.
8. Run NEXUS_RQ3B_PAGINATION_ROBUSTNESS.py for the final retrieval-order sensitivity study.

Each script writes a separate run directory. Do not merge outputs across different experimental configurations or overwrite prior run directories.

## Expected expensive dependencies/data
The raw parquet datasets are not included in this repository. They must be downloaded from their upstream data source. Model weights and intermediate graph artifacts are also not committed. The source scripts log the expected directories, configuration, audits and result tables.

## Reproduction caveats
- CPU execution is sufficient for most of the scikit-learn experiments; a GPU is not a scientific requirement for the supplied V2/RQ3 pipeline.
- Preserve the exact run seeds, temporal split dates, 15-minute sampling cap, fault severities, repetition count and budget semantics when trying to reproduce reported aggregates.
- The ThreaTrace event labels are endpoint-touch proxies.
- RQ3A/RQ3B use an independent retained-reference/backfill query oracle.
- The final pagination script includes mixed ISO-8601 timestamp parsing and does not drop rows on timestamp parse failure.
- The statistical output contains two p-value/CI inconsistencies that need a separate inference audit before publication.
