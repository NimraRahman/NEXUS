# Archived and exploratory source

The repository keeps executed research code separate from exploratory prototypes.

- The completed V2, observation-reliability, RQ3A, RQ3B, and pagination source files are maintained at the top level of src/.
- The HGNN notebook is stored in notebooks/archive/NEXUS_HGNN_EXPLORATORY_NOT_RUN.ipynb. It contains architecture/training code for a synthetic DARPA-inspired graph but has no saved execution outputs. It is **not** a completed empirical experiment and its hypothetical metrics must not be reported.
- The first exploratory three-OS V1 results are summarised in docs/PROJECT_RESULTS_AND_CONTRIBUTIONS.md and in the project results matrix. The final V2 and RQ3 implementations supersede it for the completed study.
- Do not interpret synthetic fault-label classification as validation against real collector failures.
- ThreaTrace-derived event labels are endpoint-touch proxies; RQ3 event recovery additionally relies on an independent retained-reference/backfill oracle.
