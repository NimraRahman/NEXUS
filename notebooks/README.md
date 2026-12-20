# NEXUS notebooks

The notebooks are Colab-oriented entry points for the completed experiment stages. Corresponding standalone Python implementations are under src/.

| Notebook | Research scope | Status |
|---|---|---|
| NEXUS_V2_COMPLETE.ipynb | Three-OS event/node/window ranking, event-loss robustness, selective prediction, EIG, LODO, resources | Executed; results summarised in the project report |
| NEXUS_OBSERVATION_RELIABILITY_EXTENSION.ipynb | Seven synthetic observation-fault families and reliability-aware baselines | Executed; results summarised in the project report |
| NEXUS_RQ3A_EVIDENCE_ACQUISITION.ipynb | Fixed node-query budget, five policies, 675 episodes | Executed 675/675 |
| NEXUS_RQ3B_EQUAL_RECORD_BUDGET.ipynb | Equal unique-record budget, five policies, 675 episodes | Executed 675/675 |
| NEXUS_RQ3B_PAGINATION_ROBUSTNESS.ipynb | Three within-node response orders; chronological replay check | Executed 675/675; chronological replay PASS |
| archive/NEXUS_HGNN_EXPLORATORY_NOT_RUN.ipynb | Synthetic DARPA-inspired heterogeneous graph prototype | Not executed; not included in empirical claims |

The committed notebooks retain the experiment code but do not carry bulky inline output payloads. Use the compact tables under results/ and the full result interpretation under docs/PROJECT_RESULTS_AND_CONTRIBUTIONS.md. Re-run an experiment only when intentionally reproducing the published configuration; do not silently mix new outputs with the archived run summaries.
