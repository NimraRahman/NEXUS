# NEXUS Reproducibility Audit

## Research question

NEXUS studies how incomplete, delayed and unreliable host telemetry affects provenance-based security analysis and post-alert evidence acquisition across Windows, Linux and FreeBSD DARPA Transparent Computing E3 datasets.

The key reproducibility question is whether another researcher can reconstruct the populations, label proxies, temporal splits, observation faults, acquisition budgets and statistical comparisons from the repository artefacts.

## Existing evidence

The repository includes standalone Python scripts and Colab notebooks for V2, observation reliability, RQ3A, RQ3B and pagination robustness; reproduction, methodology and statistical documents; dataset counts and temporal splits; explicit ThreaTrace node-label to event-endpoint-proxy semantics; random, burst, event-type, source-specific, delay, clock-drift and incomplete-attribute faults; and CSV summaries and figures.

RQ3A/RQ3B use 25 corruption repetitions per dataset/fault/severity, giving 675 episodes. Twenty node orderings are averaged within an episode and are not 20 independent corruption repetitions. The pagination study reports episode-level paired comparisons, bootstrap intervals and Holm-adjusted comparisons. Chronological pagination replay reproduced 13,500 baseline metric rows exactly.

## Existing baselines

The documented comparisons include V2 event-level ranking against endpoint-proxy prevalence; Isolation Forest, trust-adjusted and investigation-priority baselines; random, activity-only, reliability-only, combined and degree-based acquisition policies; separate node-query and equal unique-record budgets; and chronological, seeded-random and time-stratified response orderings.

Exact-label or signature lookup outputs are diagnostic/oracle-like references, not fair deployable detector baselines.

## Current reproducibility limitations

1. **Label validity:** ThreaTrace labels are node-level. Event labels are endpoint-touch proxies, not official edge-level attack ground truth; unlabelled nodes are not necessarily benign.
2. **Oracle assumption:** RQ3A/RQ3B use a retained-reference/backfill oracle. This assumes another source retains records hidden by synthetic deletion; it is not reconstruction from the same permanently lossy stream.
3. **Budget semantics:** RQ3A counts distinct endpoint nodes; RQ3B counts unique reference event records. They are different resources.
4. **Cross-platform validity:** OS, host, workload, campaign, dates and dataset semantics are confounded. Transfer is uneven.
5. **Statistical consistency:** two pagination comparisons have adjusted p-values below .05 while their supplied paired bootstrap intervals include zero. These require code-level inferential review before publication.
6. **Environment:** requirements.txt lists package names without historical version pins.
7. **Model repeats:** RQ3 episode repetitions do not automatically establish multi-seed stability for every model fit or upstream stage.

## Required next checks

### Run manifest
Record Git commit, source path, dataset revision, retrieval date, file manifest/checksum, Python/package versions, OS/hardware, all random seeds, split boundaries, sampling caps, label-mapping version, fault family/severity/repetition, episode identifiers, budget semantics, policy parameters, pagination order and output hashes.

### Statistical integrity
- Recompute the two flagged pagination comparisons from episode-level paired data.
- Ensure the paired test and confidence interval target the same estimand and compatible assumptions.
- Re-run multiplicity correction after resolving the comparison family.
- Preserve paired deltas, interval bounds and adjusted p-values.
- Add independent model-training seeds wherever a V2 stage currently uses only one fit; report per-seed results and uncertainty.

### Robustness
Extend the suite with correlated temporal and host/subsystem outages; targeted event-type and source suppression; replay, duplication, reordering and tampered attributes; and mixed loss/delay/attribute faults. Keep synthetic fault labels distinct from naturally observed collector failures.

### Baseline fairness and ablation
Match methods on temporal partitions, decision-time features and evidence budgets. Record tuning and threshold-selection rules. Ablate reliability, activity, degree and combined features individually. Report platform-specific outcomes and prevalence references.

### External validation
Use a distinct dataset, campaign or host population only after documenting label compatibility and feature availability. A different OS alone is not clean external validation if workload, campaign and label semantics also change.

## Reproduction status

**Documented:** experiment inventory, temporal partitions, label semantics, fault families, acquisition policies, budget definitions, episode repetitions, statistical summaries and chronological replay check.

**Still required:** resolve inferential discrepancies, record immutable run manifests and historical environments, verify model-stage seed coverage, and strengthen correlated/adversarial fault and external-validity testing.

See [Reproduction Criteria](Reproduction%20Criteria.md), [Methodology and Limitations](Methodology%20and%20Limitations.md) and [Statistical Interpretation](Statistical%20Interpretation.md).
