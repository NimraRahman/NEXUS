# 2026 Related Research Comparison and NEXUS Positioning

**Scope:** 16 related 2026 works on provenance IDS, APT detection, evidence recovery, graph reduction, cross-OS transfer and evaluation methodology.

## Statistical comparability

This is a contextual comparison, not a common leaderboard. A valid head-to-head comparison would require the same dataset revision, temporal split, ground-truth version, counted unit (node/event/window/path/trail), thresholding protocol and metric definition. These conditions do not hold. Therefore, each paper's reported numbers are preserved in its own unit. No cross-paper p-values, confidence intervals, pooled means or ranking are computed.

## Comparative table

| Work (2026) | Problem / method | Data / evaluation unit | Reported quantitative results | Relation to NEXUS / comparability |
|---|---|---|---|---|
| **NEXUS (this project)** | Observation reliability, missing telemetry, event ranking, selective prediction, cross-domain transfer, budgeted evidence acquisition and pagination sensitivity | DARPA TC E3: FiveDirections, THEIA, CADETS; 277,656 sampled events; Windows/Linux/FreeBSD | V2 event-proxy AP/AUC: FiveDirections .1200/.5643 (prevalence .1128); THEIA .1316/.9256 (.0159); CADETS .1309/.5206 (.1387). LODO AP .1593/.0140/.2033. RQ3B recall/precision/nAUC: CADETS random .02992/.02502/.03392; FiveDirections activity .15256/.06892/.17455; THEIA activity .07118/.00726/.08176. Pagination 15/90 Holm-significant; chronological replay exact over 13,500 metric rows. | Project results, not a matched paper benchmark. Endpoint-touch event proxies and an independent backfill oracle differ from node/path labels used by most papers. |
| PIDSMaker (Bilot, Jiang & Pasquier), ACM KDD 2026 | Standardized, modular framework for PIDS development/evaluation | Multiple provenance datasets; integrates eight SOTA systems in the paper | Main contribution is reproducible preprocessing, labels, ablations, tuning and multi-run instability measurement, not one headline detector F1/AP. | Closest evaluation-infrastructure comparator. NEXUS uses compatible PIDSMaker sources but has custom sampling/proxy labels; it does not claim an official PIDSMaker leaderboard result. |
| Hybrid Time–Position Embedding (Gong et al.), Electronics 2026 | Temporal-position node embeddings for provenance IDS | DARPA E3 CADETS and TRACE; node-level classification | Proposed F1 .983/.969; precision .967/.953; recall .999/.988; PR-AUC .9257/.9869. FLASH baseline F1 .962/.969; PR-AUC .9102/.9838. | Node classification and paper-specific splits/labels; not comparable to NEXUS endpoint-proxy event AP. |
| EA-THGN (Alotaibi et al.), Information Sciences 2026 | Elastic trajectory-aware temporal heterogeneous GNN | Three DARPA TC E3 datasets; node classification | Abstract reports F1 up to .9998 and false positives reduced up to two orders of magnitude. | Detection comparator only. Different labels, evaluation and node unit; not a head-to-head. |
| RECAL (Zheng et al.), arXiv 2026 | Relation-balanced masked graph learning with relation-specific calibration | Three DARPA E3 datasets | F1 .9999/.9993/.9999; gains over best baselines +.88/.82/.42 percentage points; mean FPR reductions ~105x/4x/41x. CADETS relation frequencies differ by ~140,000x. | Conceptually related to relation/observation heterogeneity; node-level F1 is not comparable to NEXUS event-proxy AP or retrieval recall. Preprint. |
| MotifTrace (Chen et al.), Cybersecurity 2026 | Unsupervised temporal motif stage discovery and attack-path reconstruction | Six attack campaigns, including DARPA TC; multi-stage reconstruction | Average multi-stage Macro-F1 .88; >21% over strongest compared methods. | Investigation/path task, not fixed-record-budget oracle retrieval. |
| Two-Stage APT Detection with Event-Level Evidence Recovery (Tang & Zhang), CMC issue published Nov 2026 | Two-stage node detection plus traceable event/path recovery from frozen roots | CADETS, THEIA, OpTC-51 | Node F1 .9322/.9552/.8988. Evidence recovered for 14/15 roots. Median attack-event coverage 77.78–85.71%; stage coverage 66.67–100%; returned evidence median 6–8 unique events from contexts of 1,849–4,235; event reduction 99.62–99.81%; latency 126–205 s. | Closest investigation comparator. Their frozen-root Top-3 valid-path traceability differs from NEXUS's per-node independent backfill oracle; not directly comparable. |
| CSCProv (An et al.), Cybersecurity 2026 | Causal-semantic provenance graph compression | DARPA TC E3; downstream detection and graph-size measures | Up to 30x graph reduction; detection time down 32.7–48.3%; near-identical detection. Example MAGIC F1 CADETS .9548→.9684 and THEIA .9850→.9967. | Investigation scalability/compression task, not evidence selection under unique-record budget. |
| Beyond Node-Level Metrics (Alotaibi et al.), JIDMIS 2026 | Attack-trail false-positive/false-negative propagation and permutation-null control | Three DARPA TC E3 benchmarks; attack trails | On THEIA, higher-node-F1 detector yielded 3,761 false-positive trails vs rival's 657; near-equal node counts on CADETS differed ~3x in trail burden. Null-model significance mixed: 2/5 cells in one specification, none under circularity-free specification. | Strong methodological complement: node metrics can hide forensic costs. NEXUS measures record-return budgets/pagination; paper measures causal-trail burden. |
| GridPRISM (Zhang & Li), IJ Critical Infrastructure Protection 2026 | CPU-budgeted subgraph routing and semantic masking | CADETS, TRACE, IEEE-14; entity-level detection and CPU SLOs | Equal masking budget: absolute AP gains +.08/.13 and F1 gains +.08/.14 over uniform random masking; CPU P95 latency 15.7–108.6 ms; peak RSS .435–5.34 GB. | Budget-focused comparator, but its budget controls training-time masking and detection; NEXUS budgets analyst-side unique records. |
| Source-Only Cross-OS Transfer (Benabderrahmanea et al.), arXiv 2026 | Semantic embeddings, graph autoencoding and optimal transport for source-only transfer | DARPA TC Linux/Windows/BSD/Android; 12 ordered transfer pairs per scenario | Reports ROC-AUC and nDCG improvements over source-only baselines; abstract does not supply aggregate values. | Directly adjacent to NEXUS cross-OS concern; target-unlabelled ranking protocol differs from NEXUS label-proxy LODO. Preprint. |
| ProvICS (Shibbir & Tosh), arXiv 2026 | Hardware-in-the-loop multimodal industrial-control provenance dataset and IDS | 48h benign + 22h attack; 4 campaigns, 20 ICS ATT&CK techniques, 32 events; host/PLC provenance, Modbus DPI, process telemetry | Baseline detected all 32 labelled attack events; F1 .913; FPR 1.40%. | Different industrial CPS dataset and event labels; contextual evidence for realistic multi-layer telemetry needs. Preprint. |
| CGCLGAT-APT (Xu et al.), Computer Networks 2026 | Wavelet-enhanced GAT, adaptive denoising and distributed contrastive provenance learning | StreamSpot, Wget, DARPA E3 | Reports gains up to 72% precision, 34% recall and 62% F1 over its baselines; false-positive rates reduced up to 15%. | Representation/detection task, not NEXUS fixed-budget forensic retrieval. |
| TGL-APT (Chen et al.), arXiv 2026 | Graph distillation, adaptive temporal graph learning and attack-fingerprint alignment | Three DARPA E3 datasets | Reported F1 .957/.909/.889; training time, detection latency and memory reduced approx. 39%, 33%, 22% versus KAIROS. | Detection/investigation graph learning, different from endpoint-touch event AP and oracle retrieval. Preprint. |
| CrossHound, IEEE TIFS 2026 | Multi-source host/network provenance correlation and Steiner-tree attack path reconstruction | OpTC and LANL; attack-step evaluation on DARPA OpTC | Reports 3–18% higher F1 and 29% fewer false positives than baselines; reconstructs 97% attack steps in OpTC. | Multi-source path investigation; no shared retrieval oracle or identical E3 test protocol. |
| How Benchmarks and Evaluation Protocols Shape Conclusions (Guerra et al.), arXiv 2026 | Temporal split, validation-only calibration, label and investigation-utility audit | Audited public provenance datasets, primarily E3 | Training-derived allowlist matches/exceeds selected learned baselines on 3/4 primary datasets at key operating points; alerting and investigation utility diverge. | Direct methodological comparator. NEXUS adds explicit node-vs-record budget and pagination sensitivity experiments. Preprint. |
| Where the Numbers Come From (Moon et al.), arXiv 2026 | Audits nine PIDS implementations, labels, fixed-alert scoring, checkpoint selection and encoder inputs | Audited implementations; CADETS/ThreaTrace examples | ThreaTrace reported precision .938 with neighbourhood credit, while only 7/994 alarms carried its native attack label. Removing test-label checkpoint selection lowered ADP .16–.33 over four 40-member Word2Vec configurations. | Directly related to NEXUS label-unit/metric transparency. Does not evaluate NEXUS's unique-record budget. Preprint. |

## Statistical reading

### Detector performance is not NEXUS's strongest result
Several 2026 node-level detector papers report F1 from .90 to near 1.0. NEXUS V2 event-proxy AP ranges .120–.132 and frozen-threshold F1 ranges .012–.247. These are different units and cannot be directly ranked, but the within-NEXUS prevalence check is sobering: AP/prevalence equals 1.06x FiveDirections, 8.29x THEIA and .94x CADETS. The project does not establish a strong general-purpose IDS.

### Investigation and budget are the closest contribution area
The 2026 papers on event-level recovery, graph compression, attack trails and resource-bounded routing establish investigation cost as an important problem. NEXUS tests a distinct question: do strategy rankings survive when node query counts are replaced with exact unique-record budgets? They do not. Degree-based selection loses its apparent node-budget advantage; the leading unique-record policy depends on OS/dataset.

### Observation reliability gains are not universal
NEXUS tests reliability signals under synthetic loss/delay/clock-drift/incomplete-attribute faults. Combined activity/reliability does not beat activity-only in mean RQ3B recall on any platform. This negative result is important and should not be rewritten as a successful universal reliability improvement.

### Pagination changes some scores
The final experiment reports 15/90 Holm-significant comparisons, though two adjusted p-values are below .05 while their supplied bootstrap CIs cross zero. The leading recall policy remains stable per dataset, but exact metrics and secondary comparisons are not fully pagination-invariant.

## NEXUS's additive contributions

1. Same policy family under node-query and equal unique-record budgets, revealing a measurement artifact in the former budget.
2. Controlled pagination-order experiment with exact chronological replay check.
3. Cross-platform and cross-fault negative findings, rather than claiming a universally successful reliability fusion.
4. Explicit proxy-label and independent-backfill oracle boundaries.
5. Transparent separation of detector metrics from investigation workload and evidence recovery metrics.

## Limitations and submission cautions

- Do not claim NEXUS beats the published systems; headline metrics are not directly comparable.
- Do not claim NEXUS recovers irretrievably lost records; its query oracle assumes an independent retained reference source.
- Do not claim synthetic fault diagnosis is real-world collector validation.
- Do not use 15/90 significant comparisons as a standalone measure of importance. Report deltas, intervals and absolute metric changes.
- Reconcile the two p-value/CI inconsistencies before a paper submission.

## References

1. PIDSMaker, ACM KDD 2026: https://arxiv.org/abs/2601.22983 and https://doi.org/10.1145/3770855.3817514
2. Hybrid Time–Position Embedding, Electronics 2026: https://doi.org/10.3390/electronics15051004
3. EA-THGN, Information Sciences 2026: https://doi.org/10.1016/j.ins.2026.123518
4. RECAL, arXiv 2026: https://arxiv.org/abs/2609.16462
5. MotifTrace, Cybersecurity 2026: https://doi.org/10.1186/s42400-026-00651-x
6. Two-Stage APT Detection with Event-Level Evidence Recovery, CMC issue published Nov 2026: https://doi.org/10.32604/cmc.2026.091942
7. CSCProv, Cybersecurity 2026: https://doi.org/10.1186/s42400-026-00648-6
8. Beyond Node-Level Metrics, JIDMIS 2026: https://www.jidmis.org/index.php/jidmis/article/view/4322
9. GridPRISM, IJ Critical Infrastructure Protection 2026: https://doi.org/10.1016/j.ijcip.2026.100849
10. A Source Domain is All You Need, arXiv 2026: https://arxiv.org/abs/2606.10216
11. ProvICS, arXiv 2026: https://arxiv.org/abs/2607.05989
12. CGCLGAT-APT, Computer Networks 2026: https://doi.org/10.1016/j.comnet.2026.112681
13. TGL-APT, arXiv 2026: https://arxiv.org/abs/2608.19750
14. CrossHound, IEEE TIFS 2026: https://doi.org/10.1109/TIFS.2026.3734719
15. How Benchmarks and Evaluation Protocols Shape Conclusions, arXiv 2026: https://arxiv.org/abs/2608.01454
16. Where the Numbers Come From, arXiv 2026: https://arxiv.org/abs/2609.33532
