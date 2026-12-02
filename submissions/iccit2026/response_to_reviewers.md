# ICCIT 2026 — Paper 3550 (ZT-GraphRisk): changes made for the camera-ready

ICCIT does not ask accepted papers for a response file. This record maps each reviewer comment to the change in `research_paper/ZT-GraphRisk.tex`. The page limit is 6 pages including references; the revised paper is exactly 6.

## Reviewer 1 — writing flow, captions, presentation of results and contributions
- Shortened and reordered the abstract and introduction. The introduction now states the problem, the three requirements (relational, calibrated, explainable) and then the contributions.
- Rewrote the contributions as four bolded, distinct items.
- Rewrote the C2, C5, LANL and Discussion subsections in shorter, plainer sentences.
- Made the table captions self-contained: the configurations table says what the two settings are, and the LANL table states the main result.

## Reviewer 3 — cooperative threat model; small scale
- Threat model: "Assumptions and scope" now says explicitly that the attacker is detector-unaware. It names adaptive evasion, log tampering and training-stream poisoning as out of scope, citing Zügner et al.
- Limitations: a new **Adversary** paragraph describes concrete mimicry and poisoning strategies and what partly mitigates them.
- Scale: a new **Scale** paragraph compares our sizes (300 users; 530k LANL events) with enterprise scale. A complexity analysis was added to the method section.

## Reviewer 4
1. **Novelty vs UEBA / graph anomaly detection.** Added a "Positioning" paragraph to Related Work listing four differences. The first contribution is now the diagnosis of link-prediction normalcy, which is the scoring rule used by Euler (NDSS'22) and Jbeil (S&P'24).
2. **Newer SOTA baselines.** Added DOMINANT, CoLA, Euler and Jbeil to Related Work, with discussion. *These methods were not re-run on our data.* This is stated openly in Limitations and Future Work. Our link-prediction head (0.55 AUROC vs 0.83) is the closest family-level comparison to Euler and Jbeil.
3. **Why temporal ≤ static under sparsity.** C3 now gives three reasons: (i) GRU states go stale on idle nodes; (ii) burst attacks fit inside one window; (iii) the causal features already summarize history. Each reason is consistent with the observed per-type results. Continuous-time memory (TGN) is named as the fix.
4. **Adaptive adversaries / poisoning.** Added a threat-model scope statement and the Adversary limitations paragraph. *No new experiments were run.* This is listed as future work.
5. **Complexity / scalability / runtime.** Added a per-snapshot complexity analysis, O(L(|E|h+|V|h²) + K|E|): linear in events and nodes, with memory bounded by one window. *No new runtime measurements were taken*, and the paper says so.
6. **Synthetic-data limits.** Expanded the "Synthetic data" limitations paragraph: it covers what may not generalize, which relative findings we expect to transfer, and what LANL supports.
7. **References.** Reformatted every reference to IEEE style (italic venues, standard abbreviations, issue and page numbers where known, DOI for LANL). Added 5 references, 2 of them from 2022–2024. Removed 3 low-value ones (Adam, PyTorch, a dynamic-graph survey).

## Final review fixes (2026-12-02)
- The task statement and Fig. 1 caption no longer say labels are used "for evaluation only". Labels also fit the isotonic calibration map, as Sec. IV-E already said.
- The risk-propagation text now matches `zt_graphrisk/models/propagation.py`. The adjacency is row-normalized (neighbour mean), not symmetric. α is the damping weight, not the teleport probability. The text now defines p_e as the mean propagated risk of the event's four entities.
- References are renumbered in order of first citation (IEEE style). Euler and Jbeil, cited in the Introduction, are now [2] and [3].
- Removed the overfull line in the Explanations paragraph. The paper still builds to 6 pages with no overfull boxes.
- Checked against the guidelines page: the first-page header and footer match.
- CMT deadline: **3 Dec 2026, 08:00 BST**.

## Still open, needed before upload
- ~~Replace the placeholder authors~~ Done 2026-11-29: all 5 CMT authors, in CMT order. 2026-12-02: added each author's department and city (IEEE template format). Md Sazzad Siddique's email in the paper is now sazzadsiddique@inceptapharma.com; CMT still has mdsazzadsiddique0@gmail.com.
- Get the camera-ready PDF through IEEE PDF eXpress (conference ID 72912X). Then upload `3550.pdf`, `3550_express.pdf`, `3550_copyright.pdf`, `3550_payment.pdf` and `3550_AI.pdf` to CMT. CMT's form asks for `3550_AI.pdf`, not `3550_AI_Declaration_Form.pdf`.
- AI declaration: ICCIT requires disclosing any generative-AI use beyond grammar checking. Decide what to declare and whether the paper needs an acknowledgement line.
- Run a similarity check (must be below 30%).
- GitHub repository linked in Reproducibility (`github.com/MDSAZZADSIDDIQUE/zt-graphrisk`) returned **404** on 2026-11-29. Make it public, or change the link, before PDF eXpress.
