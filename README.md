# ZT-GraphRisk

**Dynamic Identity-Graph Learning for Explainable Zero-Trust Risk Scoring.**

ZT-GraphRisk is the experimental engine behind an IEEE-conference paper. It runs
a complete, reproducible pipeline on **synthetic** enterprise identity logs:

1. **Generate** labelled user→device→app→resource access events, with injected
   account-takeover, token/session-theft, insider-abuse and lateral-movement
   attacks.
2. **Build** a *dynamic temporal identity graph* (one snapshot per time window).
3. **Learn** normal behaviour with a temporal GNN graph-autoencoder and turn
   reconstruction error into a calibrated risk score.
4. **Propagate** risk along identity→resource relationships (the core novelty).
5. **Explain** why an event/edge is risky and **localize** the attack.
6. **Simulate** zero-trust enforcement and **evaluate** against baselines, with
   paper-ready tables (CSV + LaTeX) and figures (PDF).

## Research claims (tested honestly)

Verdicts across **nine seeds** (modal verdict, and on how many of nine seeds the
fixed rule returns it), as reported in the paper (Table II):

| Claim | Statement | `scale_small` | `scale_large` |
|:--|:--|:--|:--|
| **C1** | Graph model beats per-account detectors | supported 6/9 (9/9 vs per-user AE) | supported 9/9 |
| **C2** | Risk propagation helps multi-hop / lateral attacks | supported 6/9 | partial 8/9 |
| **C3** | Temporal recurrence beats a static graph | supported 5/9 | not supported 8/9 |
| **C4** | Explanations localize attacks | supported 9/9 | supported 9/9 |
| **C5** | The score yields an operable policy | partial 8/9 | partial 9/9 |

Per-seed outputs are in [`results_seeds/`](results_seeds/); the single canonical
run (`scale_small`, seed 42) is in [`results/REPORT.md`](results/REPORT.md). The
seed-42 run is optimistic (it shows all five claims supported), which is why the
paper reports the nine-seed distribution. All numbers are produced by
`python -m zt_graphrisk.run`. **Nothing is hard-coded or hand-tuned.**
The decision rule for each claim is fixed, in the open, in
[`zt_graphrisk/eval/claims.py`](zt_graphrisk/eval/claims.py) — a claim can come
back `partial` or `not supported`, and C2 is reported as net-negative on the
single-actor insider case where propagation has nothing to propagate along.

## Honesty & scope

- **Synthetic data, clearly labelled.** All events are generated; the data is not
  real user activity. The generator models Azure AD / Okta-style sign-in logs.
- **Labels are evaluation-only.** `is_malicious`, `attack_type`, `attack_id`,
  `attack_onset_ts` are emitted for scoring **only** and are never consumed as
  model features at inference. The one exception is the explicitly-flagged
  `supervised` upper-bound probe (`uses_labels=True`). Leakage-safety is enforced
  by unit tests (flip every label → the unsupervised scores are bit-identical).
- **Leakage-safe, causal features.** Novelty/recency features use only an
  entity's prior history; scales are fixed constants, not dataset-global stats.
- **Strict temporal hold-out.** The last 40% of snapshots in time are held out;
  calibration and operating thresholds are fit only on the earlier region.

## Hardware target & reproducibility

Developed for a **GTX 1650 (4 GB, CUDA cc 7.5)** + Ryzen 5 3550H + 16 GB RAM,
on native **Windows 11** and **WSL2**. The model processes one snapshot at a time
with truncated BPTT, peaking at well under 0.1 GB VRAM on `scale_small`; a CUDA
OOM guard auto-shrinks `hidden_dim` and retries. With no GPU it falls back to CPU.

Every run is seeded (Python/NumPy/PyTorch + deterministic kernels) and records
its config hash, resolved config, environment fingerprint (`env.json`), model
bundles and log in a self-contained `runs/<timestamp>-<hash>/` directory. Two
independent runs produce **bit-identical** `comparison.csv` and `claims.csv`.

The temporal GNN (GraphSAGE/GAT message passing + `GRUCell`) is **hand-rolled in
pure PyTorch** — no `torch_geometric` dependency — so the build needs only the
verified `torch 2.6.0+cu124` stack.

## Install

Python **3.11+**. A working `torch` is the only delicate dependency.

```bash
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
# GPU build that this repo was verified against:
#   pip install torch==2.6.0 --index-url https://download.pytorch.org/whl/cu124
pip install -e .                                # optional: installs the `zt-graphrisk` console script
```

## Quickstart

The canonical, OS-agnostic entry point is the Python module:

```bash
python -m zt_graphrisk.run --config configs/scale_small.yaml
```

**Native Windows 11** (no `make` required):

```powershell
.\scripts\run.ps1                                  # scale_small, full pipeline
.\scripts\run.ps1 -Config configs\scale_large.yaml
.\scripts\run.ps1 -Stage data                      # just synthesize the dataset
```

**Linux / WSL2:**

```bash
make all            # full pipeline (CONFIG=configs/scale_small.yaml by default)
make data           # synthesize the dataset only
make train          # train + save model bundles
make eval           # evaluate the most recent trained run
make test           # run the unit-test suite
make clean          # remove generated data / runs / results
```

Outputs land in `results/` (`REPORT.md`, `tables/*.csv` + `*.tex`,
`figures/*.pdf`) and a fresh `runs/<...>/` directory.

### Stages

`--stage {all,data,train,eval}` (default `all`). All stages are deterministic, so
`train` then `eval` across two processes reproduces a single `all` run exactly.
`eval` reloads saved model bundles and re-scores without retraining.

```bash
python -m zt_graphrisk.run --config configs/scale_small.yaml --stage train --run-dir runs/exp1
python -m zt_graphrisk.run --config configs/scale_small.yaml --stage eval  --run-dir runs/exp1
```

## Configuration

YAML configs with single-inheritance via `base:` and deep-merge
([`zt_graphrisk/config.py`](zt_graphrisk/config.py)):

- [`configs/default.yaml`](configs/default.yaml) — every knob, documented.
- [`configs/scale_small.yaml`](configs/scale_small.yaml) — fast canonical run (60
  users, 7 days). **Use this first.**
- [`configs/scale_large.yaml`](configs/scale_large.yaml) — larger stress run.

## Repository layout

```
zt_graphrisk/
  config.py  device.py  logging_utils.py   # reproducible config / GPU / logging
  data/      schema, profiles, generator, attacks, exporters
  graph/     leakage-safe features + temporal-graph builder
  models/    temporal_gnn, heads (autoencoder + risk), propagation, baselines
  train/     trainer (TBPTT, calibration), losses
  eval/      metrics, policy, explain, figures, tables, claims, report
  run.py     CLI entry point (data -> graph -> train -> eval)
configs/          scale_small / scale_large / LANL configs
scripts/          run wrappers + multi-seed and popularity-bias figure scripts
tests/            unit + end-to-end tests
results/          canonical run (seed 42): REPORT.md + tables
results_seeds/    nine-seed sweep, per scale and seed
research_paper/   IEEE paper source (ZT-GraphRisk.tex), figures, built PDF
submissions/      venue notes (response to reviewers); correspondence PDFs are git-ignored
LANL_SCOPE.md     how the LANL real-data run is scoped and reproduced
```

The paper is `research_paper/ZT-GraphRisk.tex` (IEEE ICCIT 2026). Build it with
`pdflatex ZT-GraphRisk.tex`, run three times; `IEEEtran.cls` is in the folder.

## Evaluation protocol

- **Ranking metrics** (AUPRC, AUROC, per-attack-type) use the *uncalibrated*
  fused score — isotonic calibration is monotone but introduces ties that can
  only depress ranking numbers, so it is reserved for thresholds/ECE.
- **Operating points** pick a threshold on the *training* region at a target
  benign FPR, then apply it to the hold-out, so alert volume, recall and
  time-to-detect are comparable across methods and never tuned on eval.
- **Calibration** (isotonic/Platt) is fit on disclosed training-region labels; it
  changes the score→probability map and thresholds, not the ranking.

## Models & baselines

- **ZT-GraphRisk** — temporal graph-autoencoder normalcy + behavioural-deviation
  prior + identity-graph risk propagation, calibrated to [0,1].
- **Ablations** — `no_propagation` (C2) and `static` (C3) share the full model's
  data/graph/seed and differ only in the switch under test.
- **Baselines** — expert rules, IsolationForest, a per-user linear autoencoder
  (C1 user-level contrast), and a labelled-fraction `supervised` upper-bound
  probe. All baselines consume the **same** features as the GNN, so any gap is
  about modelling, not inputs.

## Explanations

For each flagged event ZT-GraphRisk reports (a) the context features the
autoencoder failed to reconstruct, and (b) the highest propagated-risk connected
identities — *why this is risky in the graph*. Worked examples are written to
`results/explanations.json` and summarised in `REPORT.md`.

## Testing

```bash
python -m pytest          # 43 tests: schema, generator, graph/leakage/causality,
                          # model determinism + label-safety, baselines, eval
                          # metric math, and an end-to-end pipeline smoke test
```

## Limitations

- Results are on **synthetic** data; absolute numbers do not transfer to a real
  tenant. The contribution is the method and the honest, reproducible comparison.
- Propagation helps multi-hop/lateral attacks but **not** single-actor insider
  abuse, where there is no malicious path to propagate along — reported as-is.
- **The edge is regime-dependent, and we report it honestly.** On the sparser
  `scale_large` run (~1.4% prevalence) the graph-vs-baseline (C1) and
  explanation-localization (C4) advantages persist, but the temporal-vs-static
  gain (C3) washes out (essentially tied) and propagation becomes attack-type
  specific (C2 partial). The method's advantage is clearest when the attack
  signal is not vanishingly rare; this is stated rather than hidden.
- `scale_small`/`scale_large` are modest by design; the priority is correctness
  and reproducibility on 4 GB hardware over raw scale.

## License

MIT — see [`LICENSE`](LICENSE).
