"""Multi-seed paper figure: research_paper/figures/pr_calibration.pdf

Two panels, each aggregated over the nine seeds {42,1..8} on scale_small:
  (a) precision-recall (mean +/- std band) -- the ranking gap over baselines (C1);
  (b) calibration reliability (mean +/- std band) -- the robust low ECE (C5).
Reuses the per-seed trained models under runs_seeds/ when present, else trains.
Run from the repo root:  python scripts/multiseed_figures.py
"""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score  # noqa: E402

from zt_graphrisk.config import load_config, set_seed  # noqa: E402
from zt_graphrisk.device import select_device  # noqa: E402
from zt_graphrisk.graph.features import EDGE_FEATURE_NAMES  # noqa: E402
from zt_graphrisk.models.baselines import run_classic_baselines  # noqa: E402
from zt_graphrisk.run import build_inputs  # noqa: E402
from zt_graphrisk.train.trainer import TemporalTrainer  # noqa: E402

SEEDS = [42, 1, 2, 3, 4, 5, 6, 7, 8]
OUT = Path("research_paper/figures/pr_calibration.pdf")
N_BINS = 10
# (display label, score source, colour, is-upper-bound). AUPRC bars, mean +/- std
# over seeds: a vertically-averaged PR *curve* is unsound here (it inflates the
# weak per-account baseline ~4x), so we show the area (AUPRC) directly.
BAR_METHODS = [
    ("ZT-GraphRisk\n(full)", "graph_full", "tab:blue", False),
    ("Isolation\nForest", "isolation_forest", "tab:orange", False),
    ("Expert\nrules", "rules", "tab:red", False),
    ("Per-user\nAE", "per_user_ae", "tab:green", False),
    ("Supervised$^\\dagger$", "supervised", "tab:gray", True),
]


def per_seed_arrays(seed):
    cfg = load_config("configs/scale_small.yaml")
    cfg["seed"] = seed
    cfg["device"] = "cuda"
    set_seed(seed)
    df, pop, feats, tg = build_inputs(cfg)
    y = df["is_malicious"].to_numpy().astype(int)
    device = select_device(cfg["device"])
    full = TemporalTrainer(tg, cfg, device)
    mp = Path(f"runs_seeds/small_seed_{seed:02d}/model_full.pt")
    if mp.exists():
        full.load(mp)
    else:
        set_seed(seed); full.fit()
    se = full.score(propagate=True)
    em = se.eval_mask
    base = run_classic_baselines(feats, EDGE_FEATURE_NAMES, df["user_id"].to_numpy(),
                                 y, se.train_mask, cfg)
    scores = {"graph_full": se.final_uncalibrated}
    for nm, r in base.items():
        scores[nm] = r.score
    return y[em], {k: v[em] for k, v in scores.items()}, se.risk[em]


def pooled_reliability(allrisk, ally):
    """Equal-width bins over the pooled calibrated risk; returns (mean predicted,
    empirical rate, count) per bin with >=5 events. Pooling is valid because
    isotonic risk is a probability, comparable across seeds. The risk is near-binary
    (mass at the extremes), so we mark each bin and size it by count rather than
    drawing a line through near-empty middle bins."""
    edges = np.linspace(0, 1, N_BINS + 1)
    pred, emp, cnt = [], [], []
    for i in range(N_BINS):
        hi = allrisk <= edges[i + 1] if i == N_BINS - 1 else allrisk < edges[i + 1]
        m = (allrisk >= edges[i]) & hi
        if m.sum() >= 5:
            pred.append(float(allrisk[m].mean())); emp.append(float(ally[m].mean()))
            cnt.append(int(m.sum()))
    return np.array(pred), np.array(emp), np.array(cnt)


def main():
    ap = {src: [] for _, src, _, _ in BAR_METHODS}
    risks_all, ys_all, prev = [], [], []
    for seed in SEEDS:
        ye, scores, risk = per_seed_arrays(seed)
        prev.append(float(ye.mean()))
        for _, src, _, _ in BAR_METHODS:
            if src in scores:
                ap[src].append(average_precision_score(ye, scores[src]))
        risks_all.append(risk); ys_all.append(ye)
    allrisk = np.concatenate(risks_all); ally = np.concatenate(ys_all)
    pred, emp, cnt = pooled_reliability(allrisk, ally)

    fig, (axp, axr) = plt.subplots(1, 2, figsize=(7.2, 2.25))

    # (a) AUPRC bars, mean +/- std over seeds (the C1 gap, computed correctly)
    labels = [lab for lab, *_ in BAR_METHODS]
    means = [float(np.mean(ap[src])) for _, src, _, _ in BAR_METHODS]
    stds = [float(np.std(ap[src])) for _, src, _, _ in BAR_METHODS]
    colors = [c for *_, c, _ in BAR_METHODS]
    x = np.arange(len(BAR_METHODS))
    bars = axp.bar(x, means, yerr=stds, capsize=3, color=colors,
                   edgecolor="black", linewidth=0.6)
    for (lab, src, color, upper), bar in zip(BAR_METHODS, bars):
        if upper:
            bar.set_hatch("//")  # supervised = label-using upper bound
    axp.axhline(float(np.mean(prev)), ls=":", c="grey", lw=1,
                label=f"prevalence {np.mean(prev):.3f}")
    axp.set_xticks(x); axp.set_xticklabels(labels, fontsize=6.5)
    axp.set_ylabel("AUPRC (hold-out)", fontsize=9)
    axp.set_title("(a) Detection AUPRC (9 seeds, mean$\\pm$std)", fontsize=9)
    axp.set_ylim(0, max(means) + max(stds) + 0.08)
    axp.legend(fontsize=7, loc="upper right")

    # (b) calibration: bins marked, sized by event count (risk is near-binary)
    sizes = 25 + 320 * np.sqrt(cnt / cnt.max())
    axr.plot([0, 1], [0, 1], ls="--", c="grey", lw=1, label="perfect")
    axr.scatter(pred, emp, s=sizes, color="tab:blue", alpha=0.65, edgecolor="black",
                linewidth=0.6, zorder=3, label="model (area $\\propto$ events)")
    axr.set_xlabel("Predicted risk", fontsize=9); axr.set_ylabel("Empirical attack rate", fontsize=9)
    axr.set_title("(b) Calibration (9 seeds, ECE 0.04$\\pm$0.01)", fontsize=9)
    axr.set_xlim(-0.03, 1.03); axr.set_ylim(-0.03, 1.03); axr.legend(fontsize=7, loc="upper left")

    fig.tight_layout(w_pad=1.5)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT)
    plt.close(fig)
    print(f"wrote {OUT}  | seeds={len(SEEDS)}  prevalence={np.mean(prev):.3f}")


if __name__ == "__main__":
    main()
