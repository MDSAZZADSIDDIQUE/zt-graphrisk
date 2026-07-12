"""Generate the popularity-bias figure: research_paper/figures/popularity_bias.pdf

Same trained model, two normalcy heads, on the canonical run (scale_small, seed 42):
  (a) a link-prediction normalcy head scores dense attack bursts as *more* normal
      than benign traffic (the popularity bias -> AUROC below random);
  (b) reconstruction-error normalcy separates them correctly (the design we use).
The attack distribution visibly flips sides between the panels.

Deterministic: trains the seed-42 model and scores both ways, then plots the real
hold-out anomaly arrays (no smoothing of the underlying scores, no hand-set numbers).
Run from the repo root:  python scripts/popularity_bias_figure.py
"""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless; must precede pyplot import
# Embed TrueType (Type 42) rather than matplotlib's default Type 3 fonts, which
# IEEE PDF eXpress / conference checks reject.
matplotlib.rcParams["pdf.fonttype"] = 42
matplotlib.rcParams["ps.fonttype"] = 42
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from scipy.stats import gaussian_kde  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

from zt_graphrisk.config import load_config, set_seed  # noqa: E402
from zt_graphrisk.device import select_device  # noqa: E402
from zt_graphrisk.run import build_inputs  # noqa: E402
from zt_graphrisk.train.trainer import TemporalTrainer  # noqa: E402

CONFIG = "configs/scale_small.yaml"
SEED = 42
OUT = Path("research_paper/figures/popularity_bias.pdf")


def holdout_scores(cfg, device):
    """Train the seed-42 model; return (labels, recon anomaly, link anomaly) on the
    temporal hold-out. anomaly_link_weight only changes scoring, not the model."""
    set_seed(int(cfg["seed"]))
    df, pop, feats, tg = build_inputs(cfg)
    labels = df["is_malicious"].to_numpy().astype(int)
    set_seed(int(cfg["seed"]))
    trainer = TemporalTrainer(tg, cfg, device)
    trainer.fit()
    trainer.anomaly_link_weight = 0.0
    recon = trainer.score(propagate=False)
    trainer.anomaly_link_weight = 1.0
    link = trainer.score(propagate=False)
    em = recon.eval_mask
    return labels[em], recon.anomaly[em], link.anomaly[em]


def _panel(ax, y, score, title, annotate=False):
    xs = np.linspace(0.0, 1.0, 256)
    for lab, color, name in [(0, "tab:blue", "benign"), (1, "tab:red", "attack")]:
        v = score[y == lab]
        if v.size < 2 or np.ptp(v) < 1e-6:
            continue
        dens = gaussian_kde(v)(xs)
        ax.fill_between(xs, dens, color=color, alpha=0.30)
        ax.plot(xs, dens, color=color, lw=1.6, label=name)
        ax.axvline(float(np.median(v)), color=color, ls="--", lw=1.1)
    ax.set_title(title, fontsize=8)
    ax.set_xlim(0, 1)
    ax.set_yticks([])
    ax.set_ylabel("density", fontsize=8)
    if annotate:
        # data-anchored: point at the attack median (low anomaly = "normal")
        am = float(np.median(score[y == 1]))
        ymax = ax.get_ylim()[1]
        ax.annotate("attacks scored\nas MORE normal", xy=(am, 0.45 * ymax),
                    xytext=(0.03, 0.64), textcoords="axes fraction", fontsize=7.5,
                    ha="left", va="center", color="tab:red",
                    arrowprops=dict(arrowstyle="->", color="tab:red", lw=1.1))


def main():
    cfg = load_config(CONFIG)
    cfg["seed"] = SEED
    cfg["device"] = "cuda"
    device = select_device(cfg["device"])
    y, recon, link = holdout_scores(cfg, device)
    auc_recon = roc_auc_score(y, recon)
    auc_link = roc_auc_score(y, link)

    fig, axes = plt.subplots(2, 1, figsize=(3.5, 3.9), sharex=True)
    _panel(axes[0], y, link, f"(a) Link-prediction normalcy:  AUROC {auc_link:.2f}", annotate=True)
    _panel(axes[1], y, recon, f"(b) Reconstruction normalcy (used):  AUROC {auc_recon:.2f}")
    axes[0].legend(fontsize=7.5, loc="upper right", framealpha=0.9)
    axes[1].set_xlabel("normalcy anomaly score   (0 = normal  $\\rightarrow$  1 = anomalous)",
                       fontsize=8)
    fig.tight_layout(h_pad=0.8)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT)
    plt.close(fig)
    print(f"wrote {OUT}  | seed {SEED}  link AUROC={auc_link:.3f}  recon AUROC={auc_recon:.3f}  "
          f"| eval pos={int(y.sum())}/{len(y)}")


if __name__ == "__main__":
    main()
