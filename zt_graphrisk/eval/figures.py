"""Figure export (PDF) for the paper. Matplotlib with the non-interactive Agg
backend so it renders headless on the target Windows/WSL box.

Every figure is derived from the real evaluation arrays; there is no smoothing or
hand-placed annotation. Each function saves one PDF and returns its path.
"""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless; must precede pyplot import
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import precision_recall_curve, roc_curve  # noqa: E402

from zt_graphrisk.logging_utils import get_logger  # noqa: E402

logger = get_logger(__name__)


def _save(fig, out_dir: Path, name: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}.pdf"
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    logger.info("Wrote figure -> %s", path)
    return path


def pr_curves(y: np.ndarray, method_scores: dict[str, np.ndarray], out_dir: Path,
              name: str = "pr_curves") -> Path:
    fig, ax = plt.subplots(figsize=(5, 4))
    for label, s in method_scores.items():
        if y.sum() == 0:
            continue
        p, r, _ = precision_recall_curve(y, s)
        ax.plot(r, p, label=label, linewidth=1.5)
    ax.axhline(float(y.mean()), ls="--", c="grey", lw=1, label=f"prevalence={y.mean():.3f}")
    ax.set_xlabel("Recall"); ax.set_ylabel("Precision")
    ax.set_title("Precision-Recall (temporal hold-out)")
    ax.legend(fontsize=7, loc="upper right"); ax.set_ylim(0, 1.02)
    return _save(fig, out_dir, name)


def roc_curves(y: np.ndarray, method_scores: dict[str, np.ndarray], out_dir: Path,
               name: str = "roc_curves") -> Path:
    fig, ax = plt.subplots(figsize=(5, 4))
    for label, s in method_scores.items():
        if y.sum() == 0:
            continue
        fpr, tpr, _ = roc_curve(y, s)
        ax.plot(fpr, tpr, label=label, linewidth=1.5)
    ax.plot([0, 1], [0, 1], ls="--", c="grey", lw=1)
    ax.set_xlabel("False positive rate"); ax.set_ylabel("True positive rate")
    ax.set_title("ROC (temporal hold-out)")
    ax.legend(fontsize=7, loc="lower right")
    return _save(fig, out_dir, name)


def per_type_bars(per_type: dict[str, dict[str, float]], out_dir: Path,
                  name: str = "per_type_auprc") -> Path:
    """Grouped bars of per-attack-type AUPRC for each method in ``per_type``
    (method -> {attack_type -> auprc})."""
    methods = list(per_type)
    types = list(next(iter(per_type.values())))
    x = np.arange(len(types))
    w = 0.8 / max(1, len(methods))
    fig, ax = plt.subplots(figsize=(6, 4))
    for i, m in enumerate(methods):
        vals = [per_type[m].get(t, np.nan) for t in types]
        ax.bar(x + i * w, vals, width=w, label=m)
    ax.set_xticks(x + w * (len(methods) - 1) / 2)
    ax.set_xticklabels(types, rotation=20, ha="right")
    ax.set_ylabel("AUPRC (one-vs-benign)")
    ax.set_title("Per-attack-type detection")
    ax.legend(fontsize=7)
    return _save(fig, out_dir, name)


def reliability_diagram(y: np.ndarray, prob: np.ndarray, out_dir: Path,
                        name: str = "reliability", n_bins: int = 10) -> Path:
    edges = np.linspace(0, 1, n_bins + 1)
    mids, accs = [], []
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (prob >= lo) & (prob < hi if hi < 1 else prob <= hi)
        if m.any():
            mids.append(prob[m].mean()); accs.append(y[m].mean())
    fig, ax = plt.subplots(figsize=(4.5, 4.5))
    ax.plot([0, 1], [0, 1], ls="--", c="grey", lw=1, label="perfect")
    ax.plot(mids, accs, "o-", lw=1.5, label="model")
    ax.set_xlabel("Predicted risk"); ax.set_ylabel("Empirical attack rate")
    ax.set_title("Calibration reliability"); ax.legend(fontsize=8)
    ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    return _save(fig, out_dir, name)


def policy_frontier(sweep, out_dir: Path, name: str = "policy_frontier") -> Path:
    """Recall and precision vs the false-alert budget (per user-day)."""
    fig, ax = plt.subplots(figsize=(5.5, 4))
    s = sweep.sort_values("false_alerts_per_user_day")
    ax.plot(s["false_alerts_per_user_day"], s["recall"], "o-", lw=1.5, label="recall")
    ax.plot(s["false_alerts_per_user_day"], s["precision"], "s-", lw=1.5, label="precision")
    ax.set_xlabel("False alerts per user-day"); ax.set_ylabel("Rate")
    ax.set_title("Zero-trust operating frontier")
    ax.legend(fontsize=8); ax.set_ylim(0, 1.02)
    return _save(fig, out_dir, name)
