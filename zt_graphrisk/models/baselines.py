"""Non-graph baseline detectors for the comparison tables.

All baselines consume the *same* leakage-safe causal event features as the
temporal GNN (``zt_graphrisk.graph.features``), so any quality gap reflects the
**modelling** -- graph structure + propagation + recurrence -- not richer inputs.
Each detector is fit on the training region and scores every event; the evaluation
stage applies the temporal hold-out mask.

Families
--------
* ``rules``           -- transparent expert/SIEM-style severity rules (stateless).
* ``isolation_forest``-- classic point-anomaly detector over event features.
* ``per_user_ae``     -- a *user-level* linear autoencoder (per-user PCA
  reconstruction). This is the C1 contrast: every event is judged only against
  that user's own normal, with no identity-graph context or propagation.
* ``supervised``      -- a labelled-fraction probe. THE ONE baseline allowed to
  read ground-truth labels (``uses_labels=True``); it is an upper-bound sanity
  reference, not an unsupervised detector.

The graph ablations (``static_gnn`` for C3, ``no_propagation`` for C2) are *our*
model under a switch and are produced by the trainer in the run orchestration,
not here.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

_EPS = 1e-8


@dataclass
class BaselineResult:
    """A per-event score aligned to the source DataFrame row order (higher = riskier)."""
    name: str
    score: np.ndarray
    family: str
    uses_labels: bool = False


# --- rules ------------------------------------------------------------------
# Interpretable severities for an analyst-style correlation detector. Fixed, not
# fit on labels; overlaps with the deviation prior by design (both encode "these
# observable behaviours look suspicious"), but here it is the *whole* detector.
_RULE_SEVERITY: dict[str, float] = {
    "impossible_travel": 3.0,
    "session_reuse": 3.0,
    "new_device_for_user": 2.0,
    "new_geo_for_user": 1.5,
    "new_resource_for_user": 1.0,
    "result_fail": 1.0,
    "is_offhours": 0.5,
}


def rule_baseline(feats: np.ndarray, names: list[str]) -> BaselineResult:
    """Weighted sum of fired rules, normalised by the maximum possible severity."""
    idx = {n: i for i, n in enumerate(names)}
    present = [(idx[k], w) for k, w in _RULE_SEVERITY.items() if k in idx]
    score = np.zeros(feats.shape[0], dtype=np.float64)
    total = 0.0
    for j, w in present:
        score += w * np.clip(feats[:, j], 0.0, 1.0)
        total += w
    if total > 0:
        score /= total
    return BaselineResult("rules", score, family="rule")


# --- isolation forest -------------------------------------------------------
def isolation_forest_baseline(feats: np.ndarray, train_mask: np.ndarray,
                              seed: int) -> BaselineResult:
    """IsolationForest fit on the training region; anomaly = inverted path score."""
    from sklearn.ensemble import IsolationForest

    train = feats[train_mask]
    if train.shape[0] < 8:
        logger.warning("IsolationForest: too few training rows (%d); returning zeros.", train.shape[0])
        return BaselineResult("isolation_forest", np.zeros(feats.shape[0]), family="classic")
    iso = IsolationForest(n_estimators=200, random_state=int(seed), n_jobs=1)
    iso.fit(train)
    raw = -iso.score_samples(feats)              # higher = more anomalous
    lo, hi = np.percentile(-iso.score_samples(train), [1, 99])  # scale from train only
    score = np.clip((raw - lo) / (hi - lo + _EPS), 0.0, 1.0)
    return BaselineResult("isolation_forest", score, family="classic")


# --- per-user linear autoencoder (C1 user-level contrast) -------------------
class _LinearAE:
    """Standardise -> rank-k PCA projection -> reconstruct. Error = per-row MSE.

    A linear autoencoder is exactly truncated PCA; we use an explicit SVD so the
    fit is deterministic and dependency-free.
    """

    def __init__(self, X: np.ndarray, k: int):
        self.mu = X.mean(axis=0)
        self.sd = X.std(axis=0) + _EPS
        z = (X - self.mu) / self.sd
        k = max(1, min(k, min(z.shape) - 1)) if min(z.shape) > 1 else 1
        _, _, vt = np.linalg.svd(z, full_matrices=False)
        self.components = vt[:k]                  # [k, F]

    def error(self, X: np.ndarray) -> np.ndarray:
        z = (X - self.mu) / self.sd
        z_hat = (z @ self.components.T) @ self.components
        return np.mean((z - z_hat) ** 2, axis=1)


def per_user_ae_baseline(feats: np.ndarray, user_ids: np.ndarray,
                         train_mask: np.ndarray, components: int = 5) -> BaselineResult:
    """Per-user PCA reconstruction error; users with sparse history fall back to a
    global model fit on all training-region events."""
    n = feats.shape[0]
    score = np.zeros(n, dtype=np.float64)
    min_rows = components + 2

    global_train = feats[train_mask]
    global_ae = _LinearAE(global_train, components) if global_train.shape[0] >= min_rows else None

    n_personal = 0
    for uid in np.unique(user_ids):
        u_rows = user_ids == uid
        u_train = u_rows & train_mask
        if int(u_train.sum()) >= min_rows:
            ae = _LinearAE(feats[u_train], components)
            n_personal += 1
        elif global_ae is not None:
            ae = global_ae
        else:
            continue
        score[u_rows] = ae.error(feats[u_rows])

    # rank-preserving squash to [0,1] using the training region's spread only
    tr = score[train_mask]
    if tr.size:
        lo, hi = np.percentile(tr, [1, 99])
        score = np.clip((score - lo) / (hi - lo + _EPS), 0.0, 1.0)
    logger.info("per_user_ae: %d users got a personal model (rest used global).", n_personal)
    return BaselineResult("per_user_ae", score, family="user")


# --- supervised probe (the only label-consuming baseline) -------------------
def supervised_baseline(feats: np.ndarray, labels: np.ndarray, train_mask: np.ndarray,
                        fraction: float, seed: int) -> BaselineResult:
    """Logistic regression trained on a random ``fraction`` of *labelled* training
    events. Flagged ``uses_labels=True`` -- a disclosed upper-bound reference."""
    from sklearn.linear_model import LogisticRegression

    rng = np.random.default_rng(int(seed))
    train_idx = np.flatnonzero(train_mask)
    k = max(1, int(round(fraction * train_idx.size)))
    sel = rng.choice(train_idx, size=min(k, train_idx.size), replace=False)
    y = labels[sel]
    if y.sum() == 0 or y.sum() == y.size:        # degenerate sample -> use full train region
        logger.warning("supervised probe: sampled labels single-class; using full training region.")
        sel = train_idx
        y = labels[sel]
    if y.sum() == 0 or y.sum() == y.size:
        logger.warning("supervised probe: no positive labels available; returning zeros.")
        return BaselineResult("supervised", np.zeros(feats.shape[0]), family="supervised", uses_labels=True)
    clf = LogisticRegression(max_iter=1000, class_weight="balanced")
    clf.fit(feats[sel], y)
    score = clf.predict_proba(feats)[:, 1]
    logger.info("supervised probe: trained on %d labelled events (%d positive).", y.size, int(y.sum()))
    return BaselineResult("supervised", score, family="supervised", uses_labels=True)


# --- driver -----------------------------------------------------------------
def run_classic_baselines(feats: np.ndarray, names: list[str], user_ids: np.ndarray,
                          labels: np.ndarray, train_mask: np.ndarray, cfg) -> dict[str, BaselineResult]:
    """Run every enabled non-graph baseline; returns name -> result."""
    bcfg = cfg["baselines"]
    seed = int(cfg["seed"])
    out: dict[str, BaselineResult] = {}
    if bcfg.get("rules", False):
        out["rules"] = rule_baseline(feats, names)
    if bcfg.get("isolation_forest", False):
        out["isolation_forest"] = isolation_forest_baseline(feats, train_mask, seed)
    if bcfg.get("per_user_ae", False):
        out["per_user_ae"] = per_user_ae_baseline(feats, user_ids, train_mask)
    if bcfg.get("supervised_ablation", False):
        frac = float(bcfg.get("supervised_label_fraction", 0.1))
        out["supervised"] = supervised_baseline(feats, labels, train_mask, frac, seed)
    logger.info("Ran %d classic baselines: %s", len(out), ", ".join(out))
    return out
