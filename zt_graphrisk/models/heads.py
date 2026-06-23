"""Prediction heads.

* ``NormalcyHead`` -- the unsupervised normalcy model. Two objectives:
    - **reconstruction (primary anomaly):** a decoder predicts an event's context
      features from its [user, device, app, resource] embeddings. Trained on the
      benign-dominated stream, it reconstructs normal context well and unusual
      context poorly, so reconstruction error is the anomaly signal. This avoids
      the popularity bias that makes link prediction score dense attack bursts as
      *more* normal.
    - **link / negative sampling (auxiliary):** an entity-compatibility scorer
      (observed=1, entity-corrupted=0) that regularises the embeddings. It is
      kept out of the anomaly score by default (popularity-biased).

* ``RiskScorer`` -- fuses the normalcy anomaly with an interpretable, *untuned*
  behavioural-deviation prior, then optionally calibrates the raw score to a
  probability-like risk in [0,1]. Calibration is fit on a disclosed labelled
  split (Platt/isotonic) -- it changes the score->probability map and thresholds,
  not the ranking, so AUPRC/AUROC are unaffected.
"""
from __future__ import annotations

import numpy as np
import torch
from torch import nn

from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

# Interpretable deviation prior. Weights are a fixed analyst prior, NOT fit on
# labels -- they encode "these observable behaviours look suspicious".
DEVIATION_FEATURES: dict[str, float] = {
    "impossible_travel": 1.0,
    "session_reuse": 1.0,
    "new_device_for_user": 0.7,
    "new_geo_for_user": 0.6,
    "new_resource_for_user": 0.5,
    "result_fail": 0.3,
    "is_offhours": 0.3,
}


class NormalcyHead(nn.Module):
    """Graph-autoencoder decoder (reconstruction) + auxiliary link scorer."""

    def __init__(self, hidden: int, edge_dim: int, dropout: float = 0.1):
        super().__init__()
        ctx = 4 * hidden
        self.decoder = nn.Sequential(
            nn.Linear(ctx, hidden), nn.ReLU(), nn.Dropout(dropout), nn.Linear(hidden, edge_dim)
        )
        self.link = nn.Sequential(
            nn.Linear(ctx + edge_dim, hidden), nn.ReLU(), nn.Dropout(dropout), nn.Linear(hidden, 1)
        )

    def context(self, z, u, d, a, r) -> torch.Tensor:
        return torch.cat(
            [z.index_select(0, u), z.index_select(0, d),
             z.index_select(0, a), z.index_select(0, r)],
            dim=-1,
        )

    def reconstruct(self, z, u, d, a, r) -> torch.Tensor:
        """Predicted context features for each event: [M, edge_dim]."""
        return self.decoder(self.context(z, u, d, a, r))

    def link_logit(self, z, u, d, a, r, edge_feat) -> torch.Tensor:
        return self.link(torch.cat([self.context(z, u, d, a, r), edge_feat], dim=-1)).squeeze(-1)


class RiskScorer:
    """Fuse normalcy anomaly + deviation prior, then calibrate to [0,1]."""

    def __init__(self, edge_feature_names: list[str], deviation_weight: float = 0.35,
                 calibration: str = "isotonic"):
        self.names = list(edge_feature_names)
        present = [(k, w) for k, w in DEVIATION_FEATURES.items() if k in self.names]
        self.dev_idx = np.array([self.names.index(k) for k, _ in present], dtype=np.int64)
        w = np.array([w for _, w in present], dtype=np.float64)
        self.dev_w = w / w.sum() if w.sum() > 0 else w
        self.deviation_weight = float(deviation_weight)
        self.calibration = calibration
        self.calibrator = None  # fit lazily

    def deviation(self, feats: np.ndarray) -> np.ndarray:
        if self.dev_idx.size == 0:
            return np.zeros(feats.shape[0])
        return np.clip(feats[:, self.dev_idx] @ self.dev_w, 0.0, 1.0)

    def raw_risk(self, anomaly: np.ndarray, feats: np.ndarray) -> np.ndarray:
        dev = self.deviation(feats)
        w = self.deviation_weight
        return np.clip((1.0 - w) * anomaly + w * dev, 0.0, 1.0)

    def fit_calibration(self, raw: np.ndarray, labels: np.ndarray) -> None:
        raw = np.asarray(raw, dtype=np.float64)
        labels = np.asarray(labels, dtype=np.int64)
        if self.calibration in (None, "none") or labels.sum() == 0 or labels.sum() == len(labels):
            self.calibrator = None
            logger.info("Calibration disabled or validation labels degenerate; using raw risk.")
            return
        if self.calibration == "isotonic":
            from sklearn.isotonic import IsotonicRegression

            iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
            iso.fit(raw, labels)
            self.calibrator = ("isotonic", iso)
        else:  # platt
            from sklearn.linear_model import LogisticRegression

            lr = LogisticRegression(max_iter=1000)
            lr.fit(raw.reshape(-1, 1), labels)
            self.calibrator = ("platt", lr)
        logger.info("Fitted %s calibrator on %d validation events.", self.calibration, len(raw))

    def calibrate(self, raw: np.ndarray) -> np.ndarray:
        raw = np.asarray(raw, dtype=np.float64)
        if self.calibrator is None:
            return np.clip(raw, 0.0, 1.0)
        kind, model = self.calibrator
        if kind == "isotonic":
            return np.clip(model.predict(raw), 0.0, 1.0)
        return model.predict_proba(raw.reshape(-1, 1))[:, 1]

    # joblib-friendly state ---------------------------------------------------
    def state(self) -> dict:
        return {
            "names": self.names,
            "deviation_weight": self.deviation_weight,
            "calibration": self.calibration,
            "calibrator": self.calibrator,
        }

    @classmethod
    def from_state(cls, st: dict) -> "RiskScorer":
        obj = cls(st["names"], st["deviation_weight"], st["calibration"])
        obj.calibrator = st["calibrator"]
        return obj
