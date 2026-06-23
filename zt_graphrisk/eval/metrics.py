"""Detection + calibration metrics, computed honestly on the temporal hold-out.

Conventions
-----------
* **Ranking metrics** (AUPRC, AUROC) use the *uncalibrated* fused score: isotonic
  calibration is monotone but introduces ties that can only depress ranking
  numbers, so it is reserved for thresholds/ECE, never for AUPRC/AUROC.
* **Operating points** pick a threshold on the *training* region at a target
  benign false-positive rate, then apply it to the hold-out -- so alert volume,
  recall and time-to-detect are comparable across methods and never tuned on eval.
* Degenerate inputs (single-class) return ``nan`` rather than a misleading number.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)


def _safe(fn, y, s) -> float:
    y = np.asarray(y)
    if y.sum() == 0 or y.sum() == len(y):
        return float("nan")
    return float(fn(y, s))


def auprc(y, s) -> float:
    return _safe(average_precision_score, y, s)


def auroc(y, s) -> float:
    return _safe(roc_auc_score, y, s)


def per_type_auprc(y_mal: np.ndarray, attack_type: np.ndarray, score: np.ndarray,
                   mask: np.ndarray, types: tuple[str, ...]) -> dict[str, float]:
    """One-vs-benign AUPRC for each attack type within ``mask`` (benign + that type)."""
    benign = y_mal == 0
    out: dict[str, float] = {}
    for t in types:
        sel = mask & (benign | (attack_type == t))
        pos = (attack_type[sel] == t).astype(int)
        out[t] = average_precision_score(pos, score[sel]) if 0 < pos.sum() < pos.size else float("nan")
    return out


def threshold_at_fpr(y_train: np.ndarray, score_train: np.ndarray, target_fpr: float) -> float:
    """Smallest threshold whose benign false-positive rate on the train region is
    <= ``target_fpr``. Falls back to the max score if benign rows are absent."""
    benign = score_train[y_train == 0]
    if benign.size == 0:
        return float(np.max(score_train)) + 1e-9
    # FPR(tau) = mean(benign >= tau); pick the (1 - target_fpr) quantile of benign.
    q = float(np.quantile(benign, 1.0 - target_fpr))
    return q + 1e-12


@dataclass
class OperatingPoint:
    threshold: float
    precision: float
    recall: float
    tp: int
    fp: int
    fn: int
    n_alerts: int
    false_alerts_per_user_day: float


def operating_point(y: np.ndarray, score: np.ndarray, tau: float,
                    n_users: int, n_days: float) -> OperatingPoint:
    flagged = score >= tau
    tp = int(np.sum(flagged & (y == 1)))
    fp = int(np.sum(flagged & (y == 0)))
    fn = int(np.sum(~flagged & (y == 1)))
    n_alerts = int(flagged.sum())
    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    user_days = max(1.0, n_users * max(1.0, n_days))
    return OperatingPoint(tau, precision, recall, tp, fp, fn, n_alerts, fp / user_days)


@dataclass
class DetectionTiming:
    detection_rate: float          # fraction of eval campaigns with >=1 flagged malicious event
    median_ttd_hours: float        # median onset->first-flag latency over detected campaigns
    n_campaigns: int
    n_detected: int


def time_to_detect(df: pd.DataFrame, score: np.ndarray, eval_mask: np.ndarray,
                   tau: float) -> DetectionTiming:
    """Per attack campaign (``attack_id``) in the eval region, latency from
    ``attack_onset_ts`` to the first malicious event scored >= ``tau``."""
    idx = np.flatnonzero(eval_mask & (df["is_malicious"].to_numpy() == 1))
    if idx.size == 0:
        return DetectionTiming(float("nan"), float("nan"), 0, 0)
    sub = df.iloc[idx].copy()
    sub["_score"] = score[idx]
    sub["_ts"] = pd.to_datetime(sub["timestamp"])
    sub["_onset"] = pd.to_datetime(sub["attack_onset_ts"])
    latencies = []
    n_campaigns = 0
    n_detected = 0
    for _, g in sub.groupby("attack_id"):
        n_campaigns += 1
        hit = g[g["_score"] >= tau]
        if len(hit) == 0:
            continue
        n_detected += 1
        first = hit["_ts"].min()
        onset = g["_onset"].iloc[0]
        latencies.append(max(0.0, (first - onset).total_seconds() / 3600.0))
    return DetectionTiming(
        detection_rate=n_detected / n_campaigns if n_campaigns else float("nan"),
        median_ttd_hours=float(np.median(latencies)) if latencies else float("nan"),
        n_campaigns=n_campaigns, n_detected=n_detected,
    )


def expected_calibration_error(y: np.ndarray, prob: np.ndarray, n_bins: int = 10) -> float:
    """Standard ECE: |confidence - accuracy| averaged over equal-width prob bins."""
    y = np.asarray(y, dtype=np.float64)
    prob = np.clip(np.asarray(prob, dtype=np.float64), 0.0, 1.0)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (prob >= lo) & (prob < hi if hi < 1.0 else prob <= hi)
        if not m.any():
            continue
        ece += (m.mean()) * abs(prob[m].mean() - y[m].mean())
    return float(ece)


def eval_span_days(df: pd.DataFrame, eval_mask: np.ndarray) -> float:
    ts = pd.to_datetime(df.loc[eval_mask, "timestamp"])
    if len(ts) < 2:
        return 1.0
    return max(1.0, (ts.max() - ts.min()).total_seconds() / 86400.0)
