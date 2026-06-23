"""Zero-trust policy simulation (claim C5: the score is *operable*).

A continuous risk in [0,1] is mapped to escalating enforcement actions. We then
sweep the alert threshold to trace the recall vs alert-budget frontier, so the
paper can state an honest operating point ("at <=X false alerts / user-day we
catch Y% of attacks") instead of a single cherry-picked number.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from zt_graphrisk.eval.metrics import operating_point
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

# Ordered from least to most disruptive. Index 0 ("allow") is the no-op.
POLICY_ACTIONS = ("allow", "step_up", "restrict", "block", "quarantine")


def assign_actions(risk: np.ndarray, thresholds: dict) -> np.ndarray:
    """Map each event's risk to the highest-severity action whose threshold it clears."""
    out = np.zeros(len(risk), dtype=np.int64)
    for level, key in enumerate(("step_up", "restrict", "block", "quarantine"), start=1):
        tau = float(thresholds[key])
        out = np.where(risk >= tau, level, out)
    return out


def action_distribution(risk: np.ndarray, y: np.ndarray, thresholds: dict) -> pd.DataFrame:
    """Action counts split by ground truth -- shows malicious events escalate and
    benign events mostly stay at 'allow'."""
    actions = assign_actions(risk, thresholds)
    rows = []
    for level, name in enumerate(POLICY_ACTIONS):
        sel = actions == level
        rows.append({
            "action": name,
            "n_total": int(sel.sum()),
            "n_malicious": int(np.sum(sel & (y == 1))),
            "n_benign": int(np.sum(sel & (y == 0))),
        })
    return pd.DataFrame(rows)


def policy_sweep(y: np.ndarray, risk: np.ndarray, n_users: int, n_days: float,
                 points: int = 25) -> pd.DataFrame:
    """Trace precision/recall/alert-budget across a linspace of thresholds."""
    taus = np.linspace(0.0, 1.0, points)
    rows = []
    for tau in taus:
        op = operating_point(y, risk, tau, n_users, n_days)
        rows.append({
            "threshold": tau,
            "precision": op.precision,
            "recall": op.recall,
            "n_alerts": op.n_alerts,
            "false_alerts_per_user_day": op.false_alerts_per_user_day,
        })
    return pd.DataFrame(rows)


def best_operating_point(sweep: pd.DataFrame, max_false_alerts_per_user_day: float) -> dict:
    """Highest-recall row within the false-alert budget (the honest C5 headline)."""
    feasible = sweep[sweep["false_alerts_per_user_day"] <= max_false_alerts_per_user_day]
    feasible = feasible[feasible["recall"].notna()]
    if feasible.empty:
        logger.warning("No operating point within %.2f false alerts/user-day.",
                       max_false_alerts_per_user_day)
        return {}
    best = feasible.loc[feasible["recall"].idxmax()]
    return best.to_dict()
