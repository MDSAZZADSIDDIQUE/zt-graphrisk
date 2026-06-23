"""Evaluation-stack tests: metric math, policy mapping, localization, verdicts.

These use constructed scores/labels (no training) so they are fast and pin the
*definitions* -- if a metric or a claim rule silently changes, a test breaks.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from zt_graphrisk.eval import claims as C
from zt_graphrisk.eval import explain as X
from zt_graphrisk.eval import metrics as M
from zt_graphrisk.eval import policy as P


# --- metrics ----------------------------------------------------------------
def test_ranking_metrics_single_class_is_nan():
    y = np.zeros(10, dtype=int)
    assert np.isnan(M.auprc(y, np.random.rand(10)))
    assert np.isnan(M.auroc(y, np.random.rand(10)))


def test_threshold_at_fpr_respects_budget():
    rng = np.random.default_rng(0)
    y = np.r_[np.zeros(900), np.ones(100)].astype(int)
    score = np.r_[rng.uniform(0, 0.6, 900), rng.uniform(0.4, 1.0, 100)]
    tau = M.threshold_at_fpr(y, score, target_fpr=0.05)
    realized_fpr = np.mean(score[y == 0] >= tau)
    assert realized_fpr <= 0.05 + 1e-6


def test_operating_point_counts_and_rates():
    y = np.array([1, 1, 0, 0, 0])
    score = np.array([0.9, 0.2, 0.8, 0.1, 0.1])
    op = M.operating_point(y, score, tau=0.5, n_users=2, n_days=1.0)
    assert (op.tp, op.fp, op.fn) == (1, 1, 1)
    assert op.precision == 0.5 and op.recall == 0.5
    assert op.false_alerts_per_user_day == 1 / 2.0


def test_time_to_detect_latency_and_rate():
    df = pd.DataFrame({
        "timestamp": ["2026-02-01T10:00:00", "2026-02-01T12:00:00", "2026-02-01T09:00:00"],
        "attack_id": ["A1", "A1", ""],
        "attack_onset_ts": ["2026-02-01T10:00:00", "2026-02-01T10:00:00", ""],
        "is_malicious": [1, 1, 0],
    })
    score = np.array([0.2, 0.9, 0.0])          # campaign A1 first crosses tau at the 12:00 event
    eval_mask = np.array([True, True, True])
    ttd = M.time_to_detect(df, score, eval_mask, tau=0.5)
    assert ttd.n_campaigns == 1 and ttd.n_detected == 1
    assert ttd.detection_rate == 1.0
    assert abs(ttd.median_ttd_hours - 2.0) < 1e-6


def test_ece_zero_when_calibrated_and_high_when_wrong():
    # 0.0 -> always benign, 1.0 -> always attack => perfectly calibrated
    prob = np.r_[np.zeros(50), np.ones(50)]
    y = np.r_[np.zeros(50), np.ones(50)].astype(int)
    assert M.expected_calibration_error(y, prob) < 1e-9
    assert M.expected_calibration_error(1 - y, prob) > 0.9


# --- policy -----------------------------------------------------------------
def test_assign_actions_is_monotone_in_risk():
    th = {"step_up": 0.4, "restrict": 0.6, "block": 0.75, "quarantine": 0.9}
    risk = np.array([0.0, 0.45, 0.65, 0.8, 0.95])
    actions = P.assign_actions(risk, th)
    assert list(actions) == [0, 1, 2, 3, 4]


def test_policy_sweep_and_best_operating_point():
    rng = np.random.default_rng(1)
    y = np.r_[np.zeros(200), np.ones(20)].astype(int)
    risk = np.r_[rng.uniform(0, 0.5, 200), rng.uniform(0.5, 1.0, 20)]
    sweep = P.policy_sweep(y, risk, n_users=10, n_days=2.0, points=21)
    assert {"threshold", "precision", "recall", "false_alerts_per_user_day"} <= set(sweep.columns)
    best = P.best_operating_point(sweep, max_false_alerts_per_user_day=1.0)
    assert best and best["false_alerts_per_user_day"] <= 1.0


# --- explain / localization -------------------------------------------------
def test_localization_lift_for_perfect_ranking():
    y = np.r_[np.ones(5), np.zeros(95)].astype(int)
    score = np.r_[np.ones(5), np.zeros(95)]    # perfect: positives ranked top
    mask = np.ones(100, dtype=bool)
    loc = X.localization_at_k(y, score, mask)
    assert loc["precision_at_k"] == 1.0
    assert abs(loc["lift"] - 1.0 / 0.05) < 1e-6


def test_signature_recall_matches_known_features():
    names = ["impossible_travel", "session_reuse", "log_bytes", "privilege"]
    df = pd.DataFrame({
        "is_malicious": [1, 1],
        "attack_type": ["ato", "insider"],
    })
    res = np.zeros((2, 4))
    res[0, 0] = 1.0     # ato -> impossible_travel (in ato signature)
    res[1, 3] = 1.0     # insider -> privilege (in insider signature)
    eval_mask = np.array([True, True])
    sig = X.signature_recall(df, res, names, eval_mask, top_m=1)
    assert sig["overall"] == 1.0


def test_feature_attribution_orders_by_error():
    names = ["a", "b", "c"]
    attr = X.feature_attribution(np.array([0.1, 0.7, 0.2]), names, top_k=2)
    assert attr[0][0] == "b" and attr[1][0] == "c"
    assert abs(sum(w for _, w in X.feature_attribution(np.array([1.0, 1.0, 2.0]), names, 3)) - 1.0) < 1e-6


# --- claims -----------------------------------------------------------------
def test_c1_verdict_flips_on_margin():
    graph = {"auprc": 0.50, "auroc": 0.9}
    baselines = {"per_user_ae": {"auprc": 0.10, "auroc": 0.7, "uses_labels": False},
                 "supervised": {"auprc": 0.99, "auroc": 0.99, "uses_labels": True}}
    v = C.evaluate_c1(graph, baselines)
    assert v.status == "supported"             # supervised excluded; beats per_user_ae
    v2 = C.evaluate_c1({"auprc": 0.10, "auroc": 0.7}, baselines)
    assert v2.status == "not supported"


def test_c3_partial_and_supported():
    assert C.evaluate_c3({"auprc": 0.5, "auroc": 0.9}, {"auprc": 0.4, "auroc": 0.8}).status == "supported"
    assert C.evaluate_c3({"auprc": 0.5, "auroc": 0.8}, {"auprc": 0.4, "auroc": 0.8}).status == "partial"
    assert C.evaluate_c3({"auprc": 0.4, "auroc": 0.8}, {"auprc": 0.4, "auroc": 0.8}).status == "not supported"


def test_c5_not_supported_without_feasible_point():
    assert C.evaluate_c5({}).status == "not supported"
    assert C.evaluate_c5({"recall": 0.7, "precision": 0.3,
                          "false_alerts_per_user_day": 0.5}).status == "supported"
