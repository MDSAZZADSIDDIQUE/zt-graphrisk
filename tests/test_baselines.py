"""Baseline detector tests: alignment/bounds, determinism, and label-leakage rules.

The unsupervised baselines must never depend on ground-truth labels; only the
explicitly-flagged supervised probe may. These tests pin that contract plus the
per-user autoencoder's sparse-user fallback.
"""
from __future__ import annotations

import numpy as np

from zt_graphrisk.data.generator import generate_dataset
from zt_graphrisk.graph.features import EDGE_FEATURE_NAMES, compute_event_features
from zt_graphrisk.models.baselines import (
    per_user_ae_baseline,
    run_classic_baselines,
)


def _setup(tiny_cfg):
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    feats = compute_event_features(df, pop)
    labels = df["is_malicious"].to_numpy()
    uid = df["user_id"].to_numpy()
    n = len(df)
    train_mask = np.zeros(n, dtype=bool)
    train_mask[: int(0.6 * n)] = True       # first 60% in time = training region
    return df, feats, labels, uid, train_mask


def test_baselines_aligned_bounded_and_typed(tiny_cfg):
    df, feats, labels, uid, train_mask = _setup(tiny_cfg)
    results = run_classic_baselines(feats, EDGE_FEATURE_NAMES, uid, labels, train_mask, tiny_cfg)

    assert set(results) >= {"rules", "isolation_forest", "per_user_ae", "supervised"}
    for r in results.values():
        assert r.score.shape == (len(df),), f"{r.name} misaligned"
        assert np.isfinite(r.score).all(), f"{r.name} non-finite"
        assert r.score.min() >= -1e-9 and r.score.max() <= 1.0 + 1e-9, f"{r.name} out of [0,1]"
    assert results["supervised"].uses_labels is True
    assert all(results[k].uses_labels is False for k in ("rules", "isolation_forest", "per_user_ae"))


def test_unsupervised_baselines_ignore_labels(tiny_cfg):
    """Flipping every label must not change any unsupervised baseline score."""
    df, feats, labels, uid, train_mask = _setup(tiny_cfg)
    a = run_classic_baselines(feats, EDGE_FEATURE_NAMES, uid, labels, train_mask, tiny_cfg)
    b = run_classic_baselines(feats, EDGE_FEATURE_NAMES, uid, 1 - labels, train_mask, tiny_cfg)

    for k in ("rules", "isolation_forest", "per_user_ae"):
        assert np.array_equal(a[k].score, b[k].score), f"{k} depends on labels -> leakage!"
    # the supervised probe is *supposed* to react to labels
    assert not np.array_equal(a["supervised"].score, b["supervised"].score)


def test_baselines_are_deterministic(tiny_cfg):
    df, feats, labels, uid, train_mask = _setup(tiny_cfg)
    a = run_classic_baselines(feats, EDGE_FEATURE_NAMES, uid, labels, train_mask, tiny_cfg)
    b = run_classic_baselines(feats, EDGE_FEATURE_NAMES, uid, labels, train_mask, tiny_cfg)
    for k in a:
        assert np.allclose(a[k].score, b[k].score), f"{k} not reproducible"


def test_per_user_ae_handles_sparse_users(tiny_cfg):
    """A user with too few training rows must still be scored (global fallback)."""
    df, feats, labels, uid, train_mask = _setup(tiny_cfg)
    rare = "u_rare"
    uid = uid.copy()
    uid[-1] = rare                            # a single-event user, no training history
    res = per_user_ae_baseline(feats, uid, train_mask)
    assert np.isfinite(res.score).all()
    assert res.score.shape == (len(df),)
