"""Temporal-GNN trainer tests: scoring contract, label-leakage safety, determinism.

Performance (AUROC/AUPRC) is *not* asserted here -- a 2-epoch run on a tiny
synthetic set is too noisy to gate CI honestly; detection quality is measured in
the evaluation stage on the canonical config. These tests pin the things that
must hold regardless of scale: outputs are well-formed probabilities, the model
never consumes ground-truth labels, and runs are bit-reproducible.
"""
from __future__ import annotations

import numpy as np
import torch

from zt_graphrisk.config import set_seed
from zt_graphrisk.data.generator import generate_dataset
from zt_graphrisk.graph.builder import build_temporal_graph
from zt_graphrisk.train.trainer import TemporalTrainer

CPU = torch.device("cpu")


def _fit_and_score(cfg, propagate=True):
    set_seed(cfg["seed"])
    df, pop, _ = generate_dataset(cfg, write=False)
    tg = build_temporal_graph(df, pop, cfg)
    tr = TemporalTrainer(tg, cfg, CPU)
    tr.fit()
    return df, tg, tr, tr.score(propagate=propagate)


def test_score_contract_well_formed_probabilities(tiny_cfg):
    df, tg, _, se = _fit_and_score(tiny_cfg)

    for name, arr in [("anomaly", se.anomaly), ("raw_risk", se.raw_risk),
                      ("final_uncalibrated", se.final_uncalibrated), ("risk", se.risk)]:
        assert arr.shape == (len(df),), f"{name} not aligned to events"
        assert np.isfinite(arr).all(), f"{name} has non-finite values"
        assert arr.min() >= -1e-9 and arr.max() <= 1.0 + 1e-9, f"{name} out of [0,1]"

    # every scored event falls in exactly one temporal region
    both = se.train_mask & se.eval_mask
    either = se.train_mask | se.eval_mask
    assert not both.any(), "train and eval regions overlap"
    assert either.all(), "some events belong to neither region"
    assert se.eval_mask.sum() > 0 and se.train_mask.sum() > 0


def test_model_never_consumes_labels(tiny_cfg):
    """Flipping every ground-truth label must not move the label-free signals.

    anomaly / raw_risk / final_uncalibrated are produced without labels; only the
    final *calibrated* risk is allowed to depend on labels (calibration is fit on
    the disclosed training-region labels).
    """
    df, tg, tr, se = _fit_and_score(tiny_cfg)

    for snap in tg.snapshots:               # poison the labels the scorer can see
        snap.ev_label = 1 - snap.ev_label
    se_poisoned = tr.score(propagate=True)

    assert np.array_equal(se.anomaly, se_poisoned.anomaly), "anomaly depends on labels -> leakage!"
    assert np.array_equal(se.raw_risk, se_poisoned.raw_risk), "raw_risk depends on labels -> leakage!"
    assert np.array_equal(se.final_uncalibrated, se_poisoned.final_uncalibrated), \
        "pre-calibration risk depends on labels -> leakage!"


def test_training_and_scoring_are_deterministic(tiny_cfg):
    _, _, _, se_a = _fit_and_score(tiny_cfg)
    _, _, _, se_b = _fit_and_score(tiny_cfg)
    assert np.allclose(se_a.anomaly, se_b.anomaly, atol=1e-6), "anomaly not reproducible"
    assert np.allclose(se_a.risk, se_b.risk, atol=1e-6), "risk not reproducible"


def test_propagation_changes_scores_but_keeps_bounds(tiny_cfg):
    """Propagation should redistribute risk (not be a no-op) and stay in [0,1]."""
    set_seed(tiny_cfg["seed"])
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    tg = build_temporal_graph(df, pop, tiny_cfg)
    tr = TemporalTrainer(tg, tiny_cfg, CPU)
    tr.fit()
    with_prop = tr.score(propagate=True)
    without = tr.score(propagate=False)

    assert with_prop.final_uncalibrated.min() >= -1e-9
    assert with_prop.final_uncalibrated.max() <= 1.0 + 1e-9
    # propagation moves at least some events (graph has multi-entity snapshots)
    assert not np.array_equal(with_prop.final_uncalibrated, without.final_uncalibrated), \
        "propagation had no effect -- seeding/graph wiring is likely broken"
