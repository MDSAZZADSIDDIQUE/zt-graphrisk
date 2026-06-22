"""Temporal graph + feature tests: shapes, no leakage, causality, determinism."""
from __future__ import annotations

import numpy as np

from zt_graphrisk.data.generator import generate_dataset
from zt_graphrisk.data.schema import LABEL_COLUMNS
from zt_graphrisk.graph.builder import NODE_FEATURE_NAMES, build_temporal_graph
from zt_graphrisk.graph.features import EDGE_FEATURE_NAMES, compute_event_features


def test_snapshot_shapes_and_coverage(tiny_cfg):
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    tg = build_temporal_graph(df, pop, tiny_cfg)

    assert tg.num_nodes == len(pop.user_ids) + len(pop.device_ids) + len(pop.app_ids) + len(pop.resource_ids)
    assert tg.fe == len(EDGE_FEATURE_NAMES)
    assert tg.fn == len(NODE_FEATURE_NAMES)
    assert len(tg.snapshots) > 1, "need multiple snapshots to test temporal modelling"

    total = 0
    for s in tg.snapshots:
        assert s.node_x.shape == (tg.num_nodes, tg.fn)
        assert s.edge_index.shape[0] == 2
        assert s.ev_feat.shape == (s.num_events, tg.fe)
        assert s.ev_user.shape[0] == s.num_events
        # edge endpoints are valid node ids
        if s.edge_index.numel():
            assert int(s.edge_index.max()) < tg.num_nodes
        total += s.num_events
    assert total == len(df), "every event must be a scoring unit in exactly one snapshot"


def test_features_are_finite_and_bounded(tiny_cfg):
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    feats = compute_event_features(df, pop)
    assert np.isfinite(feats).all()
    assert feats.min() >= -1.0001 and feats.max() <= 1.0001


def test_no_label_leakage_features_independent_of_labels(tiny_cfg):
    """Scrambling the label columns must not change a single feature value."""
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    feats = compute_event_features(df, pop)

    poisoned = df.copy()
    poisoned["is_malicious"] = 1 - poisoned["is_malicious"]
    poisoned["attack_type"] = "lateral"
    poisoned["attack_id"] = "POISON"
    poisoned["attack_onset_ts"] = "2026-01-01T00:00:00"
    feats2 = compute_event_features(poisoned, pop)

    assert np.array_equal(feats, feats2), "features depend on label columns -> leakage!"
    # and the feature vocabulary contains none of the label columns
    assert not (set(EDGE_FEATURE_NAMES) & set(LABEL_COLUMNS))
    assert not (set(NODE_FEATURE_NAMES) & set(LABEL_COLUMNS))


def test_features_are_causal_no_future_leakage(tiny_cfg):
    """Features for the first k events must not change when later events are removed."""
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    feats_full = compute_event_features(df, pop)

    k = len(df) // 2
    prefix = df.iloc[:k].reset_index(drop=True)
    feats_prefix = compute_event_features(prefix, pop)

    assert np.allclose(feats_full[:k], feats_prefix), "future events leak into past features!"


def test_graph_build_is_deterministic(tiny_cfg):
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    tg1 = build_temporal_graph(df, pop, tiny_cfg)
    tg2 = build_temporal_graph(df, pop, tiny_cfg)
    assert len(tg1.snapshots) == len(tg2.snapshots)
    for a, b in zip(tg1.snapshots, tg2.snapshots):
        assert np.array_equal(a.node_x.numpy(), b.node_x.numpy())
        assert np.array_equal(a.ev_feat.numpy(), b.ev_feat.numpy())
        assert np.array_equal(a.edge_index.numpy(), b.edge_index.numpy())
