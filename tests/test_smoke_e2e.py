"""End-to-end pipeline smoke test on the tiny config (CPU, fast).

Drives the same sequence as ``zt_graphrisk.run.main`` -- synthesize, build graph,
train full + ablations, run baselines, evaluate -- and asserts the full artifact
set is produced and the claim verdicts are well-formed. It does not assert any
particular AUPRC (too noisy at tiny scale); detection quality is checked at the
canonical scale in the manual run, not in CI.
"""
from __future__ import annotations

import torch

from zt_graphrisk.config import set_seed
from zt_graphrisk.data.generator import generate_dataset
from zt_graphrisk.device import collect_env
from zt_graphrisk.eval.report import run_evaluation
from zt_graphrisk.graph.builder import build_temporal_graph
from zt_graphrisk.graph.features import EDGE_FEATURE_NAMES, compute_event_features
from zt_graphrisk.models.baselines import run_classic_baselines
from zt_graphrisk.run import score_all, train_models

CPU = torch.device("cpu")
_VALID_STATUS = {"supported", "partial", "not supported"}


def test_full_pipeline_produces_artifacts(tiny_cfg, tmp_path):
    set_seed(tiny_cfg["seed"])
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    feats = compute_event_features(df, pop)
    tg = build_temporal_graph(df, pop, tiny_cfg, feats)

    full, static = train_models(tg, tiny_cfg, CPU)
    scored = score_all(full, static)
    assert set(scored) == {"graph_full", "graph_no_prop", "graph_static"}

    baselines = run_classic_baselines(
        feats, EDGE_FEATURE_NAMES, df["user_id"].to_numpy(),
        df["is_malicious"].to_numpy(), scored["graph_full"].train_mask, tiny_cfg,
    )

    out_dir = tmp_path / "results"
    run_dir = tmp_path / "runs"
    run_dir.mkdir(parents=True, exist_ok=True)
    env = collect_env(CPU)
    summary = run_evaluation(df, pop, tg, scored, baselines, EDGE_FEATURE_NAMES,
                             tiny_cfg, out_dir, run_dir, env)

    # every artifact the paper needs
    assert (out_dir / "REPORT.md").exists()
    assert (out_dir / "explanations.json").exists()
    for tbl in ("comparison", "per_type_auprc", "claims", "policy_sweep", "policy_actions"):
        assert (out_dir / "tables" / f"{tbl}.csv").exists()
        assert (out_dir / "tables" / f"{tbl}.tex").exists()
    for fig in ("pr_curves", "roc_curves", "per_type_auprc", "reliability", "policy_frontier"):
        assert (out_dir / "figures" / f"{fig}.pdf").exists()

    # claim verdicts are well-formed
    claims = summary["claims"]
    assert list(claims["claim"]) == ["C1", "C2", "C3", "C4", "C5"]
    assert set(claims["status"]) <= _VALID_STATUS
