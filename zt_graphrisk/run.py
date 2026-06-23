"""CLI entry point: one reproducible ZT-GraphRisk run, end to end.

    python -m zt_graphrisk.run --config configs/scale_small.yaml

Stages: synthesize labelled identity logs -> build the temporal identity graph ->
train the unsupervised temporal normalcy model (+ static and no-propagation
ablations) -> run non-graph baselines -> evaluate on the temporal hold-out and
write paper artifacts (tables, figures, REPORT.md) plus a fully-specified run
directory (resolved config, environment fingerprint, model bundle, log).
"""
from __future__ import annotations

import argparse
import copy
import json
import time
from datetime import datetime
from pathlib import Path

from zt_graphrisk.config import load_config, save_config, set_seed
from zt_graphrisk.data.generator import generate_dataset
from zt_graphrisk.device import log_environment, select_device, set_threads
from zt_graphrisk.eval.report import run_evaluation
from zt_graphrisk.graph.builder import build_temporal_graph
from zt_graphrisk.graph.features import EDGE_FEATURE_NAMES, compute_event_features
from zt_graphrisk.logging_utils import configure_logging, get_logger
from zt_graphrisk.models.baselines import run_classic_baselines
from zt_graphrisk.train.trainer import TemporalTrainer

logger = get_logger(__name__)


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="zt-graphrisk",
                                description="Dynamic identity-graph risk scoring -- full pipeline.")
    p.add_argument("--config", default="configs/scale_small.yaml", help="YAML config path.")
    p.add_argument("--device", default=None, help="override config device: auto|cuda|cpu")
    p.add_argument("--out", default=None, help="override output_dir for tables/figures/REPORT.")
    p.add_argument("--tag", default=None, help="optional label appended to the run directory.")
    p.add_argument("--no-baselines", action="store_true", help="skip the non-graph baselines.")
    return p.parse_args(argv)


def _setup_run_dir(cfg, tag: str | None) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    name = f"{stamp}-{cfg.get('_config_hash', 'nohash')}" + (f"-{tag}" if tag else "")
    run_dir = Path(cfg["run_dir"]) / name
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def train_graph_variants(tg, cfg, device) -> tuple[dict, TemporalTrainer]:
    """Train the full temporal model and the C2/C3 ablations; return scored events.

    All three share the same data, graph, seed and training procedure -- they
    differ only in the switch under test (propagation on/off, temporal on/off) so
    the comparison isolates that one factor.
    """
    set_seed(cfg["seed"])
    trainer = TemporalTrainer(tg, cfg, device)
    trainer.fit()
    scored = {
        "graph_full": trainer.score(propagate=True),
        "graph_no_prop": trainer.score(propagate=False),   # C2 ablation (same weights)
    }
    cfg_static = copy.deepcopy(cfg)
    cfg_static["model"]["temporal"] = False                 # C3 ablation (retrained)
    set_seed(cfg["seed"])
    static = TemporalTrainer(tg, cfg_static, device)
    static.fit()
    scored["graph_static"] = static.score(propagate=True)
    return scored, trainer


def main(argv=None) -> int:
    args = parse_args(argv)
    cfg = load_config(args.config)
    if args.device:
        cfg["device"] = args.device
    if args.out:
        cfg["output_dir"] = args.out

    run_dir = _setup_run_dir(cfg, args.tag)
    configure_logging("INFO", run_dir / "run.log")
    set_threads(int(cfg["num_threads"]))
    set_seed(int(cfg["seed"]))
    device = select_device(cfg["device"])
    env = log_environment(device)
    save_config(cfg, run_dir / "config.resolved.yaml")
    (run_dir / "env.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    logger.info("Run %s | config %s | hash %s | seed %s",
                run_dir.name, cfg.get("_config_path"), cfg.get("_config_hash"), cfg["seed"])

    t0 = time.time()
    df, pop, _ = generate_dataset(cfg, write=True)                  # 1. synthesize
    feats = compute_event_features(df, pop)                         # 2. features (leakage-safe)
    tg = build_temporal_graph(df, pop, cfg, feats)                  #    temporal graph
    scored, trainer = train_graph_variants(tg, cfg, device)        # 3. train + ablations
    trainer.save(run_dir / "model.pt")

    baselines = {}
    if not args.no_baselines:                                      # 4. non-graph baselines
        baselines = run_classic_baselines(
            feats, EDGE_FEATURE_NAMES, df["user_id"].to_numpy(),
            df["is_malicious"].to_numpy(), scored["graph_full"].train_mask, cfg,
        )

    out_dir = Path(cfg["output_dir"])                              # 5. evaluate + artifacts
    summary = run_evaluation(df, pop, tg, scored, baselines, EDGE_FEATURE_NAMES,
                             cfg, out_dir, run_dir, env)

    logger.info("Pipeline finished in %.1fs. Tables/figures/REPORT.md under %s.",
                time.time() - t0, out_dir)
    print("\n=== Research claim verdicts ===")
    print(summary["claims"].to_string(index=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
