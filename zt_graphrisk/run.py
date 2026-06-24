"""CLI entry point: one reproducible ZT-GraphRisk run, end to end.

    python -m zt_graphrisk.run --config configs/scale_small.yaml [--stage all]

Stages (all deterministic, so they compose cleanly across processes):
  * ``data``  -- synthesize + validate the labelled identity logs, write the CSV.
  * ``train`` -- build the temporal graph, train the full model + the static
                 (C3) ablation, and save both bundles to the run directory.
  * ``eval``  -- regenerate the (seed-identical) graph, reload the saved models,
                 re-score, run baselines, and write tables/figures/REPORT.md.
  * ``all``   -- train then eval in a single process (default).

The full model also yields the no-propagation (C2) ablation for free via
``score(propagate=False)`` -- same weights, propagation switched off.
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
from zt_graphrisk.data.lanl import load_lanl_dataset
from zt_graphrisk.device import log_environment, select_device, set_threads
from zt_graphrisk.eval.report import run_evaluation
from zt_graphrisk.graph.builder import build_temporal_graph
from zt_graphrisk.graph.features import EDGE_FEATURE_NAMES, compute_event_features
from zt_graphrisk.logging_utils import configure_logging, get_logger
from zt_graphrisk.models.baselines import run_classic_baselines
from zt_graphrisk.train.trainer import TemporalTrainer

logger = get_logger(__name__)

_MODEL_FULL = "model_full.pt"
_MODEL_STATIC = "model_static.pt"


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="zt-graphrisk",
                                description="Dynamic identity-graph risk scoring -- full pipeline.")
    p.add_argument("--config", default="configs/scale_small.yaml", help="YAML config path.")
    p.add_argument("--stage", default="all", choices=("all", "data", "train", "eval"),
                   help="pipeline stage to run (default: all).")
    p.add_argument("--device", default=None, help="override config device: auto|cuda|cpu")
    p.add_argument("--seed", type=int, default=None, help="override config seed (e.g. seed-robustness sweeps).")
    p.add_argument("--out", default=None, help="override output_dir for tables/figures/REPORT.")
    p.add_argument("--run-dir", default=None,
                   help="run directory to write to (train/all) or read from (eval). "
                        "Default: a fresh timestamped dir; eval uses the most recent.")
    p.add_argument("--tag", default=None, help="optional label appended to the run directory.")
    p.add_argument("--no-baselines", action="store_true", help="skip the non-graph baselines.")
    return p.parse_args(argv)


def _fresh_run_dir(cfg, tag: str | None) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    name = f"{stamp}-{cfg.get('_config_hash', 'nohash')}" + (f"-{tag}" if tag else "")
    run_dir = Path(cfg["run_dir"]) / name
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def _latest_run_dir(cfg) -> Path:
    root = Path(cfg["run_dir"])
    candidates = [p for p in root.glob("*") if p.is_dir() and (p / _MODEL_FULL).exists()]
    if not candidates:
        raise SystemExit(f"--stage eval: no trained run dir with {_MODEL_FULL} under {root}. "
                         "Run --stage train (or all) first, or pass --run-dir.")
    return max(candidates, key=lambda p: p.stat().st_mtime)


def _load_dataset(cfg, write: bool = True):
    """Dispatch on the configured data source. Returns ``(df, population)``.

    ``synthetic`` (default) runs the generator; ``lanl`` streams a subset of the
    real LANL auth log. Both yield the same canonical schema, so everything
    downstream is identical."""
    source = cfg.get("data", {}).get("source", "synthetic")
    if source == "lanl":
        return load_lanl_dataset(cfg, write=write)
    df, pop, _ = generate_dataset(cfg, write=write)
    return df, pop


def build_inputs(cfg):
    """Load the dataset and build the temporal graph (deterministic)."""
    df, pop = _load_dataset(cfg, write=True)
    feats = compute_event_features(df, pop)
    tg = build_temporal_graph(df, pop, cfg, feats)
    return df, pop, feats, tg


def train_models(tg, cfg, device) -> tuple[TemporalTrainer, TemporalTrainer]:
    """Train the full temporal model and the static (C3) ablation. Same data,
    graph, seed and procedure -- they differ only in the temporal switch."""
    set_seed(int(cfg["seed"]))
    full = TemporalTrainer(tg, cfg, device)
    full.fit()
    cfg_static = copy.deepcopy(cfg)
    cfg_static["model"]["temporal"] = False
    set_seed(int(cfg["seed"]))
    static = TemporalTrainer(tg, cfg_static, device)
    static.fit()
    return full, static


def score_all(full: TemporalTrainer, static: TemporalTrainer) -> dict:
    return {
        "graph_full": full.score(propagate=True),
        "graph_no_prop": full.score(propagate=False),   # C2 ablation, same weights
        "graph_static": static.score(propagate=True),   # C3 ablation
    }


def load_models(tg, cfg, device, run_dir: Path) -> tuple[TemporalTrainer, TemporalTrainer]:
    full = TemporalTrainer(tg, cfg, device)
    full.load(run_dir / _MODEL_FULL)
    cfg_static = copy.deepcopy(cfg)
    cfg_static["model"]["temporal"] = False
    static = TemporalTrainer(tg, cfg_static, device)
    static.load(run_dir / _MODEL_STATIC)
    return full, static


def main(argv=None) -> int:
    args = parse_args(argv)
    cfg = load_config(args.config)
    if args.device:
        cfg["device"] = args.device
    if args.seed is not None:
        cfg["seed"] = args.seed
    if args.out:
        cfg["output_dir"] = args.out

    if args.stage == "eval":
        run_dir = Path(args.run_dir) if args.run_dir else _latest_run_dir(cfg)
    else:
        run_dir = Path(args.run_dir) if args.run_dir else _fresh_run_dir(cfg, args.tag)
        run_dir.mkdir(parents=True, exist_ok=True)

    configure_logging("INFO", run_dir / "run.log")
    set_threads(int(cfg["num_threads"]))
    set_seed(int(cfg["seed"]))
    device = select_device(cfg["device"])
    env = log_environment(device)
    save_config(cfg, run_dir / "config.resolved.yaml")
    (run_dir / "env.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    logger.info("Stage '%s' | run %s | config %s | hash %s | seed %s",
                args.stage, run_dir.name, cfg.get("_config_path"),
                cfg.get("_config_hash"), cfg["seed"])

    t0 = time.time()

    # --- data only ----------------------------------------------------------
    if args.stage == "data":
        df, _ = _load_dataset(cfg, write=True)
        logger.info("Wrote %d events to %s in %.1fs.", len(df), cfg["data_path"], time.time() - t0)
        return 0

    # --- shared inputs (deterministic; identical for train and eval) --------
    df, pop, feats, tg = build_inputs(cfg)

    if args.stage in ("train", "all"):
        full, static = train_models(tg, cfg, device)
        full.save(run_dir / _MODEL_FULL)
        static.save(run_dir / _MODEL_STATIC)
        if args.stage == "train":
            logger.info("Trained full + static models -> %s in %.1fs.", run_dir, time.time() - t0)
            return 0
    else:  # eval
        logger.info("Loading trained models from %s", run_dir)
        full, static = load_models(tg, cfg, device, run_dir)

    scored = score_all(full, static)

    baselines = {}
    if not args.no_baselines:
        baselines = run_classic_baselines(
            feats, EDGE_FEATURE_NAMES, df["user_id"].to_numpy(),
            df["is_malicious"].to_numpy(), scored["graph_full"].train_mask, cfg,
        )

    out_dir = Path(cfg["output_dir"])
    summary = run_evaluation(df, pop, tg, scored, baselines, EDGE_FEATURE_NAMES,
                             cfg, out_dir, run_dir, env)

    logger.info("Stage '%s' finished in %.1fs. Tables/figures/REPORT.md under %s.",
                args.stage, time.time() - t0, out_dir)
    print("\n=== Research claim verdicts ===")
    print(summary["claims"].to_string(index=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
