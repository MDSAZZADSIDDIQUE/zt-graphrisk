"""Shared pytest fixtures: a tiny, fast config for end-to-end-ish tests."""
from __future__ import annotations

import copy

import pytest

from zt_graphrisk.config import load_config

_TINY_OVERRIDE = {
    "data": {
        "users": 24,
        "apps": 8,
        "resources": 12,
        "departments": 3,
        "days": 5,
        "events_per_user_day": 4,
        "window_hours": 6,
        "attack_prevalence": 0.15,
    },
    "model": {"hidden_dim": 16, "num_layers": 1},
    "train": {"epochs": 2},
}


def _deep_update(base: dict, over: dict) -> dict:
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_update(base[k], v)
        else:
            base[k] = v
    return base


@pytest.fixture()
def tiny_cfg(tmp_path):
    cfg = load_config("configs/scale_small.yaml")
    cfg = copy.deepcopy(cfg)
    _deep_update(cfg, _TINY_OVERRIDE)
    cfg["data_path"] = str(tmp_path / "events.csv")
    cfg["output_dir"] = str(tmp_path / "results")
    cfg["run_dir"] = str(tmp_path / "runs")
    cfg["seed"] = 7
    return cfg
