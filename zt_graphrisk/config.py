"""Configuration loading/merging, config hashing, and seed plumbing.

A config is a plain nested dict (wrapped in :class:`DotDict` for attribute access).
``scale_small.yaml`` / ``scale_large.yaml`` inherit ``default.yaml`` via a top-level
``base:`` key and are deep-merged on top of it.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import random
from pathlib import Path
from typing import Any

import yaml

from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)


class DotDict(dict):
    """dict subclass allowing attribute access (cfg.model.hidden_dim).

    Still a real ``dict`` so it serialises with json/yaml and hashes cleanly.
    """

    def __getattr__(self, key: str) -> Any:
        try:
            return self[key]
        except KeyError as exc:  # pragma: no cover - defensive
            raise AttributeError(key) from exc

    def __setattr__(self, key: str, value: Any) -> None:
        self[key] = value


def _wrap(obj: Any) -> Any:
    if isinstance(obj, dict):
        return DotDict({k: _wrap(v) for k, v in obj.items()})
    if isinstance(obj, list):
        return [_wrap(v) for v in obj]
    return obj


def _unwrap(obj: Any) -> Any:
    """Recursively convert DotDict/list back to plain python for serialisation."""
    if isinstance(obj, dict):
        return {k: _unwrap(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_unwrap(v) for v in obj]
    return obj


def deep_merge(base: dict, override: dict) -> dict:
    """Return a new dict: ``override`` deep-merged onto ``base``.

    Nested dicts are merged key-by-key; every other type (incl. lists) is replaced.
    """
    out = copy.deepcopy(base)
    for key, val in override.items():
        if key in out and isinstance(out[key], dict) and isinstance(val, dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = copy.deepcopy(val)
    return out


def load_config(path: str | Path, _seen: tuple[str, ...] = ()) -> DotDict:
    """Load a YAML config, resolving and deep-merging any ``base:`` parent.

    ``base:`` is resolved relative to the config file's own directory. Cycles raise.
    """
    path = Path(path)
    resolved = str(path.resolve())
    if resolved in _seen:
        raise ValueError(f"Cyclic config inheritance via 'base': {' -> '.join(_seen)} -> {resolved}")
    if not path.exists():
        raise FileNotFoundError(f"Config not found: {path}")

    with path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    base_name = raw.pop("base", None)
    if base_name is not None:
        base_path = (path.parent / base_name).resolve()
        base_cfg = _unwrap(load_config(base_path, _seen + (resolved,)))
        merged = deep_merge(base_cfg, raw)
    else:
        merged = raw

    cfg = _wrap(merged)
    cfg["_config_path"] = str(path)
    cfg["_config_hash"] = config_hash(merged)
    return cfg


def config_hash(cfg: dict) -> str:
    """Stable 12-hex-char hash of the resolved config (ignores private _keys)."""
    public = {k: v for k, v in _unwrap(cfg).items() if not str(k).startswith("_")}
    blob = json.dumps(public, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def save_config(cfg: dict, path: str | Path) -> None:
    """Write the fully-resolved config to disk (for reproducibility)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        yaml.safe_dump(_unwrap(cfg), fh, sort_keys=True, default_flow_style=False)


def set_seed(seed: int, deterministic: bool = True) -> None:
    """Seed Python, NumPy and PyTorch and enable deterministic behaviour.

    Uses ``warn_only=True`` for deterministic algorithms so that ops without a
    deterministic CUDA kernel (e.g. some scatter paths) warn instead of crashing.
    """
    os.environ["PYTHONHASHSEED"] = str(seed)
    random.seed(seed)

    try:
        import numpy as np

        np.random.seed(seed)
    except Exception:  # pragma: no cover - numpy always present here
        pass

    try:
        import torch

        torch.manual_seed(seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(seed)
        if deterministic:
            torch.backends.cudnn.deterministic = True
            torch.backends.cudnn.benchmark = False
            try:
                torch.use_deterministic_algorithms(True, warn_only=True)
            except Exception:  # pragma: no cover - older torch
                pass
    except Exception:  # pragma: no cover - torch always present here
        pass

    logger.debug("Seed set to %d (deterministic=%s)", seed, deterministic)
