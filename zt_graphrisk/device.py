"""Device selection, environment capture, and VRAM-aware helpers.

The target box is a single Windows laptop with an NVIDIA GTX 1650 (4 GB).
Everything degrades gracefully to CPU when CUDA is absent.
"""
from __future__ import annotations

import contextlib
import platform
import sys
from importlib import metadata
from typing import Any

from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

_PKGS = [
    "numpy",
    "pandas",
    "scikit-learn",
    "scipy",
    "networkx",
    "matplotlib",
    "torch",
    "PyYAML",
]


def select_device(pref: str = "auto"):
    """Resolve a torch.device from a preference string (auto|cuda|cpu).

    Never raises if CUDA is missing; falls back to CPU with a warning.
    """
    import torch

    pref = (pref or "auto").lower()
    cuda_ok = torch.cuda.is_available()

    if pref == "cpu":
        device = torch.device("cpu")
    elif pref == "cuda":
        if not cuda_ok:
            logger.warning("device=cuda requested but CUDA is unavailable; using CPU.")
            device = torch.device("cpu")
        else:
            device = torch.device("cuda:0")
    else:  # auto
        device = torch.device("cuda:0") if cuda_ok else torch.device("cpu")

    logger.info("Selected device: %s", _describe_device(device))
    return device


def _describe_device(device) -> str:
    import torch

    if device.type == "cuda":
        idx = device.index or 0
        name = torch.cuda.get_device_name(idx)
        total = torch.cuda.get_device_properties(idx).total_memory / 1e9
        return f"{device} ({name}, {total:.2f} GB)"
    return f"{device} (CPU)"


def set_threads(num_threads: int | None) -> None:
    """Cap torch CPU threads (the Ryzen 5 3550H has 4 cores / 8 threads)."""
    import torch

    if num_threads and num_threads > 0:
        torch.set_num_threads(int(num_threads))
        logger.debug("torch.set_num_threads(%d)", num_threads)


def vram_gb(device) -> tuple[float, float]:
    """Return (allocated_gb, total_gb) for a CUDA device, else (0, 0)."""
    import torch

    if device.type != "cuda":
        return 0.0, 0.0
    idx = device.index or 0
    allocated = torch.cuda.memory_allocated(idx) / 1e9
    total = torch.cuda.get_device_properties(idx).total_memory / 1e9
    return allocated, total


@contextlib.contextmanager
def autocast(device, enabled: bool):
    """torch.autocast on CUDA (mixed precision), no-op elsewhere."""
    import torch

    if device.type == "cuda" and enabled:
        with torch.autocast(device_type="cuda", dtype=torch.float16):
            yield
    else:
        yield


def is_oom_error(exc: BaseException) -> bool:
    """True if an exception is a CUDA out-of-memory error."""
    return isinstance(exc, RuntimeError) and "out of memory" in str(exc).lower()


def empty_cache(device) -> None:
    import torch

    if device.type == "cuda":
        torch.cuda.empty_cache()


def collect_env(device=None) -> dict[str, Any]:
    """Collect a reproducibility fingerprint: versions, platform, device."""
    info: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
    }
    for pkg in _PKGS:
        try:
            info[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            info[pkg] = "not-installed"

    try:
        import torch

        info["torch_cuda_build"] = torch.version.cuda or "cpu"
        info["cuda_available"] = bool(torch.cuda.is_available())
        if torch.cuda.is_available():
            info["gpu_name"] = torch.cuda.get_device_name(0)
            info["gpu_total_gb"] = round(
                torch.cuda.get_device_properties(0).total_memory / 1e9, 2
            )
    except Exception:  # pragma: no cover
        info["cuda_available"] = False

    if device is not None:
        info["device_used"] = str(device)
    return info


def log_environment(device) -> dict[str, Any]:
    env = collect_env(device)
    logger.info(
        "Environment: python=%s torch=%s cuda_build=%s cuda_available=%s device=%s",
        env.get("python"),
        env.get("torch"),
        env.get("torch_cuda_build"),
        env.get("cuda_available"),
        env.get("device_used"),
    )
    if env.get("cuda_available"):
        logger.info("GPU: %s (%.2f GB)", env.get("gpu_name"), env.get("gpu_total_gb", 0.0))
    return env
