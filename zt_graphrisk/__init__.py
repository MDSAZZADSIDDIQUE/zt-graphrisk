"""ZT-GraphRisk: Dynamic Identity Graph Learning for Explainable Zero-Trust Risk Scoring.

Research prototype. See README.md for architecture and the research claims (C1-C5)
the experiments are designed to support or refute.
"""
from __future__ import annotations

import os

# Must be set BEFORE torch / MKL import. On Windows the torch and scikit-learn
# wheels can each ship an OpenMP runtime (libiomp5md.dll / libomp), and loading
# both into one process aborts with "OMP: Error #15". This is the documented
# workaround. It is harmless on Linux/WSL.
os.environ.setdefault("KMP_DUPLICATE_LIB_OK", "TRUE")
# Improves CUDA determinism for cublas-backed ops (set before cublas init).
os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")

__version__ = "0.1.0"
__all__ = ["__version__"]
