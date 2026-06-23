"""Paper-ready table export: every table is written as both CSV and LaTeX.

Numbers come straight from the evaluation arrays -- nothing here invents or
rounds away a result. Floats are formatted to 3 dp for the LaTeX view only; the
CSV keeps full precision for reproducibility.
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)


def write_table(df: pd.DataFrame, out_dir: str | Path, name: str,
                caption: str = "", label: str = "", float_fmt: str = "%.3f") -> None:
    """Write ``df`` to ``out_dir/name.csv`` and ``out_dir/name.tex``."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / f"{name}.csv"
    tex_path = out_dir / f"{name}.tex"
    df.to_csv(csv_path, index=False)
    try:
        latex = df.to_latex(index=False, float_format=lambda v: float_fmt % v,
                            caption=caption or name, label=label or f"tab:{name}",
                            escape=True, na_rep="--")
    except Exception as exc:  # pragma: no cover - to_latex is robust but never fail a run
        logger.warning("LaTeX export for %s fell back to plain: %s", name, exc)
        latex = df.to_string(index=False)
    tex_path.write_text(latex, encoding="utf-8")
    logger.info("Wrote table %s (%d rows) -> %s [+ .tex]", name, len(df), csv_path)
