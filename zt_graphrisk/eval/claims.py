"""Turn the evaluation numbers into honest verdicts on the five research claims.

The decision rule for each claim is fixed here, in the open, *before* seeing any
particular run -- so a claim can come back ``not supported`` or ``partial``. The
pipeline reports whatever the numbers say; nothing here nudges a verdict.

  C1  graph model beats user-level baselines
  C2  risk propagation helps the multi-hop / lateral case it targets
  C3  temporal recurrence beats the static graph
  C4  explanations localize the attack
  C5  the calibrated score yields an operable zero-trust policy
"""
from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

# Decision margins (disclosed, not tuned). A claim must clear the margin, not
# merely tie, to count as supported.
_MARGIN = 0.01            # AUPRC/AUROC improvement that counts as a real gain
_C4_MIN_LIFT = 1.5        # top-k precision must be >=1.5x prevalence
_C4_MIN_SIGNATURE = 0.5   # majority of attacks' top features match known signature
_C5_MIN_RECALL = 0.5      # operable iff we can catch >=50% of attacks ...
_C5_MAX_FALSE = 1.0       # ... at <=1 false alert per user-day


@dataclass
class ClaimVerdict:
    claim: str
    title: str
    status: str           # "supported" | "partial" | "not supported"
    detail: str
    evidence: dict

    def as_row(self) -> dict:
        return {"claim": self.claim, "title": self.title, "status": self.status,
                "detail": self.detail}


def evaluate_c1(graph: dict, baselines: dict) -> ClaimVerdict:
    """graph (auprc/auroc) vs the best *unsupervised* non-graph baseline."""
    unsup = {k: v for k, v in baselines.items() if not v.get("uses_labels")}
    best = max(unsup, key=lambda k: unsup[k]["auprc"]) if unsup else None
    best_auprc = unsup[best]["auprc"] if best else float("nan")
    margin = graph["auprc"] - best_auprc
    status = "supported" if margin > _MARGIN else "not supported"
    detail = (f"graph AUPRC={graph['auprc']:.3f} vs best baseline "
              f"{best}={best_auprc:.3f} (gain={margin:+.3f}).")
    return ClaimVerdict("C1", "Graph beats user-level", status, detail,
                        {"graph": graph, "best_baseline": best, "best_auprc": best_auprc})


def evaluate_c2(per_type_prop: dict, per_type_noprop: dict,
                target: str = "lateral") -> ClaimVerdict:
    """Propagation is judged on the multi-hop type it targets, with all types
    reported. Supported only if it helps the target; partial if it helps some."""
    deltas = {t: per_type_prop.get(t, float("nan")) - per_type_noprop.get(t, float("nan"))
              for t in per_type_prop}
    helped = [t for t, d in deltas.items() if d > _MARGIN]
    target_delta = deltas.get(target, float("nan"))
    if target_delta > _MARGIN:
        status = "supported"
    elif helped:
        status = "partial"
    else:
        status = "not supported"
    detail = ("propagation AUPRC gain by type: "
              + ", ".join(f"{t}={deltas[t]:+.3f}" for t in deltas)
              + f"; target='{target}'.")
    return ClaimVerdict("C2", "Propagation helps lateral spread", status, detail,
                        {"deltas": deltas, "helped": helped, "target": target})


def evaluate_c3(temporal: dict, static: dict) -> ClaimVerdict:
    d_auprc = temporal["auprc"] - static["auprc"]
    d_auroc = temporal["auroc"] - static["auroc"]
    if d_auprc > _MARGIN and d_auroc > _MARGIN:
        status = "supported"
    elif d_auprc > _MARGIN or d_auroc > _MARGIN:
        status = "partial"
    else:
        status = "not supported"
    detail = (f"temporal vs static: AUPRC gain={d_auprc:+.3f}, AUROC gain={d_auroc:+.3f} "
              f"(temporal {temporal['auprc']:.3f}/{temporal['auroc']:.3f}, "
              f"static {static['auprc']:.3f}/{static['auroc']:.3f}).")
    return ClaimVerdict("C3", "Temporal beats static", status, detail,
                        {"temporal": temporal, "static": static})


def evaluate_c4(localization: dict, signature: dict) -> ClaimVerdict:
    lift = localization.get("lift", float("nan"))
    sig = signature.get("overall", float("nan"))
    ok_lift = lift >= _C4_MIN_LIFT
    ok_sig = sig >= _C4_MIN_SIGNATURE
    status = "supported" if (ok_lift and ok_sig) else ("partial" if (ok_lift or ok_sig) else "not supported")
    detail = (f"precision@k={localization.get('precision_at_k', float('nan')):.3f} "
              f"(lift {lift:.2f}x over prevalence {localization.get('prevalence', float('nan')):.3f}); "
              f"top-feature matches known signature in {sig:.0%} of attacks.")
    return ClaimVerdict("C4", "Explanations localize attacks", status, detail,
                        {"localization": localization, "signature": signature})


def evaluate_c5(best_op: dict) -> ClaimVerdict:
    if not best_op:
        return ClaimVerdict("C5", "Policy is operable", "not supported",
                            f"no operating point within {_C5_MAX_FALSE} false alerts/user-day.",
                            {"best_op": best_op})
    recall = best_op.get("recall", float("nan"))
    far = best_op.get("false_alerts_per_user_day", float("nan"))
    status = "supported" if recall >= _C5_MIN_RECALL else "partial"
    detail = (f"at <= {_C5_MAX_FALSE} false alerts/user-day: recall={recall:.3f}, "
              f"precision={best_op.get('precision', float('nan')):.3f}, "
              f"false alerts/user-day={far:.3f}.")
    return ClaimVerdict("C5", "Policy is operable", status, detail, {"best_op": best_op})


def summarize(verdicts: list[ClaimVerdict]) -> pd.DataFrame:
    for v in verdicts:
        logger.info("[%s] %s: %s -- %s", v.claim, v.title, v.status.upper(), v.detail)
    return pd.DataFrame([v.as_row() for v in verdicts])
