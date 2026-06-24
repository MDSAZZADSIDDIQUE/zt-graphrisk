"""Assemble the full evaluation: tables, figures, claim verdicts, and REPORT.md.

This is the single place that turns scored events + baselines into the paper
artifacts. Ranking metrics use the uncalibrated fused score; policy/calibration
use the primary model's calibrated risk. Every number is computed here from the
arrays -- there are no hard-coded results.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from zt_graphrisk.data.schema import ATTACK_TYPES
from zt_graphrisk.eval import claims as C
from zt_graphrisk.eval import explain as X
from zt_graphrisk.eval import figures as Fig
from zt_graphrisk.eval import metrics as M
from zt_graphrisk.eval import policy as P
from zt_graphrisk.eval.tables import write_table
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

_ATTACK_TYPES = tuple(t for t in ATTACK_TYPES if t != "none")


def _md(df: pd.DataFrame) -> str:
    """Markdown table if `tabulate` is available, else a plain monospace fallback."""
    try:
        return df.to_markdown(index=False)
    except ImportError:
        return "```\n" + df.to_string(index=False) + "\n```"


@dataclass
class Method:
    name: str
    family: str
    score: np.ndarray     # uncalibrated ranking score, aligned to df rows
    uses_labels: bool = False


def _operating_row(name: str, family: str, uses_labels: bool, y_full: np.ndarray,
                   score: np.ndarray, train_mask: np.ndarray, eval_mask: np.ndarray,
                   n_users: int, n_days: float, target_fpr: float) -> dict:
    ye = y_full[eval_mask]
    tau = M.threshold_at_fpr(y_full[train_mask], score[train_mask], target_fpr)
    op = M.operating_point(ye, score[eval_mask], tau, n_users, n_days)
    return {
        "method": name, "family": family, "uses_labels": uses_labels,
        "AUPRC": M.auprc(ye, score[eval_mask]), "AUROC": M.auroc(ye, score[eval_mask]),
        "recall@op": op.recall, "precision@op": op.precision,
        "false_alerts_per_user_day": op.false_alerts_per_user_day,
    }


def run_evaluation(df: pd.DataFrame, pop, tg, scored: dict, baselines: dict,
                   feat_names: list[str], cfg, out_dir: str | Path,
                   run_dir: str | Path, env: dict) -> dict:
    """Compute all metrics, write tables/figures/REPORT.md, return a summary dict."""
    out_dir = Path(out_dir); run_dir = Path(run_dir)
    tables_dir = out_dir / "tables"; figures_dir = out_dir / "figures"

    se = scored["graph_full"]               # primary model defines the regions
    se_np = scored["graph_no_prop"]
    se_static = scored["graph_static"]
    y = df["is_malicious"].to_numpy()
    atype = df["attack_type"].to_numpy()
    train_mask, eval_mask = se.train_mask, se.eval_mask
    ye = y[eval_mask]
    n_users = len(pop.user_ids)
    n_days = M.eval_span_days(df, eval_mask)
    target_fpr = float(cfg["eval"].get("operating_fpr", 0.01))

    # --- methods table (ranking + operating point) --------------------------
    methods = [
        Method("graph_full", "graph", se.final_uncalibrated),
        Method("graph_no_prop", "graph", se_np.final_uncalibrated),
        Method("graph_static", "graph", se_static.final_uncalibrated),
    ]
    for nm, r in baselines.items():
        methods.append(Method(nm, r.family, r.score, r.uses_labels))

    rows = [_operating_row(m.name, m.family, m.uses_labels, y, m.score,
                           train_mask, eval_mask, n_users, n_days, target_fpr)
            for m in methods]
    comparison = pd.DataFrame(rows)
    write_table(comparison, tables_dir, "comparison",
                "Detection on the temporal hold-out (ranking + operating point at "
                f"{target_fpr:.0%} train FPR).")

    # --- per-attack-type AUPRC (C1/C2/C3 at type granularity) ---------------
    per_type_methods = {
        "graph_full": se.final_uncalibrated, "graph_no_prop": se_np.final_uncalibrated,
        "graph_static": se_static.final_uncalibrated,
    }
    for nm in ("isolation_forest", "per_user_ae"):
        if nm in baselines:
            per_type_methods[nm] = baselines[nm].score
    per_type = {nm: M.per_type_auprc(y, atype, s, eval_mask, _ATTACK_TYPES)
                for nm, s in per_type_methods.items()}
    per_type_df = pd.DataFrame(per_type).T.reset_index().rename(columns={"index": "method"})
    write_table(per_type_df, tables_dir, "per_type_auprc",
                "Per-attack-type AUPRC (one-vs-benign).")

    # --- policy + calibration on the primary model's calibrated risk --------
    risk = se.risk
    sweep = P.policy_sweep(ye, risk[eval_mask], n_users, n_days, int(cfg["policy"]["sweep_points"]))
    write_table(sweep, tables_dir, "policy_sweep", "Policy threshold sweep (hold-out).")
    budget = float(cfg["eval"].get("false_alert_budget", 1.0))
    best_op = P.best_operating_point(sweep, budget)
    action_dist = P.action_distribution(risk[eval_mask], ye, cfg["policy"]["thresholds"])
    write_table(action_dist, tables_dir, "policy_actions",
                "Enforcement actions at the configured thresholds (hold-out).")
    ece = M.expected_calibration_error(ye, risk[eval_mask])
    op_tau = float(best_op["threshold"]) if best_op else \
        M.threshold_at_fpr(y[train_mask], risk[train_mask], target_fpr)
    ttd = M.time_to_detect(df, risk, eval_mask, op_tau)

    # --- explanations / localization (C4) -----------------------------------
    localization = X.localization_at_k(y, se.final_uncalibrated, eval_mask)
    signature = X.signature_recall(df, se.residual_sq, feat_names, eval_mask)
    examples = X.worked_examples(df, se, tg, feat_names, int(cfg["explain"]["max_examples"]))
    (out_dir / "explanations.json").write_text(json.dumps(examples, indent=2, default=str),
                                               encoding="utf-8")

    # --- claim verdicts -----------------------------------------------------
    graph_m = {"auprc": comparison.loc[comparison.method == "graph_full", "AUPRC"].iloc[0],
               "auroc": comparison.loc[comparison.method == "graph_full", "AUROC"].iloc[0]}
    static_m = {"auprc": comparison.loc[comparison.method == "graph_static", "AUPRC"].iloc[0],
                "auroc": comparison.loc[comparison.method == "graph_static", "AUROC"].iloc[0]}
    base_m = {r["method"]: {"auprc": r["AUPRC"], "auroc": r["AUROC"], "uses_labels": r["uses_labels"]}
              for r in rows if r["family"] != "graph"}
    verdicts = [
        C.evaluate_c1(graph_m, base_m),
        C.evaluate_c2(per_type["graph_full"], per_type["graph_no_prop"]),
        C.evaluate_c3(graph_m, static_m),
        C.evaluate_c4(localization, signature),
        C.evaluate_c5(best_op),
    ]
    claims_df = C.summarize(verdicts)
    write_table(claims_df, tables_dir, "claims", "Research claim verdicts.")

    # --- figures ------------------------------------------------------------
    eval_scores = {m.name: m.score[eval_mask] for m in methods}
    Fig.pr_curves(ye, eval_scores, figures_dir)
    Fig.roc_curves(ye, eval_scores, figures_dir)
    Fig.per_type_bars({"prop": per_type["graph_full"], "no_prop": per_type["graph_no_prop"],
                       "static": per_type["graph_static"]}, figures_dir)
    Fig.reliability_diagram(ye, risk[eval_mask], figures_dir)
    Fig.policy_frontier(sweep, figures_dir)

    summary = {
        "dataset": {"events": int(len(df)), "malicious": int(y.sum()),
                    "prevalence": float(y.mean()), "users": n_users,
                    "eval_events": int(eval_mask.sum()), "eval_positives": int(ye.sum()),
                    "eval_days": round(n_days, 2)},
        "comparison": comparison, "per_type": per_type_df, "claims": claims_df,
        "policy": {"best_op": best_op, "action_dist": action_dist, "ece": ece,
                   "ttd": ttd.__dict__, "budget": budget},
        "localization": localization, "signature": signature,
        "examples": examples, "verdicts": verdicts,
    }
    _write_report_md(out_dir, run_dir, env, cfg, summary)
    return summary


def _write_report_md(out_dir: Path, run_dir: Path, env: dict, cfg, s: dict) -> None:
    d = s["dataset"]
    lines: list[str] = []
    add = lines.append
    add(f"# ZT-GraphRisk -- Experiment Report\n")
    add(f"- Config: `{cfg.get('_config_path')}`  (hash `{cfg.get('_config_hash')}`)")
    add(f"- Seed: `{cfg['seed']}`  |  Device: `{env.get('device_used')}`  "
        f"|  torch `{env.get('torch')}` (cuda {env.get('torch_cuda_build')})")
    add(f"- Run dir: `{run_dir}`\n")
    _src = cfg.get("data", {}).get("source", "synthetic")
    add(f"## Dataset ({'LANL auth (real)' if _src == 'lanl' else 'synthetic'})\n")
    add(f"{d['events']} events, {d['malicious']} malicious ({d['prevalence']:.2%}), "
        f"{d['users']} users. Temporal hold-out: {d['eval_events']} events, "
        f"{d['eval_positives']} positives over {d['eval_days']} days.\n")

    add("## Research claim verdicts\n")
    add(_md(s["claims"]))
    add("\n## Detection comparison (temporal hold-out)\n")
    add(_md(s["comparison"].round(3)))
    add("\n_Ranking metrics use the uncalibrated fused score; `uses_labels` marks "
        "the supervised upper-bound probe._\n")
    add("\n## Per-attack-type AUPRC\n")
    add(_md(s["per_type"].round(3)))

    pol = s["policy"]
    add("\n## Zero-trust policy (calibrated risk)\n")
    if pol["best_op"]:
        bo = pol["best_op"]
        add(f"Best operating point within {pol['budget']} false alerts/user-day: "
            f"recall={bo['recall']:.3f}, precision={bo['precision']:.3f}, "
            f"false alerts/user-day={bo['false_alerts_per_user_day']:.3f} "
            f"(threshold={bo['threshold']:.3f}).")
    else:
        add(f"No operating point within {pol['budget']} false alerts/user-day.")
    add(f"\nECE={pol['ece']:.3f}. Time-to-detect: detection rate "
        f"{pol['ttd']['detection_rate']}, median {pol['ttd']['median_ttd_hours']} h "
        f"({pol['ttd']['n_detected']}/{pol['ttd']['n_campaigns']} campaigns).\n")
    add(_md(pol["action_dist"]))

    add("\n## Explanation examples (top-risk hold-out events)\n")
    for ex in s["examples"][:5]:
        tag = "MALICIOUS" if ex["is_malicious"] else "benign"
        feats = ", ".join(f"{n} ({w:.0%})" for n, w in ex["top_features"][:3])
        neigh = ", ".join(f"{x['entity']}={x['risk']:.2f}" for x in ex["top_risky_neighbours"][:3])
        add(f"- `{ex['event_id']}` user `{ex['user_id']}` risk **{ex['risk']:.3f}** "
            f"[{tag}/{ex['attack_type']}] -- top features: {feats}"
            + (f"; risky neighbours: {neigh}" if neigh else ""))

    add("\n## Figures\n")
    for fig in ("pr_curves", "roc_curves", "per_type_auprc", "reliability", "policy_frontier"):
        add(f"- `figures/{fig}.pdf`")
    add("\n## Reproducibility\n")
    add("```json")
    add(json.dumps(env, indent=2))
    add("```")
    (out_dir / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    logger.info("Wrote REPORT.md -> %s", out_dir / "REPORT.md")
