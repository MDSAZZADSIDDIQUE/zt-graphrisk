"""Explanations + localization (claim C4: the score points at the right thing).

Two complementary explanations are produced per flagged event:

* **Feature attribution** -- which context features the autoencoder failed to
  reconstruct (largest per-feature squared error). This is the learned "why this
  event is abnormal" signal.
* **Graph-neighbour attribution** -- which connected identities carry the highest
  propagated risk, i.e. *why this is risky in the graph* (the propagation novelty).

Localization is then quantified honestly:

* ``localization_at_k`` -- precision@k and lift over prevalence (assumption-free).
* ``signature_recall`` -- do an event's top features match the *known* behavioural
  signature of its attack type? This is faithfulness to the generator's attack
  semantics, so the expected-feature sets are disclosed below, not learned.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from zt_graphrisk.data.schema import NODE_TYPES
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

# Behavioural signature an analyst would expect per attack type. Derived from the
# generator's attack construction (NOT fit) -- used only to score explanation
# faithfulness, never to detect.
EXPECTED_SIGNATURE: dict[str, set[str]] = {
    "ato": {"impossible_travel", "new_geo_for_user", "new_device_for_user", "result_fail"},
    "token_theft": {"session_reuse", "new_device_for_user", "new_geo_for_user"},
    "insider": {"is_offhours", "new_resource_for_user", "privilege", "log_bytes"},
    "lateral": {"new_resource_for_user", "new_app_for_device", "new_device_for_user"},
}


def feature_attribution(residual_sq_row: np.ndarray, names: list[str],
                        top_k: int = 5) -> list[tuple[str, float]]:
    """Top reconstruction-error features as (name, fraction-of-total-error)."""
    total = float(residual_sq_row.sum()) + 1e-12
    order = np.argsort(residual_sq_row)[::-1][:top_k]
    return [(names[i], float(residual_sq_row[i] / total)) for i in order]


def localization_at_k(y_mal: np.ndarray, score: np.ndarray, mask: np.ndarray,
                      k: int | None = None) -> dict:
    """Precision@k and lift over prevalence for the top-scored events in ``mask``."""
    idx = np.flatnonzero(mask)
    y = y_mal[idx]
    s = score[idx]
    prevalence = float(y.mean()) if y.size else float("nan")
    if k is None:
        k = int(y.sum())                       # k = number of true positives
    k = max(1, min(k, y.size))
    top = np.argsort(s)[::-1][:k]
    precision = float(y[top].mean())
    return {
        "k": k,
        "precision_at_k": precision,
        "prevalence": prevalence,
        "lift": precision / prevalence if prevalence > 0 else float("nan"),
    }


def signature_recall(df: pd.DataFrame, residual_sq: np.ndarray, names: list[str],
                     eval_mask: np.ndarray, top_m: int = 3) -> dict:
    """Fraction of malicious eval events whose top-``m`` error features intersect
    their attack type's expected signature. Returned overall and per type."""
    mal = eval_mask & (df["is_malicious"].to_numpy() == 1)
    idx = np.flatnonzero(mal)
    atype = df["attack_type"].to_numpy()
    per_type_hits: dict[str, list] = {t: [] for t in EXPECTED_SIGNATURE}
    overall = []
    for i in idx:
        t = atype[i]
        expected = EXPECTED_SIGNATURE.get(t, set())
        if not expected:
            continue
        top_feats = {names[j] for j in np.argsort(residual_sq[i])[::-1][:top_m]}
        hit = len(top_feats & expected) > 0
        overall.append(hit)
        per_type_hits[t].append(hit)
    return {
        "overall": float(np.mean(overall)) if overall else float("nan"),
        "per_type": {t: (float(np.mean(v)) if v else float("nan")) for t, v in per_type_hits.items()},
        "n_events": len(overall),
    }


def neighbour_attribution(entity_nodes: list[int], edge_index: np.ndarray,
                          node_risk: np.ndarray, node_ids: list, node_type: np.ndarray,
                          top_k: int = 5) -> list[dict]:
    """Highest propagated-risk identities adjacent to an event's entities."""
    if edge_index.size == 0:
        return []
    src, dst = edge_index[0], edge_index[1]
    own = set(entity_nodes)
    neigh = set()
    for v in entity_nodes:
        neigh.update(dst[src == v].tolist())
        neigh.update(src[dst == v].tolist())
    neigh -= own
    ranked = sorted(neigh, key=lambda v: node_risk[v], reverse=True)[:top_k]
    return [{"node": int(v), "entity": node_ids[v], "type": NODE_TYPES[int(node_type[v])],
             "risk": float(node_risk[v])} for v in ranked]


def explain_event(i: int, df: pd.DataFrame, se, tg, names: list[str], top_k: int = 5) -> dict:
    """Assemble a human-readable explanation for event row ``i``."""
    snap_idx = int(se.event_snapshot[i])
    snap = next((s for s in tg.snapshots if s.index == snap_idx), None)
    neighbours = []
    if snap is not None and snap_idx in se.node_risk:
        pos = int(np.flatnonzero(snap.ev_global.numpy() == i)[0])
        entity_nodes = [int(snap.ev_user[pos]), int(snap.ev_device[pos]),
                        int(snap.ev_app[pos]), int(snap.ev_resource[pos])]
        neighbours = neighbour_attribution(
            entity_nodes, snap.edge_index.numpy(), se.node_risk[snap_idx],
            tg.node_ids, tg.node_type, top_k,
        )
    row = df.iloc[i]
    return {
        "event_id": row["event_id"],
        "user_id": row["user_id"],
        "resource_id": row["resource_id"],
        "timestamp": row["timestamp"],
        "risk": float(se.risk[i]),
        "is_malicious": int(row["is_malicious"]),
        "attack_type": row["attack_type"],
        "top_features": feature_attribution(se.residual_sq[i], names, top_k),
        "top_risky_neighbours": neighbours,
    }


def worked_examples(df: pd.DataFrame, se, tg, names: list[str], max_examples: int = 12) -> list[dict]:
    """Top-risk eval events with full explanations (paper case studies)."""
    idx = np.flatnonzero(se.eval_mask)
    order = idx[np.argsort(se.risk[idx])[::-1][:max_examples]]
    return [explain_event(int(i), df, se, tg, names) for i in order]
