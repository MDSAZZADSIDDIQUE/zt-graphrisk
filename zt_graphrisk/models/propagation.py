"""Risk propagation over the identity graph (the core C2 novelty).

Per snapshot we seed each node with the maximum raw risk of the access events
touching it, then diffuse it with a personalized-PageRank-style iteration

    r <- (1 - alpha) * seed + alpha * mean_{j in N(i)} r_j

The propagated *path risk* of an event is the mean propagated risk of its four
endpoints, combined with its own raw risk via a probabilistic OR so propagation
can only add evidence:

    final = 1 - (1 - raw) * (1 - path_risk)

This lifts the score of mild-per-event-but-structurally-suspicious accesses
(slow insider drift, multi-hop lateral movement). Turn it off (``propagation:
false``) for the per-node-only ablation.
"""
from __future__ import annotations

import torch

from zt_graphrisk.models.temporal_gnn import scatter_amax, scatter_mean


def propagate(node_seed: torch.Tensor, edge_index: torch.Tensor, alpha: float, steps: int) -> torch.Tensor:
    """Diffuse ``node_seed`` over the snapshot graph; returns per-node risk in [0,1]."""
    n = node_seed.shape[0]
    if edge_index.numel() == 0 or steps <= 0:
        return node_seed
    src, dst = edge_index[0], edge_index[1]
    r = node_seed.clone()
    seed = node_seed
    for _ in range(int(steps)):
        agg = scatter_mean(r.index_select(0, src).unsqueeze(-1), dst, n).squeeze(-1)
        r = (1.0 - alpha) * seed + alpha * agg
    return r.clamp_(0.0, 1.0)


def propagate_snapshot(
    event_raw: torch.Tensor,
    ev_user: torch.Tensor,
    ev_device: torch.Tensor,
    ev_app: torch.Tensor,
    ev_resource: torch.Tensor,
    edge_index: torch.Tensor,
    num_nodes: int,
    alpha: float,
    steps: int,
) -> tuple[torch.Tensor, torch.Tensor]:
    """Return (final_event_risk[M], propagated_node_risk[N]) for one snapshot."""
    # seed each node with the max raw risk of events touching it
    idx = torch.cat([ev_user, ev_device, ev_app, ev_resource])
    vals = event_raw.repeat(4)
    seed = scatter_amax(vals, idx, num_nodes).clamp_(0.0, 1.0)

    node_risk = propagate(seed, edge_index, alpha, steps)

    path = 0.25 * (
        node_risk.index_select(0, ev_user)
        + node_risk.index_select(0, ev_device)
        + node_risk.index_select(0, ev_app)
        + node_risk.index_select(0, ev_resource)
    )
    final = 1.0 - (1.0 - event_raw) * (1.0 - path)
    return final.clamp_(0.0, 1.0), node_risk
