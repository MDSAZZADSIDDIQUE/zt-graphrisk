"""Temporal GNN: hand-rolled message passing + GRU recurrence (no torch_geometric).

Rationale for the hand-rolled path (documented in the README): on the target
Windows + Python 3.13 box, ``torch_geometric`` wheels are awkward and its optional
C++ scatter kernels are flaky. The spec explicitly sanctions a SAGE/GAT +
``GRUCell`` fallback, which we implement here in pure PyTorch. This keeps the build
dependent only on the verified ``torch 2.6.0+cu124`` stack, gives full control over
4 GB VRAM, and is fully deterministic.

Each snapshot is encoded by ``num_layers`` residual message-passing layers; the
pooled per-node embedding feeds a ``GRUCell`` whose hidden state is carried across
snapshots (set ``temporal=False`` for the static-graph C3 ablation).
"""
from __future__ import annotations

import torch
import torch.nn.functional as F
from torch import nn


# --- scatter helpers (pure torch; deterministic index_add paths) ------------
def scatter_sum(src: torch.Tensor, index: torch.Tensor, dim_size: int) -> torch.Tensor:
    out = torch.zeros(dim_size, src.size(-1), dtype=src.dtype, device=src.device)
    out.index_add_(0, index, src)
    return out


def scatter_mean(src: torch.Tensor, index: torch.Tensor, dim_size: int) -> torch.Tensor:
    out = scatter_sum(src, index, dim_size)
    ones = torch.ones(index.size(0), 1, dtype=src.dtype, device=src.device)
    cnt = scatter_sum(ones, index, dim_size).clamp_min_(1.0)
    return out / cnt


def scatter_amax(values: torch.Tensor, index: torch.Tensor, dim_size: int) -> torch.Tensor:
    """Per-group max for a 1-D ``values`` tensor (used for propagation seeds)."""
    out = torch.zeros(dim_size, dtype=values.dtype, device=values.device)
    out.scatter_reduce_(0, index, values, reduce="amax", include_self=True)
    return out


class SAGEConv(nn.Module):
    """GraphSAGE mean-aggregator layer: h' = W_self h + W_neigh mean_{j in N(i)} h_j."""

    def __init__(self, in_dim: int, out_dim: int):
        super().__init__()
        self.lin_self = nn.Linear(in_dim, out_dim)
        self.lin_neigh = nn.Linear(in_dim, out_dim)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        if edge_index.numel() == 0:
            agg = torch.zeros_like(x)
        else:
            src, dst = edge_index[0], edge_index[1]
            agg = scatter_mean(x.index_select(0, src), dst, x.size(0))
        return self.lin_self(x) + self.lin_neigh(agg)


class GATConv(nn.Module):
    """Single-head graph attention (additive scores, group-softmax over incoming edges)."""

    def __init__(self, in_dim: int, out_dim: int):
        super().__init__()
        self.lin = nn.Linear(in_dim, out_dim)
        self.att_src = nn.Parameter(torch.empty(out_dim))
        self.att_dst = nn.Parameter(torch.empty(out_dim))
        nn.init.normal_(self.att_src, std=0.1)
        nn.init.normal_(self.att_dst, std=0.1)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        h = self.lin(x)
        if edge_index.numel() == 0:
            return h
        src, dst = edge_index[0], edge_index[1]
        e = (h.index_select(0, src) * self.att_src).sum(-1) + (
            h.index_select(0, dst) * self.att_dst
        ).sum(-1)
        e = F.leaky_relu(e, 0.2)
        e = e - e.detach().max()  # global shift: valid, stabilises per-group softmax
        w = e.exp().unsqueeze(-1)
        denom = scatter_sum(w, dst, x.size(0)).index_select(0, dst) + 1e-16
        alpha = w / denom
        out = scatter_sum(alpha * h.index_select(0, src), dst, x.size(0))
        return out + h


class TemporalGNN(nn.Module):
    """Residual message-passing encoder + optional GRU recurrence over snapshots."""

    def __init__(
        self,
        node_in: int,
        hidden: int,
        num_layers: int = 2,
        conv: str = "sage",
        dropout: float = 0.1,
        temporal: bool = True,
    ):
        super().__init__()
        conv_cls = {"sage": SAGEConv, "gat": GATConv}[conv]
        self.input = nn.Linear(node_in, hidden)
        self.convs = nn.ModuleList(conv_cls(hidden, hidden) for _ in range(num_layers))
        self.norms = nn.ModuleList(nn.LayerNorm(hidden) for _ in range(num_layers))
        self.dropout = nn.Dropout(dropout)
        self.temporal = temporal
        self.gru = nn.GRUCell(hidden, hidden) if temporal else None
        self.hidden = hidden

    def encode(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        """Spatial node embeddings for a single snapshot."""
        h = F.relu(self.input(x))
        for conv, norm in zip(self.convs, self.norms):
            h = h + self.dropout(F.relu(norm(conv(h, edge_index))))
        return h

    def step(self, h_spatial: torch.Tensor, state: torch.Tensor) -> torch.Tensor:
        """Advance the recurrent node state by one snapshot."""
        if not self.temporal:
            return h_spatial
        return self.gru(h_spatial, state)

    def init_state(self, num_nodes: int, device) -> torch.Tensor:
        return torch.zeros(num_nodes, self.hidden, device=device)
