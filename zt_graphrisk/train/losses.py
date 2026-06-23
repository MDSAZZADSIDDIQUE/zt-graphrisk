"""Link-prediction loss + negative sampling for the unsupervised normalcy model."""
from __future__ import annotations

import torch
import torch.nn.functional as F


def sample_negatives(snap, type_offsets: dict, num_nodes: int, ratio: float, generator: torch.Generator):
    """Entity-corruption negatives for the auxiliary link objective.

    Keeps the real context features, replaces the resource (and, half the time,
    the device) with a random same-type node. This teaches *which entity
    combinations are plausible* and regularises the embeddings. Context normality
    is handled separately by the reconstruction decoder, so no context corruption
    is needed here. Sampled on CPU with an explicit generator for reproducibility.
    """
    m = int(snap.num_events)
    k = int(round(m * ratio))
    if k <= 0:
        return None
    res_lo, res_hi = type_offsets["resource"], num_nodes
    dev_lo, dev_hi = type_offsets["device"], type_offsets["app"]

    pe = torch.randint(0, m, (k,), generator=generator)
    d = snap.ev_device[pe].clone()
    corrupt_dev = torch.rand(k, generator=generator) < 0.5
    new_d = torch.randint(dev_lo, dev_hi, (k,), generator=generator)
    d = torch.where(corrupt_dev, new_d, d)
    new_r = torch.randint(res_lo, res_hi, (k,), generator=generator)
    return snap.ev_user[pe], d, snap.ev_app[pe], new_r, snap.ev_feat[pe]


def link_bce(pos_logits: torch.Tensor, neg_logits: torch.Tensor | None) -> torch.Tensor:
    """Binary cross-entropy: observed edges -> 1, corrupted edges -> 0."""
    if neg_logits is None or neg_logits.numel() == 0:
        targets = torch.ones_like(pos_logits)
        return F.binary_cross_entropy_with_logits(pos_logits, targets)
    logits = torch.cat([pos_logits, neg_logits])
    targets = torch.cat([torch.ones_like(pos_logits), torch.zeros_like(neg_logits)])
    return F.binary_cross_entropy_with_logits(logits, targets)
