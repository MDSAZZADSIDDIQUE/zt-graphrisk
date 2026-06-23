"""Train the unsupervised temporal normalcy model and score every event.

Strict temporal protocol (see README "Evaluation protocol"):
  * snapshots [0, eval_start)          -> training region (GNN + calibration + thresholds)
      - inner split: first 80% train the GNN, last 20% is the early-stopping set
  * snapshots [eval_start, T)          -> evaluation region (held out in time)

The normalcy model is a graph autoencoder: a decoder reconstructs each event's
context features from its [user, device, app, resource] embeddings, and the
reconstruction error is the anomaly signal. A small auxiliary link/negative-
sampling term regularises the embeddings but is kept out of the anomaly score by
default (it is popularity-biased on dense attack bursts). Training uses no labels.

The GRU state is carried across all snapshots; gradients are truncated per
snapshot (TBPTT length 1) so only the current snapshot's tensors sit on the GPU
-- this is what keeps the run inside 4 GB.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F

from zt_graphrisk.device import autocast, empty_cache, is_oom_error, vram_gb
from zt_graphrisk.graph.builder import TemporalGraph
from zt_graphrisk.logging_utils import get_logger
from zt_graphrisk.models.heads import NormalcyHead, RiskScorer
from zt_graphrisk.models.propagation import propagate_snapshot
from zt_graphrisk.models.temporal_gnn import TemporalGNN
from zt_graphrisk.train.losses import link_bce, sample_negatives

logger = get_logger(__name__)


@dataclass
class ScoredEvents:
    """Per-event outputs aligned to the source DataFrame row order (length = num_events)."""
    anomaly: np.ndarray          # normalcy anomaly (normalised reconstruction error)
    raw_risk: np.ndarray         # fused normalcy+deviation, pre-propagation
    final_uncalibrated: np.ndarray
    risk: np.ndarray             # final calibrated risk in [0,1]
    event_snapshot: np.ndarray   # snapshot index per event
    train_mask: np.ndarray       # events in the calibration/training region
    eval_mask: np.ndarray        # events in the temporal hold-out
    residual_sq: np.ndarray      # per-event per-feature decoder error [num_events, edge_dim]
    node_risk: dict = field(default_factory=dict)   # snap_index -> propagated node risk [N]
    embeddings: dict = field(default_factory=dict)  # snap_index -> node embeddings [N,H]


class TemporalTrainer:
    def __init__(self, tg: TemporalGraph, cfg, device):
        self.tg = tg
        self.cfg = cfg
        self.device = device
        m = cfg["model"]
        self.gnn = TemporalGNN(tg.fn, int(m["hidden_dim"]), int(m["num_layers"]),
                               str(m["conv"]), float(m["dropout"]), bool(m["temporal"])).to(device)
        self.head = NormalcyHead(int(m["hidden_dim"]), tg.fe, float(m["dropout"])).to(device)
        self.risk = RiskScorer(tg.edge_feature_names, float(cfg["risk"]["deviation_weight"]),
                               str(cfg["risk"]["calibration"]))
        self.neg_ratio = float(m["negative_ratio"])
        self.link_weight = float(m.get("link_weight", 0.5))
        self.anomaly_link_weight = float(m.get("anomaly_link_weight", 0.0))
        self.recon_scale = 1.0  # set during score(): 95th pct of calib-region recon error
        self.gen = torch.Generator().manual_seed(int(cfg["seed"]))
        self._make_splits()

    # --- splits -------------------------------------------------------------
    def _make_splits(self) -> None:
        # Snapshot .index values are absolute time-window ids and may skip empty
        # windows, so the split is cut by *position* over the present snapshots and
        # then mapped back to those real indices. Everything downstream (training
        # loop, scoring masks, node-risk keys) keys on snap.index consistently.
        idxs = [s.index for s in self.tg.snapshots]
        t = len(idxs)
        holdout = float(self.cfg["eval"].get("holdout_fraction", 0.4))
        eval_start = max(1, min(t - 1, round((1.0 - holdout) * t)))
        gnn_val_start = max(1, round(0.8 * eval_start))
        self.train_snaps = set(idxs[:gnn_val_start])
        self.val_snaps = set(idxs[gnn_val_start:eval_start]) or {idxs[eval_start - 1]}
        self.eval_snaps = set(idxs[eval_start:])
        self.calib_snaps = self.train_snaps | self.val_snaps  # labelled region for calibration
        logger.info(
            "Temporal split: %d train / %d early-stop / %d eval snapshots.",
            len(self.train_snaps), len(self.val_snaps), len(self.eval_snaps),
        )

    # --- training -----------------------------------------------------------
    def fit(self):
        try:
            return self._fit_inner()
        except RuntimeError as exc:
            if is_oom_error(exc) and self.device.type == "cuda":
                logger.warning("CUDA OOM during training; shrinking hidden_dim and retrying.")
                empty_cache(self.device)
                self._shrink_and_rebuild()
                return self._fit_inner()
            raise

    def _shrink_and_rebuild(self) -> None:
        m = self.cfg["model"]
        new_hidden = max(8, int(m["hidden_dim"]) // 2)
        logger.warning("hidden_dim %d -> %d (VRAM guard).", int(m["hidden_dim"]), new_hidden)
        m["hidden_dim"] = new_hidden
        self.gnn = TemporalGNN(self.tg.fn, new_hidden, int(m["num_layers"]), str(m["conv"]),
                               float(m["dropout"]), bool(m["temporal"])).to(self.device)
        self.head = NormalcyHead(new_hidden, self.tg.fe, float(m["dropout"])).to(self.device)

    def _fit_inner(self):
        tcfg = self.cfg["train"]
        params = list(self.gnn.parameters()) + list(self.head.parameters())
        opt = torch.optim.Adam(params, lr=float(tcfg["lr"]), weight_decay=float(tcfg["weight_decay"]))
        amp = bool(self.cfg.get("amp", False))
        scaler = torch.amp.GradScaler("cuda", enabled=(amp and self.device.type == "cuda"))
        clip = float(tcfg["grad_clip"])
        patience = int(tcfg["early_stop_patience"])
        # Truncated BPTT window: gradients flow across up to `tbptt` snapshots so
        # the GRU actually learns temporal dependencies (length 1 never trains the
        # recurrence -- an unfair test of C3). Each snapshot is small, so a window
        # of a few is well within 4 GB; the OOM guard shrinks if a big config bites.
        tbptt = max(1, int(tcfg.get("tbptt", 4)))
        offsets = self.tg.type_offsets
        n = self.tg.num_nodes

        best_val = float("inf")
        best_state = None
        bad = 0
        history = []
        for epoch in range(int(tcfg["epochs"])):
            self.gnn.train(); self.head.train()
            state = self.gnn.init_state(n, self.device)
            ep_loss, n_steps = 0.0, 0
            chunk: list[torch.Tensor] = []   # per-snapshot losses in the live TBPTT window
            since = 0                        # snapshots since the last truncation
            for snap in self.tg.snapshots:
                x = snap.node_x.to(self.device)
                ei = snap.edge_index.to(self.device)
                with autocast(self.device, amp):
                    h = self.gnn.encode(x, ei)
                    state = self.gnn.step(h, state)
                    if snap.index in self.train_snaps and snap.num_events > 0:
                        chunk.append(self._snap_loss(state, snap, offsets, n))
                since += 1
                if since >= tbptt:
                    upd = self._apply_update(opt, scaler, params, clip, chunk)
                    if upd is not None:
                        ep_loss += upd; n_steps += 1
                    state = state.detach(); chunk = []; since = 0
            upd = self._apply_update(opt, scaler, params, clip, chunk)  # flush remainder
            if upd is not None:
                ep_loss += upd; n_steps += 1
            val_loss = self._sequence_val_loss(offsets, n, amp)
            history.append({"epoch": epoch, "train_loss": ep_loss / max(1, n_steps), "val_loss": val_loss})
            logger.info("epoch %02d | train %.4f | val %.4f", epoch, ep_loss / max(1, n_steps), val_loss)
            if val_loss < best_val - 1e-4:
                best_val = val_loss
                best_state = (copy.deepcopy(self.gnn.state_dict()), copy.deepcopy(self.head.state_dict()))
                bad = 0
            else:
                bad += 1
                if bad >= patience:
                    logger.info("Early stopping at epoch %d (best val %.4f).", epoch, best_val)
                    break
        if best_state is not None:
            self.gnn.load_state_dict(best_state[0])
            self.head.load_state_dict(best_state[1])
        if self.device.type == "cuda":
            alloc, total = vram_gb(self.device)
            logger.info("Peak VRAM after training: %.3f / %.2f GB.", alloc, total)
        return history

    def _apply_update(self, opt, scaler, params, clip, chunk):
        """One optimizer step over the accumulated TBPTT-window losses. Returns the
        (detached) mean loss for logging, or None if the window had no train events."""
        if not chunk:
            return None
        loss = torch.stack(chunk).mean()
        opt.zero_grad(set_to_none=True)
        scaler.scale(loss).backward()
        scaler.unscale_(opt)
        torch.nn.utils.clip_grad_norm_(params, clip)
        scaler.step(opt)
        scaler.update()
        return float(loss.detach())

    def _snap_loss(self, state, snap, offsets, n):
        """Reconstruction MSE (primary) + weighted auxiliary link BCE."""
        u = snap.ev_user.to(self.device); d = snap.ev_device.to(self.device)
        a = snap.ev_app.to(self.device); r = snap.ev_resource.to(self.device)
        f = snap.ev_feat.to(self.device)
        recon = self.head.reconstruct(state, u, d, a, r)
        loss = F.mse_loss(recon, f)
        if self.link_weight > 0.0:
            pos = self.head.link_logit(state, u, d, a, r, f)
            neg = sample_negatives(snap, offsets, n, self.neg_ratio, self.gen)
            if neg is None:
                loss = loss + self.link_weight * link_bce(pos, None)
            else:
                nu, nd, na, nr, nf = (t.to(self.device) for t in neg)
                neg_logits = self.head.link_logit(state, nu, nd, na, nr, nf)
                loss = loss + self.link_weight * link_bce(pos, neg_logits)
        return loss

    @torch.no_grad()
    def _sequence_val_loss(self, offsets, n, amp):
        self.gnn.eval(); self.head.eval()
        state = self.gnn.init_state(n, self.device)
        total, count = 0.0, 0
        for snap in self.tg.snapshots:
            x = snap.node_x.to(self.device); ei = snap.edge_index.to(self.device)
            with autocast(self.device, amp):
                h = self.gnn.encode(x, ei)
                state = self.gnn.step(h, state)
                if snap.index in self.val_snaps and snap.num_events > 0:
                    total += float(self._snap_loss(state, snap, offsets, n)); count += 1
        return total / max(1, count)

    # --- scoring ------------------------------------------------------------
    @torch.no_grad()
    def score(self, propagate: bool | None = None) -> ScoredEvents:
        if propagate is None:
            propagate = bool(self.cfg["risk"]["propagation"])
        self.gnn.eval(); self.head.eval()
        n = self.tg.num_nodes
        num_events = self.tg.num_events
        recon_err = np.zeros(num_events, dtype=np.float64)
        residual_sq = np.zeros((num_events, self.tg.fe), dtype=np.float32)
        link_prob = np.zeros(num_events, dtype=np.float64)
        ev_snap = np.full(num_events, -1, dtype=np.int64)
        feats_all = np.zeros((num_events, self.tg.fe), dtype=np.float32)
        labels = np.zeros(num_events, dtype=np.int64)

        rcfg = self.cfg["risk"]
        alpha, steps = float(rcfg["propagation_alpha"]), int(rcfg["propagation_steps"])
        node_risk: dict[int, np.ndarray] = {}
        embeddings: dict[int, np.ndarray] = {}
        raw_per_snap: dict[int, tuple] = {}

        state = self.gnn.init_state(n, self.device)
        for snap in self.tg.snapshots:
            x = snap.node_x.to(self.device); ei = snap.edge_index.to(self.device)
            h = self.gnn.encode(x, ei)
            state = self.gnn.step(h, state)
            if snap.num_events == 0:
                continue
            u = snap.ev_user.to(self.device); d = snap.ev_device.to(self.device)
            a = snap.ev_app.to(self.device); r = snap.ev_resource.to(self.device)
            f = snap.ev_feat.to(self.device)
            recon = self.head.reconstruct(state, u, d, a, r)
            res_sq = ((recon - f) ** 2).cpu().numpy()
            err = res_sq.mean(-1)
            lp = torch.sigmoid(self.head.link_logit(state, u, d, a, r, f)).cpu().numpy()
            gidx = snap.ev_global.numpy()
            recon_err[gidx] = err
            residual_sq[gidx] = res_sq
            link_prob[gidx] = lp
            ev_snap[gidx] = snap.index
            feats_all[gidx] = snap.ev_feat.numpy()
            labels[gidx] = snap.ev_label.numpy()
            embeddings[snap.index] = state.detach().cpu().numpy()
            raw_per_snap[snap.index] = (gidx, u.cpu(), d.cpu(), a.cpu(), r.cpu(), snap.edge_index)

        # masks
        train_mask = np.isin(ev_snap, list(self.calib_snaps))
        eval_mask = np.isin(ev_snap, list(self.eval_snaps))

        # normalise reconstruction error by the calibration-region 95th percentile
        # (a fixed, label-free scale from the *training* region -> no eval leakage).
        calib_err = recon_err[train_mask]
        self.recon_scale = float(np.percentile(calib_err, 95)) + 1e-9 if calib_err.size else 1.0
        recon_norm = np.clip(recon_err / self.recon_scale, 0.0, 1.0)
        w_link = self.anomaly_link_weight
        anomaly = (1.0 - w_link) * recon_norm + w_link * (1.0 - link_prob)

        # fused raw risk (normalcy + deviation prior)
        raw_risk = self.risk.raw_risk(anomaly, feats_all)

        # propagation per snapshot
        final_uncal = raw_risk.copy()
        for sidx, (gidx, u, d, a, r, ei) in raw_per_snap.items():
            ev_raw = torch.from_numpy(raw_risk[gidx].astype(np.float32))
            if propagate:
                final, nrisk = propagate_snapshot(ev_raw, u, d, a, r, ei, n, alpha, steps)
                final_uncal[gidx] = final.numpy()
                node_risk[sidx] = nrisk.numpy()
            else:
                node_risk[sidx] = np.zeros(n, dtype=np.float32)

        # calibrate on the labelled training region, apply everywhere
        self.risk.fit_calibration(final_uncal[train_mask], labels[train_mask])
        risk = self.risk.calibrate(final_uncal)

        return ScoredEvents(
            anomaly=anomaly, raw_risk=raw_risk, final_uncalibrated=final_uncal, risk=risk,
            event_snapshot=ev_snap, train_mask=train_mask, eval_mask=eval_mask,
            residual_sq=residual_sq, node_risk=node_risk, embeddings=embeddings,
        )

    # --- persistence --------------------------------------------------------
    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save(
            {
                "gnn": self.gnn.state_dict(),
                "head": self.head.state_dict(),
                "risk": self.risk.state(),
                "recon_scale": self.recon_scale,
                "model_cfg": dict(self.cfg["model"]),
                "fe": self.tg.fe, "fn": self.tg.fn,
                "edge_feature_names": self.tg.edge_feature_names,
            },
            path,
        )
        logger.info("Saved model bundle -> %s", path)

    def load(self, path: str | Path) -> None:
        ckpt = torch.load(path, map_location=self.device, weights_only=False)
        self.gnn.load_state_dict(ckpt["gnn"])
        self.head.load_state_dict(ckpt["head"])
        self.risk = RiskScorer.from_state(ckpt["risk"])
        self.recon_scale = float(ckpt.get("recon_scale", 1.0))
        logger.info("Loaded model bundle <- %s", path)
