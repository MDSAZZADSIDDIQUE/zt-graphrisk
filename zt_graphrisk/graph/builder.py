"""Build a temporal identity graph (sequence of snapshots) from an event log.

Design choices (documented for the paper):
  * **Homogeneous graph with node-type features.** Nodes are User/Device/App/
    Resource sharing one index space; a 4-way one-hot encodes type. This is
    simpler than a HeteroData model and keeps everything in plain tensors, so
    the build has no torch_geometric dependency (see README "Temporal GNN").
  * **Fixed node set, varying edges.** Every snapshot spans the full node set so
    the GRU hidden state lines up across time; only edges/features change.
  * **One snapshot at a time.** Snapshots are built as CPU tensors; the trainer
    moves only the current snapshot to the GPU (4 GB-friendly).
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
import torch

from zt_graphrisk.data.profiles import Population
from zt_graphrisk.graph.features import EDGE_FEATURE_NAMES, compute_event_features
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

NODE_FEATURE_NAMES = [
    "is_user", "is_device", "is_app", "is_resource",
    "win_events", "win_partners", "win_fail_ratio", "win_log_bytes",
    "win_offhours_frac", "win_new_partner_frac", "hist_activity",
    "user_geo_home", "user_new_geo_frac", "user_new_device_frac",
]
# relation ids for the four access edge types
REL_USER_DEVICE, REL_DEVICE_APP, REL_APP_RESOURCE, REL_USER_RESOURCE = 0, 1, 2, 3


@dataclass
class Snapshot:
    index: int
    start: pd.Timestamp
    end: pd.Timestamp
    node_x: torch.Tensor      # [N, Fn] float32
    edge_index: torch.Tensor  # [2, E] long
    edge_type: torch.Tensor   # [E] long
    # per-event scoring units (each access event is one prediction target)
    ev_user: torch.Tensor     # [M] long node idx
    ev_device: torch.Tensor   # [M] long
    ev_app: torch.Tensor      # [M] long
    ev_resource: torch.Tensor # [M] long
    ev_feat: torch.Tensor     # [M, Fe] float32 (leakage-safe edge features)
    ev_label: torch.Tensor    # [M] long  (is_malicious -- EVAL ONLY, never an input)
    ev_global: torch.Tensor   # [M] long  (row index into the source DataFrame)

    @property
    def num_events(self) -> int:
        return int(self.ev_user.shape[0])


@dataclass
class TemporalGraph:
    num_nodes: int
    node_type: torch.Tensor          # [N] long (0..3)
    node_ids: list[str]              # global entity id per node idx
    snapshots: list[Snapshot]
    edge_feature_names: list[str]
    node_feature_names: list[str]
    type_offsets: dict[str, int]
    num_events: int

    @property
    def fe(self) -> int:
        return len(self.edge_feature_names)

    @property
    def fn(self) -> int:
        return len(self.node_feature_names)


def _node_maps(population: Population):
    users = population.user_ids
    devices = population.device_ids
    apps = population.app_ids
    resources = population.resource_ids
    off_d = len(users)
    off_a = off_d + len(devices)
    off_r = off_a + len(apps)
    n = off_r + len(resources)

    idx: dict[str, int] = {}
    idx.update({u: i for i, u in enumerate(users)})
    idx.update({d: off_d + i for i, d in enumerate(devices)})
    idx.update({a: off_a + i for i, a in enumerate(apps)})
    idx.update({r: off_r + i for i, r in enumerate(resources)})

    node_type = np.zeros(n, dtype=np.int64)
    node_type[off_d:off_a] = 1
    node_type[off_a:off_r] = 2
    node_type[off_r:] = 3
    node_ids = list(users) + list(devices) + list(apps) + list(resources)
    offsets = {"user": 0, "device": off_d, "app": off_a, "resource": off_r}
    return idx, node_type, node_ids, n, offsets


def build_temporal_graph(
    df: pd.DataFrame, population: Population, cfg, event_features: np.ndarray | None = None
) -> TemporalGraph:
    """Construct the snapshot sequence + per-event scoring units."""
    if not df["timestamp"].is_monotonic_increasing:
        df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)

    idx, node_type, node_ids, n_nodes, offsets = _node_maps(population)
    if event_features is None:
        event_features = compute_event_features(df, population)
    feats = np.asarray(event_features, dtype=np.float32)

    # per-event global node indices
    u_arr = df["user_id"].map(idx).to_numpy()
    d_arr = df["device_id"].map(idx).to_numpy()
    a_arr = df["app_id"].map(idx).to_numpy()
    r_arr = df["resource_id"].map(idx).to_numpy()
    labels = df["is_malicious"].to_numpy().astype(np.int64)

    # window assignment aligned to the configured start
    t0 = pd.Timestamp(cfg["data"]["start_ts"]).normalize()
    win_h = float(cfg["data"]["window_hours"])
    secs = (df["timestamp"] - t0).dt.total_seconds().to_numpy()
    sid = np.floor(secs / (win_h * 3600.0)).astype(np.int64)
    sid = sid - sid.min()  # 0-based

    add_reverse = bool(cfg["graph"]["add_reverse_edges"])
    eff_ur = bool(cfg["graph"]["effective_user_resource_edge"])

    # per-event scalars reused for node aggregation (indices match features.py)
    f_fail, f_bytes, f_off = feats[:, 5], feats[:, 6], feats[:, 9]
    f_geohome, f_newdev, f_newgeo = feats[:, 12], feats[:, 13], feats[:, 14]

    # causal cross-snapshot state
    hist_count = np.zeros(n_nodes, dtype=np.float64)
    partners_hist: dict[int, set] = {}

    snapshots: list[Snapshot] = []
    unique_sids = np.unique(sid)
    for s in unique_sids:
        rows = np.where(sid == s)[0]
        if rows.size == 0:
            continue
        node_x = _node_features(
            rows, n_nodes, node_type, u_arr, d_arr, a_arr, r_arr,
            f_fail, f_bytes, f_off, f_geohome, f_newdev, f_newgeo,
            hist_count, partners_hist, eff_ur,
        )
        edge_index, edge_type = _snapshot_edges(
            rows, u_arr, d_arr, a_arr, r_arr, eff_ur, add_reverse
        )
        start = t0 + pd.Timedelta(hours=win_h * int(s))
        snap = Snapshot(
            index=int(s),
            start=start,
            end=start + pd.Timedelta(hours=win_h),
            node_x=torch.from_numpy(node_x),
            edge_index=torch.from_numpy(edge_index),
            edge_type=torch.from_numpy(edge_type),
            ev_user=torch.from_numpy(u_arr[rows].astype(np.int64)),
            ev_device=torch.from_numpy(d_arr[rows].astype(np.int64)),
            ev_app=torch.from_numpy(a_arr[rows].astype(np.int64)),
            ev_resource=torch.from_numpy(r_arr[rows].astype(np.int64)),
            ev_feat=torch.from_numpy(feats[rows]),
            ev_label=torch.from_numpy(labels[rows]),
            ev_global=torch.from_numpy(rows.astype(np.int64)),
        )
        snapshots.append(snap)

    logger.info(
        "Built temporal graph: %d nodes, %d snapshots (window=%sh), %d scoring events.",
        n_nodes, len(snapshots), win_h, len(df),
    )
    return TemporalGraph(
        num_nodes=n_nodes,
        node_type=torch.from_numpy(node_type),
        node_ids=node_ids,
        snapshots=snapshots,
        edge_feature_names=list(EDGE_FEATURE_NAMES),
        node_feature_names=NODE_FEATURE_NAMES,
        type_offsets=offsets,
        num_events=len(df),
    )


def _snapshot_edges(rows, u_arr, d_arr, a_arr, r_arr, eff_ur, add_reverse):
    """Deduplicated typed edges for message passing within one window."""
    edge_map: dict[tuple[int, int], int] = {}

    def add(src, dst, rel):
        key = (int(src), int(dst))
        if key not in edge_map:
            edge_map[key] = rel

    for i in rows:
        add(u_arr[i], d_arr[i], REL_USER_DEVICE)
        add(d_arr[i], a_arr[i], REL_DEVICE_APP)
        add(a_arr[i], r_arr[i], REL_APP_RESOURCE)
        if eff_ur:
            add(u_arr[i], r_arr[i], REL_USER_RESOURCE)

    if not edge_map:
        return np.zeros((2, 0), dtype=np.int64), np.zeros((0,), dtype=np.int64)

    src_list, dst_list, type_list = [], [], []
    for (s, d), rel in edge_map.items():
        src_list.append(s)
        dst_list.append(d)
        type_list.append(rel)
        if add_reverse:
            src_list.append(d)
            dst_list.append(s)
            type_list.append(rel)

    edge_index = np.asarray([src_list, dst_list], dtype=np.int64)
    edge_type = np.asarray(type_list, dtype=np.int64)
    return edge_index, edge_type


def _node_features(
    rows, n_nodes, node_type, u_arr, d_arr, a_arr, r_arr,
    f_fail, f_bytes, f_off, f_geohome, f_newdev, f_newgeo,
    hist_count, partners_hist, eff_ur,
):
    fn = len(NODE_FEATURE_NAMES)
    x = np.zeros((n_nodes, fn), dtype=np.float32)
    # type one-hot (cols 0..3)
    x[np.arange(n_nodes), node_type] = 1.0

    u = u_arr[rows]; d = d_arr[rows]; a = a_arr[rows]; r = r_arr[rows]
    fail = f_fail[rows]; byts = f_bytes[rows]; off = f_off[rows]
    geoh = f_geohome[rows]; ndev = f_newdev[rows]; ngeo = f_newgeo[rows]

    # Each event touches 4 nodes (user, device, app, resource); accumulate the
    # event's scalars onto every endpoint, then divide by per-node event counts.
    counts = np.zeros(n_nodes, dtype=np.float64)
    fail_sum = np.zeros(n_nodes, dtype=np.float64)
    byte_sum = np.zeros(n_nodes, dtype=np.float64)
    off_sum = np.zeros(n_nodes, dtype=np.float64)
    for arr in (u, d, a, r):
        np.add.at(counts, arr, 1.0)
        np.add.at(fail_sum, arr, fail)
        np.add.at(byte_sum, arr, byts)
        np.add.at(off_sum, arr, off)

    active = counts > 0
    x[active, 4] = (np.log1p(counts[active]) / 5.0).astype(np.float32)
    x[active, 6] = (fail_sum[active] / counts[active]).astype(np.float32)
    x[active, 7] = (byte_sum[active] / counts[active]).astype(np.float32)
    x[active, 8] = (off_sum[active] / counts[active]).astype(np.float32)

    # user-only aggregates
    ucounts = np.zeros(n_nodes, dtype=np.float64)
    geoh_sum = np.zeros(n_nodes, dtype=np.float64)
    ndev_sum = np.zeros(n_nodes, dtype=np.float64)
    ngeo_sum = np.zeros(n_nodes, dtype=np.float64)
    np.add.at(ucounts, u, 1.0)
    np.add.at(geoh_sum, u, geoh)
    np.add.at(ndev_sum, u, ndev)
    np.add.at(ngeo_sum, u, ngeo)
    umask = ucounts > 0
    x[umask, 11] = (geoh_sum[umask] / ucounts[umask]).astype(np.float32)
    x[umask, 12] = (ngeo_sum[umask] / ucounts[umask]).astype(np.float32)
    x[umask, 13] = (ndev_sum[umask] / ucounts[umask]).astype(np.float32)

    # partners (window) + novelty vs history
    partners_now: dict[int, set] = {}

    def link(s, t):
        partners_now.setdefault(int(s), set()).add(int(t))
        partners_now.setdefault(int(t), set()).add(int(s))

    for i in range(len(u)):
        link(u[i], d[i]); link(d[i], a[i]); link(a[i], r[i])
        if eff_ur:
            link(u[i], r[i])
    for node, pset in partners_now.items():
        hist = partners_hist.get(node, set())
        new = pset - hist
        x[node, 5] = float(np.log1p(len(pset)) / 4.0)
        x[node, 9] = float(len(new) / max(1, len(pset)))

    # hist_activity uses counts BEFORE this window
    nz = hist_count > 0
    x[nz, 10] = (np.log1p(hist_count[nz]) / 8.0).astype(np.float32)

    # --- update cross-snapshot causal state AFTER building features --------
    hist_count += counts
    for node, pset in partners_now.items():
        partners_hist.setdefault(node, set()).update(pset)

    return x
