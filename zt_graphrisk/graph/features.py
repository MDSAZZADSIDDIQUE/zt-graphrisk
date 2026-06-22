"""Leakage-safe feature engineering.

Two guarantees make these features honest for a forward-looking detector:

1. **No label leakage.** Features are computed only from the non-label columns
   (see ``schema.LABEL_COLUMNS``); ``compute_event_features`` never reads
   ``is_malicious`` / ``attack_type`` / ``attack_id`` / ``attack_onset_ts``.
2. **Causal (no future leakage).** Novelty / recency features use only each
   entity's *prior* history: state is read to build the row's features and
   updated only afterwards. Scaling uses fixed constants (not dataset-global
   statistics), so no information crosses the time boundary.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from zt_graphrisk.data.profiles import Population, haversine_km
from zt_graphrisk.data.schema import AUTH_METHODS, LABEL_COLUMNS
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

# Fixed bounded scales (avoid dataset-global statistics -> no temporal leakage).
_BYTES_SCALE = 20.0       # log1p(5e8) ~ 20
_GEO_SCALE = 20000.0      # km, ~half earth circumference
_INTER_SCALE = 10.0       # log1p(minutes)
_IMPOSSIBLE_KMH = 900.0   # faster than a commercial jet => impossible travel
_OFFHOURS = (7, 19)       # local business-hours band
_PRIV = {"low": 0.0, "med": 0.5, "high": 1.0}

EDGE_FEATURE_NAMES = [
    *(f"auth_{m}" for m in AUTH_METHODS),  # 5
    "result_fail",
    "log_bytes",
    "hour_sin",
    "hour_cos",
    "is_offhours",
    "geo_dist_prev",
    "impossible_travel",
    "geo_dist_home",
    "new_device_for_user",
    "new_geo_for_user",
    "new_app_for_device",
    "session_reuse",
    "new_resource_for_user",
    "inter_event_time",
    "privilege",
]


def _hour_of_day(ts: pd.Timestamp) -> float:
    return ts.hour + ts.minute / 60.0


def compute_event_features(df: pd.DataFrame, population: Population) -> np.ndarray:
    """Return a causal, leakage-safe feature matrix ``[n_events, len(EDGE_FEATURE_NAMES)]``.

    ``df`` must be time-sorted (the generator guarantees this). Row *i* of the
    output aligns with row *i* of ``df``.
    """
    # Hard guard: none of the label columns may be consulted below.
    assert all(c not in EDGE_FEATURE_NAMES for c in LABEL_COLUMNS)

    if not df["timestamp"].is_monotonic_increasing:
        df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)

    auth_idx = {m: i for i, m in enumerate(AUTH_METHODS)}
    n = len(df)
    fe = len(EDGE_FEATURE_NAMES)
    feats = np.zeros((n, fe), dtype=np.float32)

    # causal state -----------------------------------------------------------
    user_devices: dict[str, set] = {}
    user_cities: dict[str, set] = {}
    user_resources: dict[str, set] = {}
    device_apps: dict[str, set] = {}
    session_first_device: dict[str, str] = {}
    user_last: dict[str, tuple] = {}  # user -> (ts, lat, lon)

    cols = df[
        [
            "timestamp", "user_id", "device_id", "app_id", "resource_id",
            "city", "lat", "lon", "auth_method", "result",
            "bytes_transferred", "session_id", "privilege_level",
        ]
    ].itertuples(index=False, name="Ev")

    for i, ev in enumerate(cols):
        u, dev, app, res = ev.user_id, ev.device_id, ev.app_id, ev.resource_id
        ts = ev.timestamp
        lat, lon = float(ev.lat), float(ev.lon)

        row = feats[i]
        # auth one-hot + result
        row[auth_idx.get(ev.auth_method, 0)] = 1.0
        row[5] = 1.0 if ev.result == "fail" else 0.0
        # bytes
        row[6] = float(np.clip(np.log1p(float(ev.bytes_transferred)) / _BYTES_SCALE, 0, 1))
        # hour cyclical + off-hours
        h = _hour_of_day(ts)
        row[7] = float(np.sin(2 * np.pi * h / 24.0))
        row[8] = float(np.cos(2 * np.pi * h / 24.0))
        row[9] = 0.0 if _OFFHOURS[0] <= h < _OFFHOURS[1] else 1.0

        # geo vs previous event for this user (impossible travel)
        prev = user_last.get(u)
        if prev is not None:
            dist = haversine_km(prev[1], prev[2], lat, lon)
            dt_h = max((ts - prev[0]).total_seconds() / 3600.0, 1e-3)
            row[10] = float(np.clip(dist / _GEO_SCALE, 0, 1))
            row[11] = 1.0 if (dist / dt_h) > _IMPOSSIBLE_KMH and dist > 50 else 0.0
            row[18] = float(np.clip(np.log1p(dt_h * 60.0) / _INTER_SCALE, 0, 1))
        else:
            row[18] = 1.0  # first-ever event: max inter-event token

        # geo vs home
        prof = population.user(u) if u in population._user_index else None
        if prof is not None:
            dhome = haversine_km(prof.home_lat, prof.home_lon, lat, lon)
            row[12] = float(np.clip(dhome / _GEO_SCALE, 0, 1))

        # novelty flags (causal: state reflects strictly-prior events)
        row[13] = 0.0 if dev in user_devices.get(u, ()) else 1.0
        row[14] = 0.0 if ev.city in user_cities.get(u, ()) else 1.0
        row[15] = 0.0 if app in device_apps.get(dev, ()) else 1.0
        first_dev = session_first_device.get(ev.session_id)
        row[16] = 1.0 if (first_dev is not None and first_dev != dev) else 0.0
        row[17] = 0.0 if res in user_resources.get(u, ()) else 1.0
        row[19] = _PRIV.get(ev.privilege_level, 0.0)

        # --- update state AFTER feature computation (keeps it causal) -------
        user_devices.setdefault(u, set()).add(dev)
        user_cities.setdefault(u, set()).add(ev.city)
        user_resources.setdefault(u, set()).add(res)
        device_apps.setdefault(dev, set()).add(app)
        session_first_device.setdefault(ev.session_id, dev)
        user_last[u] = (ts, lat, lon)

    logger.info("Computed %d-dim causal edge features for %d events.", fe, n)
    return feats
