"""LANL adapter tests on tiny synthetic fixtures (no real download needed).

Covers: schema validity, entity mapping, red-team labelling + filter bypass,
window/early-break, vocab mapping, determinism, the cache round-trip, and the
project's core guarantee -- labels never leak into features.
"""
from __future__ import annotations

import gzip

import numpy as np
import pandas as pd

from zt_graphrisk.data.lanl import load_lanl_dataset
from zt_graphrisk.data.schema import AUTH_METHODS, RESULTS, validate_events
from zt_graphrisk.graph.features import compute_event_features

# time-sorted auth fixture (the adapter relies on ascending time for early-break)
_AUTH = [
    "5,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",      # before window -> skip
    "20,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",     # kept benign
    "25,C9$@DOM1,C9$@DOM1,C9,C9,?,Network,LogOn,Success",          # machine acct -> drop
    "30,U2@DOM1,U2@DOM1,C3,C4,NTLM,Network,LogOn,Success",         # kept benign
    "35,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOff,Success",    # LogOff -> drop
    "40,U2@DOM1,U2@DOM1,C3,C5,Kerberos,Interactive,LogOn,Fail",    # Fail -> drop
    "50,U3@DOM1,U3@DOM1,C6,C7,Kerberos,Network,LogOn,Fail",        # RED TEAM (Fail) -> kept via bypass
    "60,ANONYMOUS LOGON@C8,ANONYMOUS LOGON@C8,C8,C8,?,Network,LogOn,Success",  # anon -> drop
    "95,U2@DOM1,U2@DOM1,C3,C4,Kerberos,Network,LogOn,Success",     # kept benign
    "150,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",    # after window -> break
]
_REDTEAM = ["50,U3@DOM1,C6,C7"]


def _write_gz(path, lines):
    with gzip.open(path, "wt") as f:
        f.write("\n".join(lines) + "\n")


def _cfg(tmp_path, **over):
    auth = tmp_path / "auth.txt.gz"
    rt = tmp_path / "redteam.txt.gz"
    _write_gz(auth, _AUTH)
    _write_gz(rt, _REDTEAM)
    data = {
        "source": "lanl", "auth_path": str(auth), "redteam_path": str(rt),
        "window_start_sec": 10, "window_end_sec": 100,
        "user_sample_per_mille": 1000, "logon_only": True, "rebuild": True,
        "start_ts": "2012-01-01T00:00:00", "window_hours": 6,
    }
    data.update(over)
    return {"data_path": str(tmp_path / "out.csv"), "data": data}


def test_window_filter_and_labels(tmp_path):
    df, pop = load_lanl_dataset(_cfg(tmp_path), write=True)
    # 4 kept: U1@20, U2@30, U3@50 (red team), U2@95. t=5/150 out of window; the
    # rest dropped by machine/logoff/fail/anon filters.
    assert len(df) == 4
    assert int(df["is_malicious"].sum()) == 1
    assert df["timestamp"].is_monotonic_increasing

    mal = df[df["is_malicious"] == 1].iloc[0]
    assert (mal["user_id"], mal["device_id"], mal["resource_id"]) == ("U3", "C6", "C7")
    assert mal["attack_type"] == "lateral"
    assert mal["attack_id"] == "RT-U3"
    assert str(mal["attack_onset_ts"])  # non-empty onset
    assert all("@" not in u for u in df["user_id"])   # user ids normalized (U###@... -> U###)
    # benign rows are clean
    ben = df[df["is_malicious"] == 0]
    assert (ben["attack_type"] == "none").all()
    assert (ben["attack_id"] == "").all()


def test_entity_and_vocab_mapping(tmp_path):
    df, pop = load_lanl_dataset(_cfg(tmp_path), write=False)
    row = df[df["timestamp"] == pd.Timestamp("2012-01-01") + pd.Timedelta(seconds=20)].iloc[0]
    assert row["user_id"] == "U1" and row["device_id"] == "C1" and row["resource_id"] == "C2"
    assert row["app_id"] == "Network"          # app <- logon type
    assert row["auth_method"] == "sso"         # Kerberos -> sso
    assert row["result"] == "success"
    # vocabularies respected for every row
    assert set(df["auth_method"]).issubset(set(AUTH_METHODS))
    assert set(df["result"]).issubset(set(RESULTS))
    # geo/byte block neutral (no geo in LANL)
    assert (df["lat"] == 0.0).all() and (df["lon"] == 0.0).all()
    assert (df["bytes_transferred"] == 0).all()
    # schema validates against the population registry
    validate_events(df, entities=pop.entity_registry())


def test_population_surface(tmp_path):
    _, pop = load_lanl_dataset(_cfg(tmp_path), write=False)
    assert set(pop.user_ids) == {"U1", "U2", "U3"}
    assert "C6" in pop.device_ids and "C7" in pop.resource_ids
    assert "U1" in pop._user_index
    assert pop.user("U1").home_lat == 0.0 and pop.user("U1").home_lon == 0.0


def test_determinism_and_cache(tmp_path):
    df1, _ = load_lanl_dataset(_cfg(tmp_path), write=True)
    # cache round-trip: rebuild=False reloads the CSV and re-coerces dtypes
    df2, _ = load_lanl_dataset(_cfg(tmp_path, rebuild=False), write=False)
    assert len(df1) == len(df2)
    assert int(df1["is_malicious"].sum()) == int(df2["is_malicious"].sum())
    assert pd.api.types.is_datetime64_any_dtype(df2["timestamp"])


def test_labels_never_leak_into_features(tmp_path):
    """Flipping every label must not change the (unsupervised) feature matrix."""
    df, pop = load_lanl_dataset(_cfg(tmp_path), write=False)
    feats_a = compute_event_features(df, pop)
    flipped = df.copy()
    flipped["is_malicious"] = 1 - flipped["is_malicious"]
    flipped["attack_type"] = np.where(flipped["is_malicious"] == 1, "lateral", "none")
    feats_b = compute_event_features(flipped, pop)
    assert np.array_equal(feats_a, feats_b)
