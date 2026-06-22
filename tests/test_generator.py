"""Synthetic generator tests: correct labels, no leakage, reproducibility."""
from __future__ import annotations

import pandas as pd

from zt_graphrisk.data.generator import generate_dataset
from zt_graphrisk.data.schema import LABEL_COLUMNS, validate_events


def test_dataset_validates_and_has_attacks(tiny_cfg):
    df, pop, reg = generate_dataset(tiny_cfg, write=False)
    validate_events(df, entities=pop.entity_registry())
    assert len(df) > 0
    # realistic imbalance: malicious present but a small minority
    frac = (df["is_malicious"] == 1).mean()
    assert 0.0 < frac < 0.25, f"malicious fraction {frac} out of expected band"


def test_all_enabled_attack_types_present(tiny_cfg):
    df, _, reg = generate_dataset(tiny_cfg, write=False)
    enabled = {k for k, v in dict(tiny_cfg["data"]["attacks"]).items() if float(v) > 0}
    present = set(df.loc[df.is_malicious == 1, "attack_type"].unique())
    assert enabled <= present, f"missing attack types: {enabled - present}"


def test_benign_rows_carry_no_attack_metadata(tiny_cfg):
    df, _, _ = generate_dataset(tiny_cfg, write=False)
    benign = df[df.is_malicious == 0]
    assert (benign["attack_type"] == "none").all()
    assert (benign["attack_id"] == "").all()
    assert (benign["attack_onset_ts"] == "").all()


def test_malicious_rows_have_id_and_onset(tiny_cfg):
    df, _, _ = generate_dataset(tiny_cfg, write=False)
    mal = df[df.is_malicious == 1]
    assert (mal["attack_id"].str.len() > 0).all()
    assert (mal["attack_onset_ts"].str.len() > 0).all()
    # onset is the earliest event time of each campaign
    for aid, grp in mal.groupby("attack_id"):
        onset = pd.Timestamp(grp["attack_onset_ts"].iloc[0])
        assert onset <= grp["timestamp"].min() + pd.Timedelta(seconds=1)


def test_no_label_leakage_columns_are_separable(tiny_cfg):
    # The label columns must be exactly the documented set and contain ALL attack info.
    df, _, _ = generate_dataset(tiny_cfg, write=False)
    non_label = [c for c in df.columns if c not in LABEL_COLUMNS]
    # Dropping label columns must leave a frame with no per-row attack signal column.
    assert "attack_type" not in non_label
    assert "is_malicious" not in non_label


def test_reproducible_same_seed_and_varies_with_seed(tiny_cfg):
    df_a, _, _ = generate_dataset(tiny_cfg, write=False)
    df_b, _, _ = generate_dataset(tiny_cfg, write=False)
    pd.testing.assert_frame_equal(df_a, df_b)

    cfg2 = dict(tiny_cfg)
    cfg2["seed"] = tiny_cfg["seed"] + 1
    df_c, _, _ = generate_dataset(cfg2, write=False)
    # different seed -> different number of malicious events or different rows
    assert not df_a.equals(df_c)


def test_attacker_devices_are_registered(tiny_cfg):
    df, pop, _ = generate_dataset(tiny_cfg, write=False)
    used = set(df["device_id"].unique())
    registered = set(pop.device_ids)
    assert used <= registered, f"unregistered devices: {used - registered}"
