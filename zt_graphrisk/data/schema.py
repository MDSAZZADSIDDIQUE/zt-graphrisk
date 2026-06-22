"""Canonical identity-event schema, vocabularies, and a validator.

One row == one access event. Ground-truth label columns (``is_malicious``,
``attack_type``, ``attack_id``, ``attack_onset_ts``) are emitted for evaluation
ONLY and must never be consumed as model features (see ``LABEL_COLUMNS`` and the
feature whitelist in ``zt_graphrisk.graph.features``).
"""
from __future__ import annotations

from typing import Iterable

import pandas as pd

# --- vocabularies -----------------------------------------------------------
AUTH_METHODS = ("password", "mfa", "sso", "token", "cert")
RESULTS = ("success", "fail")
PRIVILEGE_LEVELS = ("low", "med", "high")
ATTACK_TYPES = ("none", "ato", "token_theft", "insider", "lateral")
NODE_TYPES = ("user", "device", "app", "resource")

# --- columns ----------------------------------------------------------------
EVENT_COLUMNS = [
    "event_id",
    "timestamp",
    "user_id",
    "device_id",
    "app_id",
    "resource_id",
    "ip",
    "country",
    "city",
    "lat",
    "lon",
    "auth_method",
    "result",
    "session_id",
    "user_agent",
    "bytes_transferred",
    "privilege_level",
    # ground-truth labels (evaluation only -- NOT features) --------------------
    "is_malicious",
    "attack_type",
    "attack_id",
    "attack_onset_ts",
]

# Columns the detector must never see as input features.
LABEL_COLUMNS = ("is_malicious", "attack_type", "attack_id", "attack_onset_ts")

# Identifier columns that are also not usable as raw features.
ID_COLUMNS = ("event_id", "session_id")

ENTITY_ID_COLUMNS = {
    "user": "user_id",
    "device": "device_id",
    "app": "app_id",
    "resource": "resource_id",
}


class SchemaError(ValueError):
    """Raised when an event frame violates the canonical schema."""


def empty_events() -> pd.DataFrame:
    """An empty frame with the canonical columns (typed where it matters)."""
    return pd.DataFrame({c: pd.Series(dtype="object") for c in EVENT_COLUMNS})


def blank_event_dict(label: dict | None = None) -> dict:
    """A benign event dict with every schema key present and sane defaults.

    Shared by the generator and attack injectors so the row layout stays in one
    place (and to avoid a generator<->attacks import cycle).
    """
    ev = {c: "" for c in EVENT_COLUMNS}
    ev.update(
        {
            "lat": 0.0,
            "lon": 0.0,
            "bytes_transferred": 0,
            "is_malicious": 0,
            "attack_type": "none",
            "attack_id": "",
            "attack_onset_ts": "",
        }
    )
    if label:
        ev.update(label)
    return ev


def validate_events(df: pd.DataFrame, entities: dict[str, Iterable] | None = None) -> None:
    """Validate schema, types, vocabularies, label consistency, and (optionally)
    referential integrity against an ``entities`` registry.

    Raises :class:`SchemaError` on the first violation found.
    """
    # columns present and ordered
    missing = [c for c in EVENT_COLUMNS if c not in df.columns]
    if missing:
        raise SchemaError(f"Missing columns: {missing}")

    if len(df) == 0:
        return

    # vocabularies
    _check_vocab(df, "auth_method", AUTH_METHODS)
    _check_vocab(df, "result", RESULTS)
    _check_vocab(df, "privilege_level", PRIVILEGE_LEVELS)
    _check_vocab(df, "attack_type", ATTACK_TYPES)

    # is_malicious in {0,1}
    mal = pd.to_numeric(df["is_malicious"], errors="coerce")
    if mal.isna().any() or not mal.isin((0, 1)).all():
        raise SchemaError("is_malicious must be 0 or 1 for every row.")

    # numeric ranges
    lat = pd.to_numeric(df["lat"], errors="coerce")
    lon = pd.to_numeric(df["lon"], errors="coerce")
    if ((lat < -90) | (lat > 90)).any():
        raise SchemaError("lat out of range [-90, 90].")
    if ((lon < -180) | (lon > 180)).any():
        raise SchemaError("lon out of range [-180, 180].")
    bts = pd.to_numeric(df["bytes_transferred"], errors="coerce")
    if (bts < 0).any():
        raise SchemaError("bytes_transferred must be non-negative.")

    # timestamps parseable
    ts = pd.to_datetime(df["timestamp"], errors="coerce", utc=False)
    if ts.isna().any():
        raise SchemaError("timestamp column contains unparseable values.")

    # label consistency: benign <=> attack_type == none
    benign = mal == 0
    if (df.loc[benign, "attack_type"] != "none").any():
        raise SchemaError("Benign rows (is_malicious=0) must have attack_type='none'.")
    if (df.loc[~benign, "attack_type"] == "none").any():
        raise SchemaError("Malicious rows (is_malicious=1) must have a non-'none' attack_type.")
    # malicious rows must carry an attack_id and onset
    mal_rows = df.loc[~benign]
    if (mal_rows["attack_id"].astype(str).str.len() == 0).any():
        raise SchemaError("Malicious rows must have a non-empty attack_id.")
    if mal_rows["attack_onset_ts"].isna().any() or (
        mal_rows["attack_onset_ts"].astype(str).str.len() == 0
    ).any():
        raise SchemaError("Malicious rows must have an attack_onset_ts.")

    # referential integrity
    if entities is not None:
        for ntype, col in ENTITY_ID_COLUMNS.items():
            if ntype not in entities:
                continue
            valid = set(entities[ntype])
            present = set(df[col].dropna().unique())
            unknown = present - valid
            if unknown:
                raise SchemaError(
                    f"Referential integrity: {col} has ids absent from registry: "
                    f"{sorted(unknown)[:5]}..."
                )


def _check_vocab(df: pd.DataFrame, col: str, allowed: tuple[str, ...]) -> None:
    bad = set(df[col].dropna().unique()) - set(allowed)
    if bad:
        raise SchemaError(f"Column {col!r} has values outside {allowed}: {sorted(bad)}")
