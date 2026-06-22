"""Schema validator tests."""
from __future__ import annotations

import pandas as pd
import pytest

from zt_graphrisk.data.generator import assemble_frame
from zt_graphrisk.data.schema import (
    EVENT_COLUMNS,
    LABEL_COLUMNS,
    SchemaError,
    blank_event_dict,
    validate_events,
)


def _valid_row(**kw) -> dict:
    base = blank_event_dict(
        {
            "timestamp": pd.Timestamp("2026-01-05T09:00:00"),
            "user_id": "USR0000",
            "device_id": "DEV0000",
            "app_id": "APP00",
            "resource_id": "RES000",
            "ip": "11.3.4.5",
            "country": "US",
            "city": "Seattle",
            "lat": 47.6,
            "lon": -122.3,
            "auth_method": "mfa",
            "result": "success",
            "session_id": "SES-1",
            "user_agent": "UA",
            "bytes_transferred": 1000,
            "privilege_level": "low",
        }
    )
    base.update(kw)
    return base


def _frame(rows: list[dict]) -> pd.DataFrame:
    return assemble_frame(rows)


def test_valid_frame_passes():
    df = _frame([_valid_row(), _valid_row(result="fail")])
    validate_events(df)  # should not raise


def test_label_columns_are_canonical():
    assert set(LABEL_COLUMNS) <= set(EVENT_COLUMNS)


def test_missing_column_raises():
    df = _frame([_valid_row()]).drop(columns=["auth_method"])
    with pytest.raises(SchemaError, match="Missing columns"):
        validate_events(df)


def test_bad_auth_method_raises():
    df = _frame([_valid_row(auth_method="thumbprint")])
    with pytest.raises(SchemaError, match="auth_method"):
        validate_events(df)


def test_benign_with_attack_type_raises():
    df = _frame([_valid_row(is_malicious=0, attack_type="ato")])
    with pytest.raises(SchemaError, match="Benign rows"):
        validate_events(df)


def test_malicious_without_attack_type_raises():
    df = _frame([_valid_row(is_malicious=1, attack_type="none", attack_id="X", attack_onset_ts="2026-01-05T09:00:00")])
    with pytest.raises(SchemaError, match="non-'none'"):
        validate_events(df)


def test_lat_out_of_range_raises():
    df = _frame([_valid_row(lat=123.0)])
    with pytest.raises(SchemaError, match="lat out of range"):
        validate_events(df)


def test_negative_bytes_raises():
    df = _frame([_valid_row(bytes_transferred=-5)])
    with pytest.raises(SchemaError, match="bytes_transferred"):
        validate_events(df)


def test_referential_integrity_raises_on_unknown_id():
    df = _frame([_valid_row(user_id="GHOST")])
    entities = {"user": ["USR0000"], "device": ["DEV0000"], "app": ["APP00"], "resource": ["RES000"]}
    with pytest.raises(SchemaError, match="Referential integrity"):
        validate_events(df, entities=entities)
