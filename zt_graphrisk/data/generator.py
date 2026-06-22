"""Normal (benign) access-event generation from behavioural profiles.

Produces session-structured activity with natural noise: occasional new devices,
travel, off-hours work, out-of-policy resource peeks, and failed-login bursts.
These benign outliers are labelled ``is_malicious=0`` and exist so the detection
problem is not trivially separable.

The public orchestrator :func:`generate_dataset` (normal generation + attack
injection + assembly + validation + optional write) lives in this module.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from zt_graphrisk.data import attacks as attack_mod
from zt_graphrisk.data.profiles import CITIES, Population, build_population
from zt_graphrisk.data.schema import (
    EVENT_COLUMNS,
    PRIVILEGE_LEVELS,
    blank_event_dict,
    validate_events,
)
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

_NONMFA = ["password", "sso", "token", "cert"]
_NONMFA_P = {
    "employee": [0.55, 0.30, 0.10, 0.05],
    "admin": [0.40, 0.25, 0.20, 0.15],
    "service": [0.10, 0.10, 0.45, 0.35],
}

_new_event = blank_event_dict


def _auth_method(role: str, mfa_prob: float, rng: np.random.Generator) -> str:
    if rng.random() < mfa_prob:
        return "mfa"
    return str(rng.choice(_NONMFA, p=_NONMFA_P.get(role, _NONMFA_P["employee"])))


def _bytes(mu: float, sigma: float, rng: np.random.Generator) -> int:
    val = float(np.exp(rng.normal(mu, sigma)))
    return int(np.clip(val, 10, 5e8))


def _pick_resource_app(user, population: Population, rng: np.random.Generator, out_of_policy: bool):
    """Return (app_id, resource_id, privilege_level)."""
    if out_of_policy:
        # benign curiosity: a resource just outside policy (usually low/med sens)
        candidates = [r for r in population.resources if r.resource_id not in set(user.in_policy_resources)]
        res = rng.choice(candidates) if candidates else rng.choice(population.resources)
    else:
        rid = user.in_policy_resources[int(rng.integers(0, len(user.in_policy_resources)))]
        res = population.resource(rid)
    app_id = user.in_policy_apps[int(rng.integers(0, len(user.in_policy_apps)))]
    return app_id, res.resource_id, res.sensitivity


def generate_normal_events(population: Population, cfg, rng: np.random.Generator) -> list[dict]:
    """Generate benign events for the whole population over the configured horizon."""
    d = cfg["data"]
    days = int(d["days"])
    epud = float(d["events_per_user_day"])
    ba_rate = float(d["benign_anomaly_rate"])
    start = pd.Timestamp(d["start_ts"]).normalize()

    events: list[dict] = []
    for user in population.users:
        sess_counter = 0
        for day in range(days):
            n_events = int(rng.poisson(epud))
            if n_events <= 0:
                continue
            # split the day's events across 1-3 sessions
            n_sessions = 1 + int(rng.random() < 0.35) + int(rng.random() < 0.10)
            counts = rng.multinomial(n_events, [1.0 / n_sessions] * n_sessions)

            day_anom = rng.random() < ba_rate  # at most one benign-anomalous session/day
            for sidx, n_in_sess in enumerate(counts):
                if n_in_sess <= 0:
                    continue
                sess_counter += 1
                session_id = f"SES-{user.user_id}-{day:03d}-{sidx}"

                # session-level context (device / geo) ---------------------------
                anom_kind = None
                if day_anom and sidx == 0:
                    anom_kind = rng.choice(["new_device", "travel", "off_hours"])
                    day_anom = False  # consume

                device_id = user.home_devices[int(rng.integers(0, len(user.home_devices)))]
                city_idx = user.home_city_idx
                if anom_kind == "new_device" and population.shared_devices:
                    device_id = str(rng.choice(population.shared_devices))
                elif anom_kind == "travel":
                    city_idx = int(rng.integers(0, len(CITIES)))

                city = CITIES[city_idx]
                ip = user.home_ip if city_idx == user.home_city_idx else _city_ip(rng, city_idx)
                ua = population.devices[device_id].user_agent

                # session start hour
                if anom_kind == "off_hours":
                    hour = float(rng.uniform(1.0, 5.0))
                else:
                    hour = float(np.clip(rng.normal(user.login_hour_mean, user.login_hour_std), 0, 23.99))
                t = start + pd.Timedelta(days=day) + pd.Timedelta(hours=hour)

                for _ in range(int(n_in_sess)):
                    out_of_policy = rng.random() < (ba_rate * 0.8)
                    failed = rng.random() < (0.03 + (ba_rate if anom_kind is None else 0.0))
                    app_id, resource_id, sens = _pick_resource_app(user, population, rng, out_of_policy)
                    ev = _new_event(
                        {
                            "timestamp": t,
                            "user_id": user.user_id,
                            "device_id": device_id,
                            "app_id": app_id,
                            "resource_id": resource_id,
                            "ip": ip,
                            "country": city[1],
                            "city": city[0],
                            "lat": round(city[2] + float(rng.normal(0, 0.02)), 4),
                            "lon": round(city[3] + float(rng.normal(0, 0.02)), 4),
                            "auth_method": _auth_method(user.role, user.mfa_prob, rng),
                            "result": "fail" if failed else "success",
                            "session_id": session_id,
                            "user_agent": ua,
                            "bytes_transferred": _bytes(user.bytes_mu, user.bytes_sigma, rng),
                            "privilege_level": sens if sens in PRIVILEGE_LEVELS else "low",
                        }
                    )
                    events.append(ev)
                    # advance time within session (regularity controls variance)
                    k = user.cadence_regularity * 8 + 1.0
                    gap = float(rng.gamma(k, user.cadence_mean_min / k))
                    t = t + pd.Timedelta(minutes=max(0.5, gap))

    logger.info("Generated %d benign events for %d users.", len(events), len(population.users))
    return events


def _city_ip(rng: np.random.Generator, city_idx: int) -> str:
    a = 11 + (city_idx * 7) % 200
    b = 3 + (city_idx * 13) % 240
    return f"{a}.{b}.{int(rng.integers(0,256))}.{int(rng.integers(1,255))}"


def assemble_frame(events: list[dict]) -> pd.DataFrame:
    """Sort by time, assign sequential event ids, coerce dtypes."""
    df = pd.DataFrame(events, columns=EVENT_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    df["event_id"] = [f"EVT{idx:09d}" for idx in range(len(df))]
    df["bytes_transferred"] = pd.to_numeric(df["bytes_transferred"]).astype("int64")
    df["lat"] = pd.to_numeric(df["lat"]).astype(float)
    df["lon"] = pd.to_numeric(df["lon"]).astype(float)
    df["is_malicious"] = pd.to_numeric(df["is_malicious"]).astype("int64")
    # normalise attack_onset_ts to ISO strings (empty for benign)
    df["attack_onset_ts"] = df["attack_onset_ts"].apply(
        lambda v: "" if v in ("", None) or pd.isna(v) else pd.Timestamp(v).isoformat()
    )
    return df[EVENT_COLUMNS]


def _apply_label_noise_and_missingness(df: pd.DataFrame, cfg, rng: np.random.Generator) -> pd.DataFrame:
    """Optional robustness stressors (default 0). Documented in REPORT/README."""
    d = cfg["data"]
    noise = float(d.get("label_noise_rate", 0.0))
    miss = float(d.get("missingness_rate", 0.0))
    if noise <= 0 and miss <= 0:
        return df
    df = df.copy()
    if noise > 0:
        # add a separate observed-label column so TRUE labels are preserved for eval
        flip = rng.random(len(df)) < noise
        df["observed_is_malicious"] = df["is_malicious"].where(~flip, 1 - df["is_malicious"])
        logger.warning("Applied label noise to %d/%d rows (observed_is_malicious).", int(flip.sum()), len(df))
    if miss > 0:
        for col in ("ip", "city", "country", "user_agent"):
            mask = rng.random(len(df)) < miss
            df.loc[mask, col] = ""
        logger.warning("Applied %.1f%% field missingness to context columns.", miss * 100)
    return df


def generate_dataset(cfg, write: bool = True) -> tuple[pd.DataFrame, Population, dict]:
    """End-to-end synthetic dataset: population -> benign -> attacks -> validated frame.

    Returns ``(events_df, population, attack_registry)``. Writes CSV to
    ``cfg.data_path`` when ``write`` is True.
    """
    from pathlib import Path

    seed = int(cfg["seed"])
    rng = np.random.default_rng(seed)
    population = build_population(cfg, rng)

    benign = generate_normal_events(population, cfg, rng)
    malicious, registry = attack_mod.inject_attacks(benign, population, cfg, rng)
    all_events = benign + malicious

    df = assemble_frame(all_events)
    df = _apply_label_noise_and_missingness(df, cfg, rng)
    validate_events(df, entities=population.entity_registry())

    n_mal = int((df["is_malicious"] == 1).sum())
    logger.info(
        "Dataset: %d events (%d malicious, %.2f%%), %d attack campaigns across %s.",
        len(df), n_mal, 100.0 * n_mal / max(1, len(df)), len(registry["attacks"]),
        sorted({a["attack_type"] for a in registry["attacks"]}),
    )

    if write:
        out = Path(cfg["data_path"])
        out.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(out, index=False)
        logger.info("Wrote events to %s", out)

    return df, population, registry
