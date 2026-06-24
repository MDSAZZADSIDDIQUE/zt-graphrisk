"""Real-data adapter: LANL "Comprehensive, Multi-Source Cyber-Security Events".

Maps the LANL authentication log (``auth.txt.gz``) + red-team ground truth
(``redteam.txt.gz``) onto ZT-GraphRisk's canonical event schema, so the *same*
pipeline (features -> temporal graph -> normalcy -> propagation -> claims) runs
on real lateral-movement data with **no downstream changes**.

Entity mapping (LANL is fundamentally a user / src-host / dst-host relation):

    user_id     <- source user@domain   (the actor)
    device_id   <- source computer       (host the auth originates from)
    resource_id <- destination computer  (host being accessed -- the lateral target)
    app_id      <- logon type            (small vocab; see hub caveat in LANL_SCOPE.md)

The effective ``user -> resource`` edge (user -> dst host) is exactly the edge a
compromised account expands along, so risk propagation diffuses over the real
lateral path. LANL is anonymized auth-only: there is no geolocation, no bytes,
no device fingerprint, so the geo/byte feature block is set neutral and detection
rests on graph structure + novelty + propagation -- an adversarial test of C1/C2.

Labels (``is_malicious`` etc.) come from ``redteam.txt`` and are emitted for
EVALUATION ONLY -- never read as features (same guarantee as the synthetic path).
"""
from __future__ import annotations

import gzip
import hashlib
import re
from pathlib import Path

import pandas as pd

from zt_graphrisk.data.schema import EVENT_COLUMNS, validate_events
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

# A real user account looks like "U123@DOM1"; machine ("C123$@..."), ANONYMOUS
# and SYSTEM accounts are dropped (they dominate volume and carry no red-team).
_USER_RE = re.compile(r"^U\d+@")

# LANL auth_type / logon_type -> in-vocabulary tokens (one-hot buckets; exact
# semantics are unimportant and auth_type is ~55% null in LANL).
_AUTH_MAP = {
    "kerberos": "sso", "ntlm": "password", "negotiate": "sso",
    "mfa": "mfa", "cert": "cert", "certificate": "cert",
}


def _map_auth_method(auth_type: str) -> str:
    return _AUTH_MAP.get(auth_type.strip().lower(), "password")


def _clean_logon(logon_type: str) -> str:
    lt = logon_type.strip()
    return lt if lt and lt != "?" else "Unknown"


def _norm_user(u: str) -> str:
    """Collapse a user's identity across realms so activity forms one node:
    ``U620@DOM1`` and ``U620@C5`` both map to ``U620``."""
    return u.split("@", 1)[0] if "@" in u else u


# --- duck-typed Population (only the members the LANL path actually touches) ---
class _UserStub:
    """Stand-in user profile. LANL has no geo, so 'home' is null-island (0,0)
    and every geo feature collapses to 0 -- by design."""
    __slots__ = ()
    home_lat = 0.0
    home_lon = 0.0


_USER_STUB = _UserStub()


class LanlPopulation:
    """Minimal Population implementing exactly what ``features.py`` /
    ``builder.py`` / ``report.py`` read: the four id views, ``user(uid)`` with
    ``home_lat``/``home_lon``, ``_user_index`` membership, and
    ``entity_registry()``."""

    def __init__(self, users, devices, apps, resources):
        self._user_ids = list(users)
        self._device_ids = list(devices)
        self._app_ids = list(apps)
        self._resource_ids = list(resources)
        self._user_index = {u: _USER_STUB for u in self._user_ids}

    @property
    def user_ids(self) -> list[str]:
        return self._user_ids

    @property
    def device_ids(self) -> list[str]:
        return self._device_ids

    @property
    def app_ids(self) -> list[str]:
        return self._app_ids

    @property
    def resource_ids(self) -> list[str]:
        return self._resource_ids

    def user(self, uid: str):
        return self._user_index[uid]

    def entity_registry(self) -> dict[str, list[str]]:
        return {
            "user": self._user_ids,
            "device": self._device_ids,
            "app": self._app_ids,
            "resource": self._resource_ids,
        }


def _load_redteam(path: Path) -> tuple[set[tuple[int, str, str, str]], dict[str, int]]:
    """Return (set of (time,user,src,dst) red-team tuples, first-onset per user)."""
    events: set[tuple[int, str, str, str]] = set()
    onset: dict[str, int] = {}
    with gzip.open(path, "rt") as f:
        for line in f:
            parts = line.rstrip("\n").split(",")
            if len(parts) != 4:
                continue
            t, user, src, dst = int(parts[0]), _norm_user(parts[1]), parts[2], parts[3]
            events.add((t, user, src, dst))
            onset[user] = min(onset.get(user, t), t)
    logger.info("Loaded %d red-team events (%d compromised users) from %s.",
                len(events), len(onset), path.name)
    return events, onset


def _keep_background_user(user: str, per_mille: int) -> bool:
    """Deterministic, seed-free hash sample so subsets are reproducible."""
    if per_mille <= 0:
        return False
    h = int(hashlib.md5(user.encode("utf-8")).hexdigest(), 16)
    return (h % 1000) < per_mille


def load_lanl_dataset(cfg, write: bool = True) -> tuple[pd.DataFrame, LanlPopulation]:
    """Stream a time-windowed, entity-sampled subset of LANL auth into the
    canonical schema and return ``(events_df, LanlPopulation)``.

    Config keys (under ``cfg['data']``): ``auth_path``, ``redteam_path``,
    ``window_start_sec``, ``window_end_sec``, ``user_sample_per_mille``,
    ``logon_only`` (default True). ``start_ts`` anchors LANL second 0.
    """
    d = cfg["data"]
    auth_path = Path(d["auth_path"])
    redteam_path = Path(d["redteam_path"])
    t_lo = int(d["window_start_sec"])
    t_hi = int(d["window_end_sec"])
    per_mille = int(d.get("user_sample_per_mille", 5))
    logon_only = bool(d.get("logon_only", True))
    cross_host_only = bool(d.get("cross_host_only", True))
    anchor = pd.Timestamp(d["start_ts"])
    data_path = Path(cfg["data_path"])

    # cache: reuse a previously built subset unless asked to rebuild
    if not bool(d.get("rebuild", True)) and data_path.exists():
        logger.info("Reusing cached LANL subset at %s", data_path)
        df = pd.read_csv(data_path, dtype=str, keep_default_na=False)
        return _finalize(df, anchor)

    redteam, onset = _load_redteam(redteam_path)
    redteam_users = set(onset)

    rows: list[dict] = []
    seen = kept = mal = 0
    with gzip.open(auth_path, "rt") as f:
        for line in f:
            # auth.txt is time-sorted: skip until window, stop after it.
            c = line.find(",")
            if c < 0:
                continue
            t = int(line[:c])
            if t < t_lo:
                continue
            if t >= t_hi:
                break
            seen += 1
            parts = line.rstrip("\n").split(",")
            if len(parts) != 9:
                continue
            (_, src_user, _dst_user, src_c, dst_c,
             auth_type, logon_type, orientation, result) = parts
            user = _norm_user(src_user)   # collapse U###@DOM1 / U###@host -> U###

            is_rt = (t, user, src_c, dst_c) in redteam
            # filter: always keep red-team; else real user accounts, successful
            # LogOn, sampled. Keeps the subset tractable + reproducible.
            if not is_rt:
                if not _USER_RE.match(src_user):
                    continue
                # lateral movement is cross-host by definition; dropping local
                # (src==dst) logons removes the bulk of benign noise and every
                # red-team event survives (they are all cross-host).
                if cross_host_only and src_c == dst_c:
                    continue
                if logon_only and orientation != "LogOn":
                    continue
                if result != "Success":
                    continue
                if user not in redteam_users and not _keep_background_user(user, per_mille):
                    continue

            kept += 1
            label = {}
            if is_rt:
                mal += 1
                label = {
                    "is_malicious": 1, "attack_type": "lateral",
                    "attack_id": f"RT-{user}",
                    "attack_onset_ts": str(anchor + pd.to_timedelta(onset[user], "s")),
                }
            rows.append({
                "event_id": f"L{kept:08d}",
                "timestamp": anchor + pd.to_timedelta(t, "s"),
                "user_id": user,
                "device_id": src_c,
                "app_id": _clean_logon(logon_type),
                "resource_id": dst_c,
                "ip": "NA", "country": "NA", "city": "NA",
                "lat": 0.0, "lon": 0.0,
                "auth_method": _map_auth_method(auth_type),
                "result": "success" if result == "Success" else "fail",
                "session_id": f"S{kept:08d}",   # unique -> session_reuse neutral
                "user_agent": "",
                "bytes_transferred": 0,
                "privilege_level": "low",
                "is_malicious": label.get("is_malicious", 0),
                "attack_type": label.get("attack_type", "none"),
                "attack_id": label.get("attack_id", ""),
                "attack_onset_ts": label.get("attack_onset_ts", ""),
            })

    if not rows:
        raise SystemExit(
            f"LANL adapter produced 0 events in window [{t_lo},{t_hi}). "
            "Check window_*_sec and that auth_path points at the real file.")

    df = pd.DataFrame(rows, columns=EVENT_COLUMNS).sort_values(
        "timestamp", kind="mergesort").reset_index(drop=True)
    logger.info(
        "LANL subset: scanned %d in-window rows -> kept %d events (%d malicious, "
        "%.3f%%), %d users, %d src-hosts, %d dst-hosts.",
        seen, len(df), mal, 100.0 * mal / max(1, len(df)),
        df["user_id"].nunique(), df["device_id"].nunique(), df["resource_id"].nunique())

    pop = _population_from_frame(df)
    validate_events(df, entities=pop.entity_registry())

    if write:
        data_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(data_path, index=False)
        logger.info("Wrote LANL subset to %s", data_path)
    return df, pop


def _population_from_frame(df: pd.DataFrame) -> LanlPopulation:
    return LanlPopulation(
        users=sorted(df["user_id"].unique()),
        devices=sorted(df["device_id"].unique()),
        apps=sorted(df["app_id"].unique()),
        resources=sorted(df["resource_id"].unique()),
    )


def _finalize(df: pd.DataFrame, anchor: pd.Timestamp) -> tuple[pd.DataFrame, LanlPopulation]:
    """Coerce a cache-loaded (all-string) frame back to working dtypes."""
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    for col in ("lat", "lon"):
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
    df["bytes_transferred"] = pd.to_numeric(df["bytes_transferred"], errors="coerce").fillna(0).astype(int)
    df["is_malicious"] = pd.to_numeric(df["is_malicious"], errors="coerce").fillna(0).astype(int)
    df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    pop = _population_from_frame(df)
    validate_events(df, entities=pop.entity_registry())
    return df, pop
