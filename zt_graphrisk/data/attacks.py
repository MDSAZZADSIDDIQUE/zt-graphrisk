"""Labeled attack injectors.

Each injector returns ``(events, meta)`` where every event carries
``is_malicious=1``, the campaign ``attack_id``, ``attack_type``, and a shared
``attack_onset_ts`` (the earliest event time of the campaign). Attacker-controlled
devices are registered in the population so referential integrity holds.

Attack families (see README / research claims C1-C2):
  * ato          - new device + impossible-travel geo, then out-of-profile grabs
  * token_theft  - a valid session_id reused from a different device/IP (intra-session impossible travel)
  * insider      - slow privilege creep / data hoarding (low per-event signal, anomalous in aggregate)
  * lateral      - a service principal hops app->resource->app across departments (multi-hop path)
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from zt_graphrisk.data.profiles import CITIES, Population, haversine_km
from zt_graphrisk.data.schema import blank_event_dict
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)

_ATTACKER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) AnonClient/1.0"


# --- shared helpers ---------------------------------------------------------
def _far_city_idx(home_idx: int) -> int:
    hlat, hlon = CITIES[home_idx][2], CITIES[home_idx][3]
    dists = [haversine_km(hlat, hlon, c[2], c[3]) for c in CITIES]
    return int(np.argmax(dists))


def _attacker_device(population: Population, rng: np.random.Generator, tag: str) -> str:
    did = f"DEV-ATK-{tag}-{int(rng.integers(0, 1_000_000)):06d}"
    from zt_graphrisk.data.profiles import DeviceProfile

    population.devices[did] = DeviceProfile(
        device_id=did, owner=None, shared=False, user_agent=_ATTACKER_UA, os="Linux"
    )
    return did


def _city_ip(rng: np.random.Generator, city_idx: int) -> str:
    a = 11 + (city_idx * 7) % 200
    b = 3 + (city_idx * 13) % 240
    return f"{a}.{b}.{int(rng.integers(0,256))}.{int(rng.integers(1,255))}"


def _finalize(evs: list[dict], atype: str, aid: str) -> list[dict]:
    """Stamp the shared onset (earliest event) onto every event in a campaign."""
    if not evs:
        return evs
    onset = min(pd.Timestamp(e["timestamp"]) for e in evs)
    onset_iso = onset.isoformat()
    for e in evs:
        e["is_malicious"] = 1
        e["attack_type"] = atype
        e["attack_id"] = aid
        e["attack_onset_ts"] = onset_iso
    return evs


def _out_of_policy_resources(u, population: Population, high_only: bool = False):
    pol = set(u.in_policy_resources)
    cands = [r for r in population.resources if r.resource_id not in pol]
    if high_only:
        hi = [r for r in cands if r.sensitivity == "high"]
        if hi:
            return hi
    return cands or list(population.resources)


def _index_sessions(benign: list[dict]) -> dict[str, list[dict]]:
    """First event of every benign session, keyed by user (for token theft)."""
    seen: dict[str, dict] = {}
    for e in benign:
        sid = e["session_id"]
        if sid and sid not in seen:
            seen[sid] = {
                "session_id": sid,
                "user_id": e["user_id"],
                "first_ts": pd.Timestamp(e["timestamp"]),
                "city": e["city"],
                "device_id": e["device_id"],
            }
    by_user: dict[str, list[dict]] = {}
    for s in seen.values():
        by_user.setdefault(s["user_id"], []).append(s)
    return by_user


# --- injectors --------------------------------------------------------------
def _inject_ato(aid, population, cfg, rng, subtlety, sessions_by_user):
    d = cfg["data"]
    days = int(d["days"])
    start = pd.Timestamp(d["start_ts"]).normalize()
    users = [u for u in population.users if u.role in ("employee", "admin")]
    if not users:
        return [], None
    u = users[int(rng.integers(0, len(users)))]

    far = _far_city_idx(u.home_city_idx)
    city = CITIES[far]
    dev = _attacker_device(population, rng, "ato")
    ip = _city_ip(rng, far)
    onset_day = int(rng.integers(max(1, days // 4), days))
    base_hour = float(np.clip(rng.normal(u.login_hour_mean, 1.0), 0, 23))
    t = start + pd.Timedelta(days=onset_day) + pd.Timedelta(hours=base_hour)
    sess = f"SES-ATK-{aid}"

    targets = _out_of_policy_resources(u, population, high_only=True)
    apps = u.in_policy_apps or population.app_ids
    n = int(rng.integers(3, 7))
    evs = []
    for _ in range(n):
        res = targets[int(rng.integers(0, len(targets)))]
        # subtle ATOs occasionally satisfy MFA (stolen token) and use a familiar-looking method
        auth = "mfa" if rng.random() < subtlety * 0.3 else ("token" if rng.random() < 0.5 else "password")
        evs.append(
            blank_event_dict(
                {
                    "timestamp": t,
                    "user_id": u.user_id,
                    "device_id": dev,
                    "app_id": apps[int(rng.integers(0, len(apps)))],
                    "resource_id": res.resource_id,
                    "ip": ip,
                    "country": city[1],
                    "city": city[0],
                    "lat": round(city[2] + float(rng.normal(0, 0.02)), 4),
                    "lon": round(city[3] + float(rng.normal(0, 0.02)), 4),
                    "auth_method": auth,
                    "result": "success" if rng.random() > 0.15 else "fail",
                    "session_id": sess,
                    "user_agent": _ATTACKER_UA,
                    "bytes_transferred": int(np.exp(rng.normal(u.bytes_mu + 1.2, u.bytes_sigma))),
                    "privilege_level": "high",
                }
            )
        )
        t = t + pd.Timedelta(minutes=float(rng.uniform(2, 12)))
    _finalize(evs, "ato", aid)
    return evs, _meta(aid, "ato", u.user_id, evs, extra={"new_device": dev, "geo": city[0]})


def _inject_token_theft(aid, population, cfg, rng, subtlety, sessions_by_user):
    eligible = [u for u in population.users if sessions_by_user.get(u.user_id)]
    if not eligible:
        return [], None
    u = eligible[int(rng.integers(0, len(eligible)))]
    sess_list = sessions_by_user[u.user_id]
    s = sess_list[int(rng.integers(0, len(sess_list)))]

    far = _far_city_idx(u.home_city_idx)
    city = CITIES[far]
    dev = _attacker_device(population, rng, "tok")
    ip = _city_ip(rng, far)
    # reuse the SAME session_id from elsewhere, minutes after it began -> impossible travel
    t = s["first_ts"] + pd.Timedelta(minutes=float(rng.uniform(2, 18)))
    apps = u.in_policy_apps or population.app_ids
    targets = _out_of_policy_resources(u, population)
    n = int(rng.integers(2, 6))
    evs = []
    for _ in range(n):
        res = targets[int(rng.integers(0, len(targets)))]
        evs.append(
            blank_event_dict(
                {
                    "timestamp": t,
                    "user_id": u.user_id,
                    "device_id": dev,
                    "app_id": apps[int(rng.integers(0, len(apps)))],
                    "resource_id": res.resource_id,
                    "ip": ip,
                    "country": city[1],
                    "city": city[0],
                    "lat": round(city[2] + float(rng.normal(0, 0.02)), 4),
                    "lon": round(city[3] + float(rng.normal(0, 0.02)), 4),
                    "auth_method": "token",       # stolen bearer token: no fresh MFA
                    "result": "success",
                    "session_id": s["session_id"],  # <-- reused
                    "user_agent": _ATTACKER_UA,
                    "bytes_transferred": int(np.exp(rng.normal(u.bytes_mu + 0.8, u.bytes_sigma))),
                    "privilege_level": "med",
                }
            )
        )
        t = t + pd.Timedelta(minutes=float(rng.uniform(1, 8)))
    _finalize(evs, "token_theft", aid)
    return evs, _meta(aid, "token_theft", u.user_id, evs, extra={"reused_session": s["session_id"]})


def _inject_insider(aid, population, cfg, rng, subtlety, sessions_by_user):
    d = cfg["data"]
    days = int(d["days"])
    start = pd.Timestamp(d["start_ts"]).normalize()
    users = [u for u in population.users if u.role == "employee"]
    if not users:
        return [], None
    u = users[int(rng.integers(0, len(users)))]
    dev = u.home_devices[0]
    city_idx = u.home_city_idx
    city = CITIES[city_idx]
    targets = _out_of_policy_resources(u, population, high_only=True)
    onset_day = int(rng.integers(max(1, days // 3), max(2, days - 1)))

    evs = []
    span = max(1, days - 1 - onset_day)
    for day in range(onset_day, days):
        progress = (day - onset_day) / span
        # slow ramp: 1 grab early, growing to ~4/day (data hoarding)
        k = 1 + int(round(progress * 3))
        hour = float(np.clip(rng.normal(u.login_hour_mean, u.login_hour_std), 0, 23))
        t = start + pd.Timedelta(days=day) + pd.Timedelta(hours=hour)
        for _ in range(k):
            res = targets[int(rng.integers(0, len(targets)))]
            evs.append(
                blank_event_dict(
                    {
                        "timestamp": t,
                        "user_id": u.user_id,
                        "device_id": dev,                       # own device (normal)
                        "app_id": (u.in_policy_apps or population.app_ids)[
                            int(rng.integers(0, len(u.in_policy_apps or population.app_ids)))
                        ],
                        "resource_id": res.resource_id,          # out-of-role (anomalous)
                        "ip": u.home_ip,                         # home network (normal)
                        "country": city[1],
                        "city": city[0],
                        "lat": round(city[2] + float(rng.normal(0, 0.02)), 4),
                        "lon": round(city[3] + float(rng.normal(0, 0.02)), 4),
                        "auth_method": "mfa" if rng.random() < u.mfa_prob else "password",
                        "result": "success",
                        "session_id": f"SES-{u.user_id}-INS-{day:03d}",
                        "user_agent": population.devices[dev].user_agent,
                        # growing exfil volume
                        "bytes_transferred": int(np.exp(rng.normal(u.bytes_mu + 0.5 + progress, u.bytes_sigma))),
                        "privilege_level": "high",
                    }
                )
            )
            t = t + pd.Timedelta(minutes=float(rng.uniform(3, 20)))
    _finalize(evs, "insider", aid)
    return evs, _meta(aid, "insider", u.user_id, evs, extra={"onset_day": onset_day})


def _inject_lateral(aid, population, cfg, rng, subtlety, sessions_by_user):
    d = cfg["data"]
    days = int(d["days"])
    start = pd.Timestamp(d["start_ts"]).normalize()
    svc = [u for u in population.users if u.role == "service"]
    pool = svc or [u for u in population.users if u.role == "admin"] or population.users
    principal = pool[int(rng.integers(0, len(pool)))]
    dev = principal.home_devices[0]
    city_idx = principal.home_city_idx
    city = CITIES[city_idx]

    onset_day = int(rng.integers(max(1, days // 4), days))
    base_hour = float(np.clip(rng.normal(13.0, 3.0), 0, 23))
    t = start + pd.Timedelta(days=onset_day) + pd.Timedelta(hours=base_hour)

    # build a multi-hop chain across DIFFERENT departments (out of profile)
    n_hops = int(rng.integers(4, 7))
    resources = population.resources
    apps = population.apps
    path = []
    evs = []
    for hop in range(n_hops):
        res = resources[int(rng.integers(0, len(resources)))]
        app = apps[int(rng.integers(0, len(apps)))]
        path.append((app.app_id, res.resource_id))
        evs.append(
            blank_event_dict(
                {
                    "timestamp": t,
                    "user_id": principal.user_id,
                    "device_id": dev,
                    "app_id": app.app_id,
                    "resource_id": res.resource_id,
                    "ip": principal.home_ip,
                    "country": city[1],
                    "city": city[0],
                    "lat": round(city[2] + float(rng.normal(0, 0.02)), 4),
                    "lon": round(city[3] + float(rng.normal(0, 0.02)), 4),
                    "auth_method": "token",
                    "result": "success" if rng.random() > 0.1 else "fail",
                    "session_id": f"SES-ATK-{aid}",
                    "user_agent": population.devices[dev].user_agent,
                    "bytes_transferred": int(np.exp(rng.normal(principal.bytes_mu, principal.bytes_sigma))),
                    "privilege_level": "med" if res.sensitivity != "high" else "high",
                }
            )
        )
        # fast traversal (seconds-to-minutes) typical of automated lateral movement
        t = t + pd.Timedelta(minutes=float(rng.uniform(0.5, 5)))
    _finalize(evs, "lateral", aid)
    return evs, _meta(aid, "lateral", principal.user_id, evs, extra={"path": path, "n_hops": n_hops})


def _meta(aid, atype, target, evs, extra=None):
    onset = min(pd.Timestamp(e["timestamp"]) for e in evs)
    meta = {
        "attack_id": aid,
        "attack_type": atype,
        "target_user": target,
        "onset_ts": onset.isoformat(),
        "n_events": len(evs),
    }
    if extra:
        meta.update(extra)
    return meta


_INJECTORS = {
    "ato": _inject_ato,
    "token_theft": _inject_token_theft,
    "insider": _inject_insider,
    "lateral": _inject_lateral,
}


def inject_attacks(benign: list[dict], population: Population, cfg, rng: np.random.Generator):
    """Inject all configured attack campaigns. Returns ``(malicious_events, registry)``.

    To keep per-attack-type metrics meaningful we guarantee a minimum number of
    campaigns per enabled type; the realised malicious-event fraction is logged.
    """
    d = cfg["data"]
    weights = {k: float(v) for k, v in dict(d["attacks"]).items() if float(v) > 0}
    if not weights:
        return [], {"attacks": []}
    total_w = sum(weights.values())
    n_users = len(population.users)
    base = max(1, round(float(d["attack_prevalence"]) * n_users))
    subtlety = float(d.get("attack_subtlety", 0.5))
    min_per_type = int(d.get("min_campaigns_per_type", 3))
    sessions_by_user = _index_sessions(benign)

    malicious: list[dict] = []
    registry = {"attacks": []}
    counter = 0
    for atype, w in weights.items():
        share = w / total_w
        n_campaigns = max(min_per_type, round(base * share))
        made = 0
        for _ in range(n_campaigns):
            counter += 1
            aid = f"{atype.upper()}-{counter:04d}"
            evs, meta = _INJECTORS[atype](aid, population, cfg, rng, subtlety, sessions_by_user)
            if evs and meta:
                malicious.extend(evs)
                registry["attacks"].append(meta)
                made += 1
        logger.debug("Injected %d/%d %s campaigns.", made, n_campaigns, atype)

    registry["n_malicious_events"] = len(malicious)
    logger.info(
        "Injected %d attack campaigns (%d malicious events) across types %s.",
        len(registry["attacks"]), len(malicious), sorted(weights),
    )
    return malicious, registry
