"""Entity registry + per-entity behavioural profiles for the synthetic generator.

Everything here is the *generative* ground truth (a user's stable "normal
signature"). Feature engineering later re-derives observed proxies from the event
stream; it never reads these objects, so there is no train/eval leakage path.

The behavioural-biometric fields (``cadence_regularity``, ``nav_entropy``,
``typing_speed``) are deliberately abstract, clearly-synthetic proxies -- they
stand in for the kind of continuous-auth signals an IdP/EDR might expose, without
claiming to model real biometrics.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np

# A small fixed world atlas (city, country, lat, lon). Geo anomalies (impossible
# travel) are computed against these coordinates.
CITIES: list[tuple[str, str, float, float]] = [
    ("Seattle", "US", 47.61, -122.33),
    ("San Jose", "US", 37.34, -121.89),
    ("Austin", "US", 30.27, -97.74),
    ("New York", "US", 40.71, -74.01),
    ("Toronto", "CA", 43.65, -79.38),
    ("London", "GB", 51.51, -0.13),
    ("Dublin", "IE", 53.35, -6.26),
    ("Amsterdam", "NL", 52.37, 4.90),
    ("Frankfurt", "DE", 50.11, 8.68),
    ("Bengaluru", "IN", 12.97, 77.59),
    ("Singapore", "SG", 1.35, 103.82),
    ("Sydney", "AU", -33.87, 151.21),
    ("Tokyo", "JP", 35.68, 139.69),
    ("Sao Paulo", "BR", -23.55, -46.63),
    ("Tel Aviv", "IL", 32.08, 34.78),
    ("Warsaw", "PL", 52.23, 21.01),
]

DEPARTMENTS = ["engineering", "finance", "sales", "hr", "it", "legal", "marketing", "support"]
APP_CATEGORIES = ["email", "code", "finance", "hr", "crm", "storage", "admin", "analytics", "vpn"]

PRIV_NUMERIC = {"low": 0, "med": 1, "high": 2}


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in km (scalar)."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlam / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _ip_for_city(rng: np.random.Generator, city_idx: int) -> str:
    """Deterministic-ish, plausible public-looking IP for a city (synthetic)."""
    a = 11 + (city_idx * 7) % 200
    b = 3 + (city_idx * 13) % 240
    c = int(rng.integers(0, 256))
    d = int(rng.integers(1, 255))
    return f"{a}.{b}.{c}.{d}"


@dataclass
class AppProfile:
    app_id: str
    name: str
    category: str
    sensitivity: float  # 0..1


@dataclass
class ResourceProfile:
    resource_id: str
    name: str
    department: str
    sensitivity: str  # low|med|high


@dataclass
class DeviceProfile:
    device_id: str
    owner: str | None      # user_id, or None if shared
    shared: bool
    user_agent: str
    os: str


@dataclass
class UserProfile:
    user_id: str
    department: str
    role: str              # employee|admin|service
    home_devices: list[str]
    home_city_idx: int
    home_ip: str
    login_hour_mean: float
    login_hour_std: float
    in_policy_apps: list[str]
    in_policy_resources: list[str]
    mfa_prob: float
    bytes_mu: float
    bytes_sigma: float
    cadence_mean_min: float
    cadence_regularity: float   # 0..1 (1 = very regular inter-event timing)
    nav_entropy: float          # 0..1 typical spread over resources
    typing_speed: float         # proxy, chars/sec-ish
    base_privilege: str

    @property
    def home_lat(self) -> float:
        return CITIES[self.home_city_idx][2]

    @property
    def home_lon(self) -> float:
        return CITIES[self.home_city_idx][3]


@dataclass
class Population:
    users: list[UserProfile]
    devices: dict[str, DeviceProfile]
    apps: list[AppProfile]
    resources: list[ResourceProfile]
    departments: dict[str, dict]            # name -> {"apps": [...], "resources": [...]}
    shared_devices: list[str] = field(default_factory=list)

    # convenient id views ----------------------------------------------------
    @property
    def user_ids(self) -> list[str]:
        return [u.user_id for u in self.users]

    @property
    def device_ids(self) -> list[str]:
        return list(self.devices.keys())

    @property
    def app_ids(self) -> list[str]:
        return [a.app_id for a in self.apps]

    @property
    def resource_ids(self) -> list[str]:
        return [r.resource_id for r in self.resources]

    def user(self, uid: str) -> UserProfile:
        return self._user_index[uid]

    def app(self, aid: str) -> AppProfile:
        return self._app_index[aid]

    def resource(self, rid: str) -> ResourceProfile:
        return self._res_index[rid]

    def __post_init__(self) -> None:
        self._user_index = {u.user_id: u for u in self.users}
        self._app_index = {a.app_id: a for a in self.apps}
        self._res_index = {r.resource_id: r for r in self.resources}

    def entity_registry(self) -> dict[str, list[str]]:
        return {
            "user": self.user_ids,
            "device": self.device_ids,
            "app": self.app_ids,
            "resource": self.resource_ids,
        }


_OS_AGENTS = [
    ("Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
    ("macOS", "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"),
    ("Linux", "Mozilla/5.0 (X11; Linux x86_64)"),
    ("iOS", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"),
    ("Android", "Mozilla/5.0 (Linux; Android 14)"),
]


def build_population(cfg, rng: np.random.Generator) -> Population:
    """Construct the entity registry and behavioural profiles from config."""
    d = cfg["data"]
    n_users = int(d["users"])
    n_apps = int(d["apps"])
    n_res = int(d["resources"])
    n_dept = min(int(d["departments"]), len(DEPARTMENTS))
    departments = DEPARTMENTS[:n_dept]

    # --- apps ---------------------------------------------------------------
    apps: list[AppProfile] = []
    for i in range(n_apps):
        cat = APP_CATEGORIES[i % len(APP_CATEGORIES)]
        sens = float(np.clip(rng.beta(2, 5) + (0.3 if cat in ("admin", "finance", "hr") else 0.0), 0, 1))
        apps.append(AppProfile(app_id=f"APP{i:02d}", name=f"{cat}-app-{i:02d}", category=cat, sensitivity=sens))

    # --- resources ----------------------------------------------------------
    resources: list[ResourceProfile] = []
    sens_levels = ["low", "med", "high"]
    for i in range(n_res):
        dept = departments[i % n_dept]
        level = sens_levels[int(rng.choice(3, p=[0.5, 0.35, 0.15]))]
        resources.append(ResourceProfile(resource_id=f"RES{i:03d}", name=f"{dept}-res-{i:03d}", department=dept, sensitivity=level))

    # department -> in-policy apps/resources (with deliberate cross-dept overlap)
    dept_map: dict[str, dict] = {}
    for dept in departments:
        d_res = [r.resource_id for r in resources if r.department == dept]
        # each department "owns" a slice of apps + a couple of shared apps
        own_apps = [a.app_id for a in apps if a.category in _dept_app_categories(dept)]
        if not own_apps:
            own_apps = [apps[i].app_id for i in rng.choice(n_apps, size=min(3, n_apps), replace=False)]
        shared_apps = [a.app_id for a in apps if a.category in ("email", "storage", "vpn")]
        dept_map[dept] = {"apps": sorted(set(own_apps) | set(shared_apps)), "resources": d_res}

    # --- users + devices ----------------------------------------------------
    users: list[UserProfile] = []
    devices: dict[str, DeviceProfile] = {}
    dev_counter = 0

    # a pool of shared devices (kiosks / service hosts) reused across users
    n_shared = max(0, int(round(d.get("shared_device_fraction", 0.1) * n_users)))
    shared_ids: list[str] = []
    for _ in range(n_shared):
        did = f"DEV{dev_counter:04d}"
        dev_counter += 1
        os_name, ua = _OS_AGENTS[int(rng.integers(0, len(_OS_AGENTS)))]
        devices[did] = DeviceProfile(device_id=did, owner=None, shared=True, user_agent=ua, os=os_name)
        shared_ids.append(did)

    admin_frac = float(d.get("admin_fraction", 0.07))
    svc_frac = float(d.get("service_account_fraction", 0.04))
    mean_dev = max(1.0, float(d.get("devices_per_user", 1.3)))

    # assign a primary office city per department for geographic clustering
    dept_city = {dept: int(rng.integers(0, len(CITIES))) for dept in departments}

    for i in range(n_users):
        uid = f"USR{i:04d}"
        dept = departments[i % n_dept]
        roll = rng.random()
        if roll < svc_frac:
            role = "service"
        elif roll < svc_frac + admin_frac:
            role = "admin"
        else:
            role = "employee"

        # home city: mostly the department office, sometimes remote
        if rng.random() < 0.8:
            city_idx = dept_city[dept]
        else:
            city_idx = int(rng.integers(0, len(CITIES)))

        # personal devices
        n_dev = max(1, int(rng.poisson(mean_dev - 1) + 1))
        home_devices: list[str] = []
        for _ in range(n_dev):
            did = f"DEV{dev_counter:04d}"
            dev_counter += 1
            os_name, ua = _OS_AGENTS[int(rng.integers(0, len(_OS_AGENTS)))]
            devices[did] = DeviceProfile(device_id=did, owner=uid, shared=False, user_agent=ua, os=os_name)
            home_devices.append(did)
        # service accounts also operate from a shared host
        if role == "service" and shared_ids:
            home_devices.append(str(rng.choice(shared_ids)))

        # role-scoped policy
        d_apps = list(dept_map[dept]["apps"])
        d_res = list(dept_map[dept]["resources"])
        if role == "admin":
            extra_apps = [a.app_id for a in apps if a.category == "admin"]
            d_apps = sorted(set(d_apps) | set(extra_apps))
            # admins can reach high-sensitivity resources across departments
            d_res = sorted(set(d_res) | {r.resource_id for r in resources if r.sensitivity == "high"})
            base_priv = "high"
        elif role == "service":
            base_priv = "med"
        else:
            # employees: drop most high-sensitivity resources from policy
            d_res = [r for r in d_res if not (rng.random() < 0.7 and _res_sens(resources, r) == "high")]
            base_priv = "low"
        if not d_res:
            d_res = [resources[int(rng.integers(0, n_res))].resource_id]

        login_mean = float(np.clip(rng.normal(13.0, 1.5), 8, 18)) if role != "service" else 12.0
        login_std = 2.0 if role != "service" else 6.0

        users.append(
            UserProfile(
                user_id=uid,
                department=dept,
                role=role,
                home_devices=home_devices,
                home_city_idx=city_idx,
                home_ip=_ip_for_city(rng, city_idx),
                login_hour_mean=login_mean,
                login_hour_std=login_std,
                in_policy_apps=d_apps,
                in_policy_resources=d_res,
                mfa_prob=float(np.clip(rng.normal(0.75 if role != "service" else 0.4, 0.15), 0.05, 0.99)),
                bytes_mu=float(rng.normal(10.5, 0.6)),       # lognormal mu
                bytes_sigma=float(np.clip(rng.normal(1.0, 0.2), 0.4, 1.8)),
                cadence_mean_min=float(np.clip(rng.normal(35, 12), 6, 120)),
                cadence_regularity=float(np.clip(rng.beta(4, 2), 0.05, 0.98)),
                nav_entropy=float(np.clip(rng.beta(2, 3), 0.05, 0.95)),
                typing_speed=float(np.clip(rng.normal(4.5, 1.0), 1.5, 9.0)),
                base_privilege=base_priv,
            )
        )

    return Population(
        users=users,
        devices=devices,
        apps=apps,
        resources=resources,
        departments=dept_map,
        shared_devices=shared_ids,
    )


def _dept_app_categories(dept: str) -> set[str]:
    table = {
        "engineering": {"code", "storage", "analytics"},
        "finance": {"finance", "analytics"},
        "sales": {"crm", "email"},
        "hr": {"hr"},
        "it": {"admin", "vpn", "storage"},
        "legal": {"storage", "email"},
        "marketing": {"crm", "analytics"},
        "support": {"crm", "email"},
    }
    return table.get(dept, {"email"})


def _res_sens(resources: list[ResourceProfile], rid: str) -> str:
    for r in resources:
        if r.resource_id == rid:
            return r.sensitivity
    return "low"
