# Scope: LANL real-data validation (lateral movement)

**Goal.** Validate the two *robust* claims — **C1 (graph beats user-level)** and
**C2 (propagation helps lateral movement)** — on **real** logs with **real
lateral-movement ground truth**, to remove the paper's single biggest weakness
for a best-paper bid: *synthetic-data-only* evaluation.

**Dataset.** LANL "Comprehensive, Multi-Source Cyber-Security Events" (Kent,
2015), `csr.lanl.gov/data/cyber1/`. 58 days, 1,648,275,307 events, 12,425 users,
17,684 computers (~12 GB compressed). We use **two** of the five files:
`auth.txt.gz` (Windows authentication) and `redteam.txt.gz` (749 labelled
red-team compromise auth events = lateral movement via stolen credentials).

**Why this is the *right* dataset, not a softball.** LANL is anonymized auth
only — no geolocation, no bytes, no device fingerprint. So ~half of our 20
features go inert (see table) and detection rests almost entirely on **graph
structure + novelty + propagation**. LANL is therefore a clean, adversarial test
of *exactly* C1/C2, and a real lateral-movement benchmark (used by Hopper,
USENIX'21, which we already cite).

---

## 1. File formats (verified)

```
auth.txt:    time, src_user@domain, dst_user@domain, src_computer,
             dst_computer, auth_type, logon_type, auth_orientation, success/fail
redteam.txt: time, user@domain, src_computer, dst_computer      (749 rows, 12 dup)
```
`time` = integer seconds from a relative epoch (starts at 1).
**Data-quality caveats:** `auth_type` is null ("?") in **55%** of rows and
`logon_type` in **14%** — the adapter must map "?" to a default vocab value and
must *not* lean on the auth one-hot as a primary signal.

## 2. Schema mapping (LANL → `EVENT_COLUMNS`)

| ZT-GraphRisk column | LANL source | Notes |
|---|---|---|
| `user_id` | `src_user@domain` | the actor; dst_user is a future enrichment |
| `device_id` | `src_computer` | host the auth originates from |
| `resource_id` | `dst_computer` | host being accessed — **the lateral target** |
| `app_id` | `auth_type` (fallback `logon_type`) | small vocab → hub nodes (see risk) |
| `timestamp` | epoch_anchor + `time` seconds | anchor set in `lanl.yaml` |
| `auth_method` | map `{Kerberos→sso, NTLM→password, "?"→password, …}` | must hit vocab `{password,mfa,sso,token,cert}` |
| `result` | `success/fail` → `{success,fail}` | lowercase |
| `is_malicious` | 1 iff `(time,user,src,dst) ∈ redteam` | exact tuple join |
| `attack_type` | `"lateral"` for all red-team rows | only family present |
| `attack_id` | one campaign per compromised user (or per day) | satisfies validator |
| `attack_onset_ts` | first red-team time for that campaign | |
| `ip,country,city` | constants ("NA") | no geo in LANL |
| `lat,lon,bytes_transferred` | `0.0,0.0,0` | inert geo/byte block |
| `privilege_level` | `"low"` (or derive from logon_type) | no privilege field |
| `session_id` | unique per event | → `session_reuse` stays neutral (0) |

**Graph result:** edges `user→device` (U→src), `device→app`, `app→resource`,
and the effective **`user→resource` (U→dst) edge — this is the lateral edge that
risk propagation diffuses along.** A compromised user authenticating to new
hosts lights up `new_resource_for_user` and spreads risk to those hosts and to
other users touching them. Exactly the C2 mechanism, on real data.

## 3. Feature behaviour on LANL (vs `features.py`)

| Fires (carries signal) | Goes inert (≈0, by design) |
|---|---|
| `result_fail`, `hour_sin/cos`, `is_offhours` | `log_bytes` (no bytes) |
| `new_device_for_user` (new src host) | `geo_dist_prev`, `geo_dist_home` |
| **`new_resource_for_user` (new dst host = lateral)** | `impossible_travel`, `new_geo_for_user` |
| `inter_event_time`, auth one-hot (partial, 55% null) | `privilege` |

~10 of 20 features carry signal. State this in the paper as a feature, not a bug.

## 4. Integration points (grounded in current code)

The pipeline only needs a function returning `(df, pop)` with the canonical
schema; everything downstream is reused **unchanged**.

1. **`zt_graphrisk/data/lanl.py`** (new):
   - `stream_filter_auth(gz_path, t_lo, t_hi, keep_entities)` — gzip line stream,
     filter by time window + entity membership (never loads the full file).
   - `load_redteam(gz_path)` — read + dedup the 749 rows into a `set` of tuples.
   - `build_lanl_events(cfg) -> (df, LanlPopulation)` — map fields, join labels,
     group campaigns, vocab-map auth/result, set geo/byte block neutral.
2. **`LanlPopulation` shim** (~20 lines). `features.py` only touches
   `population.user(u).home_lat/home_lon` and `population._user_index`;
   `builder.py` only touches `.user_ids/.device_ids/.app_ids/.resource_ids`.
   Shim returns `home_lat=home_lon=0.0`. **TODO:** grep `population\.` /`pop\.`
   in `eval/report.py` + `eval/explain.py` to confirm the full surface.
3. **`run.py`** — dispatch in `build_inputs()` and the `data` stage on
   `cfg["data"]["source"] ∈ {synthetic, lanl}` (a 3-line branch around the
   `generate_dataset` calls at `run.py:76` and `run.py:143`).
4. **`configs/lanl.yaml`** — `data.source: lanl`, `data.auth_path`,
   `data.redteam_path`, `epoch_anchor`, `window_hours`, subsample params, and the
   entity/event budget. Inherit the rest from `scale_large.yaml`.
5. **`eval/claims.py`** — define the LANL lateral *signature* for C4
   signature-recall as `{new_resource_for_user, new_device_for_user}` (read the
   existing attack→signature map first).

## 5. Subsampling (fit 4 GB + keep positives)

LANL is 1.6 B events — must subsample. Strategy:
1. Take the **red-team time window** `[min(rt_time)−buffer, max(rt_time)+buffer]`.
2. Entity set = all users/computers in red-team rows **∪** a random sample of
   ~300–500 background users (and the computers they touch) for benign volume
   and graph context.
3. Keep all in-window auth among those entities; downsample benign to a target
   **~50k–200k events** (scale_large was 38k / 797 nodes / ~5 min, so this fits).
4. **Temporal split:** ensure red-team events fall on **both** sides of the
   last-40% hold-out boundary — C5 calibration needs training-region positives.
   Tune the window/split so each side has ≥ a handful of positives.

## 6. Claims testable on LANL

| Claim | On LANL | Note |
|---|---|---|
| **C1** graph > user-level | **yes — primary** | the robust headline, now on real data |
| **C2** propagation helps lateral | **yes — the whole point** | all positives are lateral; per-type = aggregate |
| C4 explanations localize | yes | needs LANL signature map (§4.5) |
| C3 temporal > static | yes (may wash out, as at synthetic scale_large) | report honestly |
| C5 policy operable | yes, if split has positives both sides | calibration constraint above |

## 7. Effort, timeline, risk

**Effort ≈ 2.5–3.5 focused days** of code + a one-time download/stream-filter:
loader+shim ~1.25 d, config+`run.py` wiring ~0.4 d, claims/eval adaptation
~0.5 d, debug + subsample tuning + 4 GB run ~1 d.

**Timeline (submission 30 Jun; camera-ready 15 Aug):**
- **Track A — MVP for submission (high-reward, tight):** one subset, **C1 + C2**
  only, one bar chart + a short "Real-data validation on LANL" subsection. Even a
  single preliminary real lateral-movement result is a major best-paper
  differentiator and lets the abstract/intro stop saying "synthetic only" for the
  two robust claims.
- **Track B — full, for camera-ready:** all five claims, a larger subset,
  robustness over window/seed. Comfortable before 15 Aug.

**Top risks:**
1. **Download** — `auth.txt.gz` is several GB; the one-time fetch + stream-filter
   is the main wall-clock risk. Mitigate: filter while streaming, cache the
   subset CSV, never decompress fully.
2. **App-node hubs** — mapping `app_id=auth_type` makes a few high-degree hub
   nodes that can distort message passing/propagation. Mitigate: try
   `logon_type`, or drop the app layer (route U→device→resource only) and
   compare.
3. **Split positives** — too few red-team events on one side breaks C5/calibration
   (see §5.4).
4. **Auth-type sparsity** — 55% null `auth_type`; don't rely on the auth one-hot.

## 8. File checklist
- [ ] download `auth.txt.gz`, `redteam.txt.gz` (cache under `data/lanl/`, gitignored)
- [ ] `zt_graphrisk/data/lanl.py` (+ `LanlPopulation`)
- [ ] `configs/lanl.yaml`
- [ ] `run.py` source dispatch
- [ ] `eval/claims.py` LANL signature
- [ ] `tests/test_lanl.py` (field mapping, label join, leakage-safety, vocab)
- [ ] run → `results/REPORT.md` C1/C2 on LANL → paper subsection + figure
