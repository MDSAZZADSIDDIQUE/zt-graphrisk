# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `2`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_02`

## Dataset (synthetic)

2161 events, 63 malicious (2.92%), 60 users. Temporal hold-out: 944 events, 42 positives over 2.58 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.380 vs best baseline isolation_forest=0.328 (gain=+0.052).                                          |
| C2      | Propagation helps lateral spread | supported     | propagation AUPRC gain by type: ato=+0.116, token_theft=+0.000, insider=+0.001, lateral=+0.019; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=+0.000, AUROC gain=-0.028 (temporal 0.380/0.781, static 0.380/0.809).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.405 (lift 9.10x over prevalence 0.044); top-feature matches known signature in 81% of attacks.      |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.286, precision=0.667, false alerts/user-day=0.039.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.38  |   0.781 |       0.071 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.351 |   0.774 |       0.071 |          1     |                       0     |
| graph_static     | graph      | False         |   0.38  |   0.809 |       0.071 |          1     |                       0     |
| rules            | rule       | False         |   0.209 |   0.611 |       0.071 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.328 |   0.788 |       0.238 |          0.769 |                       0.019 |
| per_user_ae      | user       | False         |   0.071 |   0.637 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.517 |   0.973 |       0.262 |          0.5   |                       0.071 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.617 |         1     |     0.035 |     0.112 |
| graph_no_prop    | 0.501 |         1     |     0.034 |     0.093 |
| graph_static     | 0.558 |         0.948 |     0.039 |     0.144 |
| isolation_forest | 0.569 |         0.79  |     0.034 |     0.056 |
| per_user_ae      | 0.025 |         0.022 |     0.031 |     0.006 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.286, precision=0.667, false alerts/user-day=0.039 (threshold=0.042).

ECE=0.036. Time-to-detect: detection rate 0.5, median 0.0 h (4/8 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       942 |            40 |        902 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         2 |             2 |          0 |
| quarantine |         0 |             0 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000001983` user `USR0036` risk **0.858** [MALICIOUS/token_theft] -- top features: session_reuse (14%), new_device_for_user (13%), impossible_travel (12%); risky neighbours: DEV0027=0.67, RES007=0.67, RES014=0.65
- `EVT000001529` user `USR0000` risk **0.855** [MALICIOUS/token_theft] -- top features: session_reuse (14%), impossible_travel (13%), new_device_for_user (11%); risky neighbours: RES002=0.64, APP08=0.61, DEV0073=0.60
- `EVT000001764` user `USR0008` risk **0.125** [MALICIOUS/ato] -- top features: new_device_for_user (14%), new_geo_for_user (12%), impossible_travel (12%); risky neighbours: DEV0078=0.60, APP00=0.56, DEV0031=0.56
- `EVT000001964` user `USR0003` risk **0.058** [MALICIOUS/ato] -- top features: new_device_for_user (15%), new_geo_for_user (14%), geo_dist_home (13%); risky neighbours: APP08=0.72, RES013=0.71, DEV0027=0.67
- `EVT000002109` user `USR0015` risk **0.058** [benign/none] -- top features: auth_sso (26%), result_fail (20%), new_resource_for_user (17%); risky neighbours: USR0036=0.78, APP08=0.72, RES007=0.67

## Figures

- `figures/pr_curves.pdf`
- `figures/roc_curves.pdf`
- `figures/per_type_auprc.pdf`
- `figures/reliability.pdf`
- `figures/policy_frontier.pdf`

## Reproducibility

```json
{
  "python": "3.13.9",
  "platform": "Windows-11-10.0.26200-SP0",
  "machine": "AMD64",
  "numpy": "2.3.5",
  "pandas": "2.3.3",
  "scikit-learn": "1.7.2",
  "scipy": "1.16.3",
  "networkx": "3.5",
  "matplotlib": "3.10.6",
  "torch": "2.6.0+cu124",
  "PyYAML": "6.0.3",
  "torch_cuda_build": "12.4",
  "cuda_available": true,
  "gpu_name": "NVIDIA GeForce GTX 1650",
  "gpu_total_gb": 4.29,
  "device_used": "cuda:0"
}
```