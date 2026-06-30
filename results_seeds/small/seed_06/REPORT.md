# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `6`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_06`

## Dataset (synthetic)

2136 events, 72 malicious (3.37%), 60 users. Temporal hold-out: 935 events, 50 positives over 2.86 days.

## Research claim verdicts

| claim   | title                            | status    | detail                                                                                                            |
|:--------|:---------------------------------|:----------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported | graph AUPRC=0.524 vs best baseline isolation_forest=0.442 (gain=+0.082).                                          |
| C2      | Propagation helps lateral spread | supported | propagation AUPRC gain by type: ato=+0.153, token_theft=+0.024, insider=+0.012, lateral=+0.172; target='lateral'. |
| C3      | Temporal beats static            | supported | temporal vs static: AUPRC gain=+0.066, AUROC gain=+0.034 (temporal 0.524/0.894, static 0.458/0.860).              |
| C4      | Explanations localize attacks    | supported | precision@k=0.480 (lift 8.98x over prevalence 0.053); top-feature matches known signature in 84% of attacks.      |
| C5      | Policy is operable               | partial   | at <= 1.0 false alerts/user-day: recall=0.400, precision=0.667, false alerts/user-day=0.058.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.524 |   0.894 |        0.1  |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.465 |   0.86  |        0.06 |          1     |                       0     |
| graph_static     | graph      | False         |   0.458 |   0.86  |        0.1  |          1     |                       0     |
| rules            | rule       | False         |   0.242 |   0.607 |        0.06 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.442 |   0.854 |        0.16 |          1     |                       0     |
| per_user_ae      | user       | False         |   0.083 |   0.641 |        0.48 |          0.094 |                       1.352 |
| supervised       | supervised | True          |   0.377 |   0.937 |        0.14 |          0.438 |                       0.052 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.706 |         1     |     0.094 |     0.418 |
| graph_no_prop    | 0.553 |         0.976 |     0.082 |     0.247 |
| graph_static     | 0.632 |         1     |     0.065 |     0.346 |
| isolation_forest | 0.667 |         0.958 |     0.063 |     0.148 |
| per_user_ae      | 0.045 |         0.025 |     0.027 |     0.018 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.400, precision=0.667, false alerts/user-day=0.058 (threshold=0.042).

ECE=0.044. Time-to-detect: detection rate 0.75, median 0.0 h (6/8 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       932 |            47 |        885 |
| step_up    |         1 |             1 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         2 |             2 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000001661` user `USR0028` risk **1.000** [MALICIOUS/token_theft] -- top features: impossible_travel (15%), auth_token (13%), new_device_for_user (13%); risky neighbours: RES006=0.63, RES014=0.62, APP07=0.62
- `EVT000001833` user `USR0001` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (13%), auth_token (12%), impossible_travel (12%); risky neighbours: RES010=0.79, RES002=0.78, APP09=0.76
- `EVT000001260` user `USR0008` risk **0.446** [MALICIOUS/ato] -- top features: impossible_travel (13%), auth_token (12%), new_geo_for_user (12%); risky neighbours: APP10=0.70, RES014=0.69, DEV0041=0.68
- `EVT000001357` user `USR0028` risk **0.063** [MALICIOUS/ato] -- top features: auth_password (21%), result_fail (15%), privilege (15%); risky neighbours: USR0008=0.67, APP05=0.63, RES014=0.62
- `EVT000001266` user `USR0008` risk **0.063** [MALICIOUS/ato] -- top features: impossible_travel (16%), auth_password (14%), result_fail (12%); risky neighbours: RES005=0.75, APP09=0.71, DEV0046=0.66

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